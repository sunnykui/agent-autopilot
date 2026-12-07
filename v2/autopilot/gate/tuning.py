"""Changes to options marked ``tunable``, and taking them back when they did not help (SPEC §7).

Self-learning may change nothing but the experience store and the options the registry marks tunable, and only
inside the option's range. Every such change names the number it should move and what that number was; a week
or more later the same number is looked at again:

* it moved enough (``EXPECTED_GAIN``): the change is kept, and judged no more;
* it did not, with enough tickets to tell: the change is taken back, restoring the value it replaced;
* too few tickets: no conclusion yet, looked at again later.

Two things must never go wrong. A value the owner set by hand after the change is the owner's: the live value is
compared with the one the change set, and when they differ the change is marked superseded and nothing is
restored. And a restore that fails (the file is locked, the host is down) leaves the change applied, so the next
look tries again; it is never recorded as taken back.

Changes live in the ledger under ``tuning:<option key>``, one event per step.
"""

from __future__ import annotations

import statistics
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass

from autopilot.kernel.config import ConfigError, Layer, LayerInput, Schema, Value
from autopilot.kernel.ledger import EventKind, Ledger

PREFIX = "tuning:"
APPLIED, KEPT, ROLLED_BACK, SUPERSEDED = "applied", "kept", "rolled_back", "superseded"
EXPECTED_GAIN = 0.25  # the same bar as the weekly patrol's proposals
MIN_TICKETS = 3
MIN_DAYS = 7


@dataclass(frozen=True)
class Tuning:
    key: str
    old: Value
    new: Value
    segment: str  # the number that should improve: a segment of the retrospective's times
    baseline: float  # its median per ticket when the change was made
    applied_at: float
    status: str = APPLIED
    note: str = ""


def _name(key: str) -> str:
    return PREFIX + key


def history(ledger: Ledger, key: str) -> list[Tuning]:
    out = []
    for event in ledger.events(kind=EventKind.FACT, ticket_id=_name(key)):
        raw = event.payload.get("tuning")
        if isinstance(raw, dict):
            old, new = raw["old"], raw["new"]
            out.append(Tuning(
                str(raw["key"]), tuple(old) if isinstance(old, list) else old,
                tuple(new) if isinstance(new, list) else new, str(raw["segment"]), float(raw["baseline"]),
                float(raw["applied_at"]), str(raw["status"]), str(raw.get("note", "")),
            ))  # fmt: skip
    return out


def current(ledger: Ledger, key: str) -> Tuning | None:
    """The change on ``key`` that is still in effect (applied or kept), if any."""
    steps = history(ledger, key)
    last = steps[-1] if steps else None
    return last if last is not None and last.status in (APPLIED, KEPT) else None


def _keys(ledger: Ledger) -> list[str]:
    return sorted({e.ticket_id[len(PREFIX):] for e in ledger.events(kind=EventKind.FACT)
                   if e.ticket_id is not None and e.ticket_id.startswith(PREFIX)})  # fmt: skip


def effective(ledger: Ledger) -> dict[str, Value]:
    """Option values the learning put in effect, to be the lowest layer above the defaults."""
    found = {key: change for key in _keys(ledger) if (change := current(ledger, key)) is not None}
    return {key: change.new for key, change in found.items()}


def _record(ledger: Ledger, change: Tuning, status: str | None = None, note: str = "") -> None:
    """Write a step; with ``status`` it is ``change`` moved on to that status."""
    if status is not None:
        change = Tuning(**{**asdict(change), "status": status, "note": note})
    ledger.record(EventKind.FACT, _name(change.key), {"tuning": asdict(change)})


def apply(
    ledger: Ledger, schema: Schema, key: str, new: object, *, old: Value, segment: str, baseline: float, now: float
) -> Tuning:
    """Put a tunable option's new value in effect. Refused for an option not marked tunable, a value out of the
    option's range, or an option whose earlier change is still being judged."""
    if key not in schema.tunable_keys():
        raise ConfigError(f"{key}: not an option the learning may change")
    value = schema.validate_layer(LayerInput(Layer.HOST, "tuning", {key: new}))[key]  # type and range, like any layer
    earlier = current(ledger, key)
    if earlier is not None and earlier.status == APPLIED:  # a kept change is settled: a new step may follow it
        raise ConfigError(f"{key}: an earlier change is still being judged")
    change = Tuning(key, old, value, segment, baseline, now)
    _record(ledger, change)
    return change


def review(
    ledger: Ledger,
    *,
    now: float,
    live: Callable[[str], Value],
    measure: Callable[[Tuning], Sequence[float]],
    restore: Callable[[str, Value], None],
) -> list[str]:
    """Judge every applied change that has had time to show its effect; one line per decision taken or failed.

    ``live(key)``: the value in effect now, read from the host's configuration. ``measure(change)``: the
    tracked number of each ticket finished since the change. ``restore(key, value)``: put a value back.
    """
    lines = []
    for key in _keys(ledger):
        change = current(ledger, key)
        if change is None or change.status != APPLIED or now - change.applied_at < MIN_DAYS * 86400:
            continue
        if live(key) != change.new:  # edited since: the owner's value stands, whatever it did to the number
            _record(ledger, change, SUPERSEDED, f"live value is {live(key)!r}")
            lines.append(f"- {key}: changed by hand since; left as it is")
            continue
        after = list(measure(change))
        if len(after) < MIN_TICKETS:
            continue  # no conclusion yet; looked at again next time
        got = statistics.median(after)
        if got <= change.baseline * (1 - EXPECTED_GAIN):
            _record(ledger, change, KEPT, f"median {change.baseline:g} -> {got:g}")
            lines.append(f"- {key}: helped (median {change.segment} {change.baseline:g} -> {got:g}); kept")
            continue
        try:
            restore(key, change.old)
        except Exception as error:  # noqa: BLE001 - whatever stopped it, the change is still in effect: try again
            lines.append(f"- {key}: did not help, could not be taken back ({type(error).__name__}: {error}); retrying")
            continue
        note = f"median {change.baseline:g} -> {got:g}"
        _record(ledger, change, ROLLED_BACK, note)
        lines.append(f"- {key}: did not help ({note}); taken back to {change.old!r}")
    return lines

