"""The throughput ramp: how many tickets the gate works on at once, earned one level at a time.

The owner's ``slots.max`` is the ceiling, and the authorization: the gate never goes above it. It starts
at one slot and climbs one level after ``LEVEL_UP`` tickets were claimed and closed at the current level
with no incident in between. Any incident drops it back to one at once (tightening needs nobody), and
starts the count again even when it already is at one. Everything is derived from the ledger after the
last level change, so a restart neither repeats nor loses a step.

Incidents: a fault the flow could not handle, a ticket worker that crashed or hung, a ticket that ran out
of rounds or writer runs, and a delivery that failed.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from autopilot.kernel.ledger import Event, EventKind, Ledger
from autopilot.kernel.states import State

RAMP = "ramp"  # the ledger key of level changes
LEVEL_UP = 5  # tickets claimed and closed at a level, without an incident, before the next level
WORKER_CRASH = "worker_crash"  # the fact a scheduler records about a ticket worker that died or hung


@dataclass(frozen=True)
class Level:
    level: int
    since: int  # ledger sequence of the change that set it (0: never set)
    reason: str


def current(ledger: Ledger) -> Level:
    last = Level(1, 0, "start")
    for event in ledger.events(kind=EventKind.FACT, ticket_id=RAMP):
        raw = event.payload.get(RAMP)
        if isinstance(raw, dict):
            last = Level(int(raw.get("level", 1)), event.seq, str(raw.get("reason", "")))
    return last


def incident(event: Event) -> str | None:
    """Why this event is an incident, or None."""
    payload: Mapping[str, object] = event.payload
    if event.kind is EventKind.GATE_DECISION and payload.get("decision") == "fault":
        return f"a fault on {event.ticket_id}: {str(payload.get('note', ''))[:120]}"
    if event.kind is EventKind.FACT and payload.get(WORKER_CRASH):
        return f"the worker of {event.ticket_id} {payload[WORKER_CRASH]}"
    if event.kind is EventKind.TICKET and payload.get("to") == State.EXHAUSTED.value:
        return f"{event.ticket_id} ran out of tries"
    batch = payload.get("batch") if event.kind is EventKind.FACT else None
    if isinstance(batch, dict) and batch.get("phase") == "failed":
        return f"a delivery failed ({event.ticket_id})"
    return None


def step(ledger: Ledger, ceiling: int) -> str | None:
    """Move the level as the ledger says it should; returns what changed (for the owner), or None.

    Called by the scheduler once a pass. ``ceiling``: the owner's ``slots.max``.
    """
    ceiling = max(1, ceiling)
    now = current(ledger)
    after = ledger.events(after=now.since)
    seen = after[-1].seq if after else now.since  # a level is set only if nothing came in since this read
    why = next((w for w in map(incident, after) if w), None)
    if why is not None:
        changed = ledger.set_slot_cap(1, {"reason": f"incident: {why}", "from": now.level}, seen=seen)
        return f"back to 1 slot after an incident: {why}" if changed and now.level > 1 else None
    if now.level > ceiling or not now.since:
        level = min(now.level, ceiling)
        ledger.set_slot_cap(level, {"reason": "start" if not now.since else "the owner lowered slots.max"}, seen=seen)
        return None
    claimed = {e.ticket_id for e in after if e.kind is EventKind.TICKET and e.payload.get("to") == State.CLAIMED.value}
    closed = {e.ticket_id for e in after if e.kind is EventKind.TICKET and e.payload.get("to") == State.CLOSED.value}
    done = len(claimed & closed)
    if done >= LEVEL_UP and now.level < ceiling:
        if not ledger.set_slot_cap(
            now.level + 1, {"reason": f"{done} tickets closed at {now.level} without an incident"}, seen=seen
        ):
            return None  # something happened meanwhile (perhaps an incident): decided again next pass
        return f"up to {now.level + 1} slots: {done} tickets closed at {now.level} slot(s) without an incident"
    return None


def fixed(ledger: Ledger, ceiling: int) -> str | None:
    """The owner turned the ramp off (``slots.ramp = false``): always ``slots.max``, whatever happened."""
    ceiling = max(1, ceiling)
    if ledger.slot_cap() == ceiling:
        return None
    ledger.set_slot_cap(ceiling, {"reason": "the owner turned the ramp off", "from": current(ledger).level})
    return f"{ceiling} slots: the owner turned the ramp off"
