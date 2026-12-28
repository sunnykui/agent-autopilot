"""Costly model calls, found after the fact and avoided the next time: a call that cost far more than the other
calls at the same stage of the same repository is remembered against its agent, and that agent is then asked last
at that stage for a while. Nothing here stops a ticket or waits for anyone."""

from __future__ import annotations

import statistics
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import Protocol

from autopilot.kernel.ledger import EventKind, Ledger

KEY = "costs:"  # facts of "costs:<repo>": {"pits": {"<stage>/<agent>": {"count", "usd", "ticket", "at"}}}
FACTOR, MIN_CALLS = 5.0, 5  # this many times the median of at least this many other calls at the stage ...
FLOOR_USD = 1.0  # ... and only above this much: a cheap call doubling its price is no finding
KEEP_SECONDS = 30 * 86400  # a remembered call counts this long: the agent then gets its place back



class _Named(Protocol):
    @property
    def name(self) -> str: ...



@dataclass(frozen=True)
class Call:
    ts: float
    repo: str
    stage: str
    agent: str
    ticket: str
    usd: float
    tokens: int
    usual: float = 0.0  # the median of the other calls at its stage, set on the calls found costly


def _calls(ledger: Ledger, repo: str = "") -> dict[tuple[str, str], list[Call]]:
    out: dict[tuple[str, str], list[Call]] = defaultdict(list)
    for event in ledger.events(kind=EventKind.COST):
        ticket, usd, tokens = event.ticket_id or "", event.payload.get("usd"), event.payload.get("tokens")
        of, mark, _ = ticket.rpartition("#")
        if not mark or not of or (repo and of != repo):
            continue
        if isinstance(usd, bool) or not isinstance(usd, (int, float)) or not usd > 0:
            continue
        stage = str(event.payload.get("stage") or "")
        used = tokens if isinstance(tokens, int) and not isinstance(tokens, bool) else 0
        agent = str(event.payload.get("agent") or "?")
        out[of, stage].append(Call(event.ts, of, stage, agent, ticket, float(usd), used))
    return out


def costly(ledger: Ledger, *, repo: str = "", since: float = 0.0, ticket: str = "") -> list[Call]:
    """The calls (of ``ticket``, or since ``since``) far above the median of the other calls at their stage."""
    found = []
    for seen in _calls(ledger, repo).values():
        for index, call in enumerate(seen):
            if call.ts < since or (ticket and call.ticket != ticket) or call.usd < FLOOR_USD:
                continue
            if len(seen) <= MIN_CALLS:
                continue
            usual = statistics.median(c.usd for i, c in enumerate(seen) if i != index)
            if call.usd >= FACTOR * usual:
                found.append(replace(call, usual=usual))
    return found


def learn(ledger: Ledger, ticket: str, now: float, stages: Sequence[str]) -> list[str]:
    """One sentence for each costly call of a finished ticket. Those at one of ``stages`` (the stages whose order
    of agents ``last`` decides) are remembered against their agent; the others are only told."""
    repo = ticket.rpartition("#")[0]
    found = costly(ledger, repo=repo, ticket=ticket) if repo else []
    pits = _pits(ledger, repo) if found else {}
    notes = []
    for call in found:
        said = (f"{call.agent} at {call.stage} cost {call.usd:.2f} USD on {call.ticket} ({call.tokens} tokens;"
                f" the other calls at this stage: median {call.usual:.2f} USD)")  # fmt: skip
        if call.stage not in stages:
            notes.append(said + ": told only, the order of agents at this stage is not changed")
            continue
        name = f"{call.stage}/{call.agent}"
        count = pits.get(name, {}).get("count")
        pits[name] = {"count": (count if isinstance(count, int) else 0) + 1, "usd": round(call.usd, 4),
                      "tokens": call.tokens, "ticket": call.ticket, "at": now}  # fmt: skip
        notes.append(said + f": it is asked last at this stage for {KEEP_SECONDS // 86400} days")
    if pits:
        ledger.record(EventKind.FACT, KEY + repo, {"pits": pits})
    return notes


def _pits(ledger: Ledger, repo: str) -> dict[str, dict[str, object]]:
    raw = ledger.facts(KEY + repo).get("pits")
    if not isinstance(raw, dict):
        return {}
    return {str(k): dict(v) for k, v in raw.items() if isinstance(v, dict)}


def avoided(ledger: Ledger, repo: str, stage: str, now: float) -> set[str]:
    """The agents with a costly call at ``stage`` of ``repo`` that still counts."""
    out = set()
    for name, pit in _pits(ledger, repo).items():
        at = pit.get("at")
        of, _, agent = name.partition("/")
        if of == stage and isinstance(at, (int, float)) and not isinstance(at, bool) and now - at < KEEP_SECONDS:
            out.add(agent)
    return out


def last[A: _Named](agents: Sequence[A], ledger: Ledger, repo: str, stage: str, now: float) -> list[A]:
    """``agents`` in their order, those with a remembered costly call at this stage after the others."""
    pits = avoided(ledger, repo, stage, now)
    return [a for a in agents if a.name not in pits] + [a for a in agents if a.name in pits]
