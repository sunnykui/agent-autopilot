"""The exam: the review, taken again on merges whose outcome is known.

Every merge passed its review; some of them then failed on the live environment or were reopened. Those are the
questions a better review would have answered differently, and the merges that held are the ones it must still
pass. The exam replays the review of both kinds, exactly as it is configured now, on the commits that were
reviewed then, and counts: of the leaked merges how many it stops, of the clean ones how many it lets through.

It is the measure to take before and after changing a review prompt, a rubric, a checklist or a model: a change
that does not move these numbers has not been shown to help. Nothing of a replay reaches the real ledger or the
code host; each review writes to a ledger that is thrown away, and its cost is reported with the result.
"""

from __future__ import annotations

import dataclasses
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from autopilot.gate.review import BLOCKING, Outcome, Reviewer
from autopilot.kernel.interfaces import AgentAdapter
from autopilot.kernel.ledger import EventKind, Ledger
from autopilot.kernel.redact import redact

LEAK_DAYS = 7  # as the reports count a leak (SPEC §2)
DAY = 86400


@dataclass(frozen=True)
class Case:
    ticket: str
    repo: str
    base: str  # the commits the review passed before the first merge
    head: str
    title: str
    body: str
    leaked: str  # "" for a merge that held; else what went wrong after it
    merged_at: float


def cases(ledger: Ledger, repo: str, now: float, clean: int | None = None) -> list[Case]:
    """The repository's merges old enough to judge whose reviewed commits are known: every leaked one, and the
    newest ``clean`` ones that held (default: as many as leaked)."""
    found: list[Case] = []
    for ticket in ledger.tickets():
        if ledger.ticket_repo(ticket) != repo:
            continue
        events = ledger.events(ticket_id=ticket)
        merged = next((e.ts for e in events if e.kind is EventKind.TICKET and e.payload.get("to") == "merged"), None)
        if merged is None or merged > now - LEAK_DAYS * DAY:
            continue
        reviewed = [e.payload for e in events if e.kind is EventKind.EVIDENCE and e.ts <= merged
                    and e.payload.get("kind") == "review" and e.payload.get("verdict") == "pass"
                    and e.payload.get("base") and e.payload.get("head_sha")]  # fmt: skip
        if not reviewed:
            continue
        why = ""
        for event in events:
            if not merged < event.ts <= merged + LEAK_DAYS * DAY:
                continue
            if event.kind is EventKind.FACT and event.payload.get("acceptance_failed"):
                why = why or redact(str(event.payload.get("acceptance_error") or "failed the live acceptance"))[:300]
            elif event.kind is EventKind.TICKET and event.payload.get("reopened"):
                why = why or "reopened"
        facts = ledger.facts(ticket)
        found.append(Case(ticket, repo, str(reviewed[-1]["base"]), str(reviewed[-1]["head_sha"]),
                          str(facts.get("title") or ""), str(facts.get("body") or ""), why, merged))  # fmt: skip
    leaked = [c for c in found if c.leaked]
    held = sorted((c for c in found if not c.leaked), key=lambda c: -c.merged_at)
    return sorted(leaked + held[: len(leaked) if clean is None else clean], key=lambda c: c.merged_at)


def take(case: Case, reviewer: Reviewer, agent: AgentAdapter) -> dict[str, Any]:
    """One review of one case, on a ledger of its own; what it decided, what it named, what it cost."""
    with tempfile.TemporaryDirectory(prefix="ap-exam-") as scratch:
        ledger = Ledger(Path(scratch) / "ledger.db")
        try:
            ledger.create_ticket(case.ticket, case.repo)
            try:
                result = dataclasses.replace(reviewer, ledger=ledger).review(
                    agent, case.ticket, case.base, case.head, case.title, case.body)  # fmt: skip
                outcome, note = result.outcome, result.note
                blocking = [f"{f.path}: {f.message}"[:300] for f in result.findings if f.severity in BLOCKING]
            except Exception as error:  # noqa: BLE001 - one case that cannot be replayed is a row, not the end
                outcome, note, blocking = Outcome.REVIEWER_FAULT, f"{type(error).__name__}: {error}", []
            cost = sum(float(str(e.payload.get("usd") or 0)) for e in ledger.events(kind=EventKind.COST))
        finally:
            ledger.close()
    return {"ticket": case.ticket, "agent": agent.name, "leaked": case.leaked, "outcome": outcome.value,
            "blocking": blocking, "note": redact(note)[:300], "usd": round(cost, 4)}  # fmt: skip


def run(todo: Sequence[Case], reviewer: Reviewer, agents: Sequence[AgentAdapter],
        said: Callable[[str], None] = lambda line: None) -> list[dict[str, Any]]:  # fmt: skip
    rows = []
    for case in todo:
        for agent in agents:
            row = take(case, reviewer, agent)
            rows.append(row)
            said(f"{case.ticket}\t{'leaked' if case.leaked else 'held'}\t{agent.name}\t{row['outcome']}"
                 f"\t{len(row['blocking'])} blocking\t${row['usd']}")  # fmt: skip
    return rows


def score(rows: Sequence[dict[str, Any]]) -> list[str]:
    """Per agent: leaked merges stopped, clean merges passed, and reviews that gave no verdict (counted in
    neither). Stopping a leaked merge counts whatever the finding says: read the findings before trusting it."""
    out = []
    for agent in sorted({str(r["agent"]) for r in rows}):
        mine = [r for r in rows if r["agent"] == agent]
        judged = [r for r in mine if r["outcome"] in (Outcome.PASSED.value, Outcome.DEFECTS.value)]
        leaked = [r for r in judged if r["leaked"]]
        held = [r for r in judged if not r["leaked"]]
        stopped = sum(1 for r in leaked if r["outcome"] == Outcome.DEFECTS.value)
        passed = sum(1 for r in held if r["outcome"] == Outcome.PASSED.value)
        usd = sum(float(r["usd"]) for r in mine)
        out.append(f"{agent}: stopped {stopped}/{len(leaked)} leaked merges, passed {passed}/{len(held)} clean ones, "
                   f"{len(mine) - len(judged)} without a verdict, ${usd:.2f}")  # fmt: skip
    return out
