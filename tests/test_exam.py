"""The exam (gate/exam.py): the review taken again on merges whose outcome is known."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

from autopilot.gate import exam
from autopilot.gate.review import Finding, Outcome, Reviewer, ReviewResult
from autopilot.kernel.ledger import EventKind, Ledger, Verdict
from autopilot.kernel.states import State
from tests.fakes import FakeAgent

REPO = "o/r"
DAY = 86400


@dataclass
class StubReviewer:
    """Stands in for the reviewer: fails what its answers name, and writes to the ledger it was given."""

    ledger: Ledger
    defects: frozenset[str] = frozenset()
    seen: list[tuple[str, str, str]] = field(default_factory=list)

    def review(self, agent: FakeAgent, ticket: str, base: str, head: str, title: str, body: str) -> ReviewResult:
        self.seen.append((ticket, base, head))
        self.ledger.record(EventKind.COST, ticket, {"stage": "review", "agent": agent.name, "usd": 0.25})
        if ticket.endswith("#5"):
            raise RuntimeError("the commit is gone")
        if ticket in self.defects:
            return ReviewResult(Outcome.DEFECTS, "fam", (Finding("high", "a.py", "an empty cart is charged"),))
        return ReviewResult(Outcome.PASSED, "fam", (Finding("low", "a.py", "a name"),))


class ExamTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now = [1_000_000.0]
        self.ledger = Ledger(Path(tmp.name) / "ledger.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)

    def merged(self, number: int, *, reviewed: bool = True, repo: str = REPO) -> str:
        ticket = f"{repo}#{number}"
        self.ledger.create_ticket(ticket, repo)
        self.ledger.record(EventKind.FACT, ticket, {"title": f"Ticket {number}", "body": "Do it."})
        if reviewed:
            self.ledger.record_evidence(ticket, "review", f"old{number}", Verdict.FAIL, family="fam",
                                        detail={"base": "b0"})  # fmt: skip
            self.ledger.record_evidence(ticket, "review", f"h{number}", Verdict.PASS, family="fam",
                                        detail={"base": f"b{number}"})  # fmt: skip
        for target in (State.CLAIMED, State.RUNNING, State.PUBLISHED, State.ENQUEUED, State.MERGED):
            self.ledger.move_ticket(ticket, target, reason="test", slot_limit=99)
        self.now[0] += 60
        return ticket

    def test_the_cases_are_the_leaked_merges_and_as_many_that_held(self) -> None:
        leaked = self.merged(1)
        self.ledger.record(EventKind.FACT, leaked, {"acceptance_failed": "r1", "acceptance_error": "the page is blank"})
        self.ledger.record_evidence(leaked, "review", "fix1", Verdict.PASS, family="fam", detail={"base": "b9"})
        held = [self.merged(n) for n in (2, 3)]
        self.merged(4, reviewed=False)  # nothing to replay
        self.merged(6, repo="o/other")
        self.now[0] += 8 * DAY
        late = self.merged(7)  # leaked, but only after the days a leak is counted in
        self.now[0] += 8 * DAY
        self.ledger.record(EventKind.FACT, late, {"acceptance_failed": "r2"})
        self.merged(8)  # too young to judge
        found = exam.cases(self.ledger, REPO, self.now[0])
        self.assertEqual([(c.ticket, bool(c.leaked)) for c in found], [(leaked, True), (late, False)])
        self.assertEqual((found[0].base, found[0].head, found[0].leaked), ("b1", "h1", "the page is blank"))
        every = exam.cases(self.ledger, REPO, self.now[0], clean=9)
        self.assertEqual([c.ticket for c in every], [leaked, *held, late])

    def test_a_replay_is_scored_and_leaves_the_real_ledger_alone(self) -> None:
        todo = [exam.Case(f"{REPO}#{n}", REPO, f"b{n}", f"h{n}", "T", "B", why, 0.0)
                for n, why in ((1, "blank page"), (2, "reopened"), (3, ""), (4, ""), (5, "blank page"))]  # fmt: skip
        reviewer = StubReviewer(self.ledger, frozenset({f"{REPO}#1", f"{REPO}#4"}))
        said: list[str] = []
        rows = exam.run(todo, cast(Reviewer, reviewer), [FakeAgent(name="rev")], said.append)
        self.assertEqual(reviewer.seen[0], (f"{REPO}#1", "b1", "h1"))
        self.assertEqual(rows[0]["blocking"], ["a.py: an empty cart is charged"])
        self.assertEqual((rows[2]["outcome"], rows[2]["blocking"]), ("passed", []))
        self.assertEqual(rows[4]["outcome"], "reviewer_fault")
        self.assertEqual(len(said), 5)
        self.assertEqual(exam.score(rows), ["rev: stopped 1/2 leaked merges, passed 1/2 clean ones, "
                                            "1 without a verdict, $1.25"])  # fmt: skip
        self.assertEqual(self.ledger.events(kind=EventKind.COST), [])


if __name__ == "__main__":
    unittest.main()
