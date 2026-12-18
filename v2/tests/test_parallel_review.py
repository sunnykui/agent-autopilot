"""Tests for concurrent multi-family blind review, fault-safe defect harvesting, and rework rubric isolation."""

from __future__ import annotations

import dataclasses
import threading
import unittest
from dataclasses import dataclass, field

from autopilot.gate.flow import Step, TicketFlow
from autopilot.gate.review import RUBRICS_NOTE
from autopilot.kernel.interfaces import (
    AgentCapabilities,
    AgentResult,
    Budget,
    EndReason,
    Sandbox,
    SandboxBusy,
    TaskPackage,
    Usage,
)
from autopilot.kernel.ledger import EventKind
from tests import test_flow as _tf
from tests import test_review_rounds as _rr


@dataclass
class BarrierReviewer:
    """Proves two reviewers run concurrently by waiting on a shared 2-party barrier in Round 1."""

    family: str
    answers: list[str]
    barrier: threading.Barrier
    name: str
    seen: list[TaskPackage] = field(default_factory=list)
    _calls: int = 0

    def capabilities(self) -> AgentCapabilities:
        return AgentCapabilities(family=self.family, read_only_mode=True)

    def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
        self.seen.append(task)
        self._calls += 1
        if self._calls == 1:
            self.barrier.wait(timeout=5.0)
        idx = min(self._calls - 1, len(self.answers) - 1)
        return AgentResult(EndReason.COMPLETED, Usage(known=True, total_tokens=50, cost_usd=0.01), self.answers[idx])


@dataclass
class BusyOnceReviewer:
    """Raises SandboxBusy on the first call, then returns scripted answers."""

    family: str
    answers: list[str]
    name: str = "busy-second"
    calls: int = 0

    def capabilities(self) -> AgentCapabilities:
        return AgentCapabilities(family=self.family, read_only_mode=True)

    def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
        self.calls += 1
        if self.calls == 1:
            raise SandboxBusy("review room busy")
        idx = min(self.calls - 2, len(self.answers) - 1)
        return AgentResult(EndReason.COMPLETED, Usage(known=False), self.answers[idx])


TIDY = _tf.FIX + " && echo '# tidy' >> calc.py"


class ParallelBlindReviewTest(_rr.Rounds):
    def test_two_families_run_concurrently_and_consolidate_defects_into_one_rework_round(self) -> None:
        barrier = threading.Barrier(2)
        rev_a = BarrierReviewer(
            "openai",
            [_rr.verdict("high", "calc.py", "defect from openai"), _tf.PASS],
            barrier,
            name="rev-openai",
        )
        rev_b = BarrierReviewer(
            "google",
            [_rr.verdict("high", "test_calc.py", "defect from google"), _tf.PASS],
            barrier,
            name="rev-google",
        )
        flow = self.t.flow(review_families=2, review_parallel=True)
        flow.review_agents = [rev_a, rev_b]
        self.writer_scripts(_tf.FIX, TIDY)
        self.assertEqual(flow.run_once(), [(_rr.TICKET, Step.PUBLISHED)])
        # Only 2 writer runs total (initial + 1 consolidated rework fixing BOTH families' findings!)
        self.assertEqual(len(self.t.writer.started), 2)
        second_hints = "\n".join(self.t.writer.started[1].hints)
        self.assertIn("defect from openai", second_hints)
        self.assertIn("defect from google", second_hints)
        # In Round 2, BOTH families got rework_only delta review because both reviewed Round 1 on the same base!
        self.assertEqual((len(rev_a.seen), len(rev_b.seen)), (2, 2))
        self.assertIn("+# tidy", rev_a.seen[1].instructions)
        self.assertNotIn("+    return a + b", rev_a.seen[1].instructions)
        self.assertIn("+# tidy", rev_b.seen[1].instructions)
        self.assertNotIn("+    return a + b", rev_b.seen[1].instructions)

    def test_sibling_sandbox_busy_does_not_discard_harvested_blocking_defects(self) -> None:
        # Fixes the app #307 hazard in parallel mode: if reviewer A finds defects while reviewer B hits SandboxBusy,
        # the defects go straight back to the writer instead of parking in WAITING_RESOURCE and losing the round.
        rev_a = _tf.ScriptedReviewer("openai", [_tf.FAIL, _tf.PASS], name="rev-openai")
        rev_b = BusyOnceReviewer("google", [_tf.PASS], name="rev-google")
        flow = self.t.flow(review_families=2, review_parallel=True)
        flow.review_agents = [rev_a, rev_b]
        self.writer_scripts(_tf.FIX, TIDY)
        self.assertEqual(flow.run_once(), [(_rr.TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.writer.started), 2)
        self.assertEqual(rev_b.calls, 2)

    def test_rubrics_note_is_shown_on_round_one_only_not_on_rework_delta_rounds(self) -> None:
        (self.t.origin / ".github" / "ai-review.md").write_text("# AI Review Rules\n", encoding="utf-8")
        _tf.git(self.t.origin, "add", ".github/ai-review.md")
        _tf.git(self.t.origin, "commit", "-qm", "add rubrics")
        self.t.review_agent.answers = [_tf.FAIL, _tf.PASS]
        self.writer_scripts(_tf.FIX, TIDY)
        flow = self.declare_rubrics(".github/ai-review.md")
        self.assertEqual(flow.run_once(), [(_rr.TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.review_agent.seen), 2)
        note = RUBRICS_NOTE.format(files="- .github/ai-review.md").strip()
        self.assertIn(note, self.t.review_agent.seen[0].instructions)
        self.assertNotIn("Repository review rubrics:", self.t.review_agent.seen[1].instructions)
        self.assertNotIn("as high severity", RUBRICS_NOTE)  # a rule breach is judged by impact, not raised to high

    def declare_rubrics(self, *patterns: str) -> TicketFlow:
        """A flow whose repository declares ``patterns`` as its review rubrics (option context.rubrics)."""
        flow = self.t.flow()
        flow.repos = {_tf.REPO: dataclasses.replace(flow.repos[_tf.REPO], context_rubrics=patterns)}
        self.t.reviewer.rubrics = patterns
        return flow

    def test_an_undeclared_rubrics_directory_changes_nothing(self) -> None:
        # Which files are a repository's rubrics is its declaration (option context.rubrics), never a path the gate
        # guesses: a directory of that name in a repository that declares none is just a directory.
        rubric = self.t.origin / ".github" / "review-rubrics" / "scope.md"
        rubric.parent.mkdir(parents=True, exist_ok=True)
        rubric.write_text("# Scope rubric\n", encoding="utf-8")
        _tf.git(self.t.origin, "add", ".github/review-rubrics/scope.md")
        _tf.git(self.t.origin, "commit", "-qm", "add review-rubrics dir")
        self.t.review_agent.answers = [_tf.PASS]
        self.writer_scripts(_tf.FIX)
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(_rr.TICKET, Step.PUBLISHED)])
        self.assertNotIn("review-rubrics", self.t.writer.started[0].instructions)
        self.assertNotIn("Repository review rubrics:", self.t.review_agent.seen[0].instructions)

    def test_declared_rubric_glob_reaches_writer_and_reviewer(self) -> None:
        rubric = self.t.origin / ".github" / "review-rubrics" / "scope.md"
        rubric.parent.mkdir(parents=True, exist_ok=True)
        rubric.write_text("# Scope rubric\n", encoding="utf-8")
        _tf.git(self.t.origin, "add", ".github/review-rubrics/scope.md")
        _tf.git(self.t.origin, "commit", "-qm", "add review-rubrics dir")
        self.t.review_agent.answers = [_tf.PASS]
        self.writer_scripts(_tf.FIX)
        flow = self.declare_rubrics(".github/review-rubrics/*.md")
        self.assertEqual(flow.run_once(), [(_rr.TICKET, Step.PUBLISHED)])
        self.assertIn(".github/review-rubrics/scope.md", self.t.writer.started[0].instructions)
        note = RUBRICS_NOTE.format(files="- .github/review-rubrics/scope.md").strip()
        self.assertIn(note, self.t.review_agent.seen[0].instructions)

    def test_high_risk_round_three_adjudicates_new_outside_high_finding_via_triager(self) -> None:
        outside = _rr.verdict("high", "test_calc.py:50", "new complaint on untouched file", "correctness")
        withdrawn = "F1: WITHDRAWN - untouched line outside the ticket scope"
        triager = _tf.ScriptedReviewer("google", [withdrawn], name="triager-agy")
        self.t.review_agent.answers = [
            _tf.FAIL,
            _rr.verdict("high", "calc.py:1", "still wrong in round 2", "correctness"),
            outside,
        ]
        self.writer_scripts(_tf.FIX, TIDY, TIDY + " && echo '# r3' >> calc.py")
        flow = self.t.flow(review_families_high_risk=1)
        flow.triagers = [triager]
        flow._high_risk = lambda paths, cfg, risks=(): True  # type: ignore[method-assign]
        self.assertEqual(flow.run_once(), [(_rr.TICKET, Step.PUBLISHED)])
        self.assertEqual(len(triager.seen), 1)
        decisions = [
            e.payload
            for e in self.ledger.events(kind=EventKind.GATE_DECISION)
            if e.payload.get("decision") == "late_new_high_adjudicated"
        ]
        self.assertEqual(len(decisions), 1)
        self.assertEqual(decisions[0]["by"], "triager-agy")
        self.assertEqual(decisions[0]["withdrawn"], 1)


if __name__ == "__main__":
    unittest.main()
