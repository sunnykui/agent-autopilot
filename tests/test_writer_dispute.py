"""A writer that disagrees with its feedback, the adjudicator, the owner's notice, and delta rework rounds."""

from __future__ import annotations

import unittest

from autopilot.gate import diagnosis
from autopilot.gate.flow import Step
from autopilot.gate.review import Delta, Finding, limit_to_delta
from autopilot.kernel.interfaces import AgentResult, Budget, CheckState, FailedCheck, Sandbox, TaskPackage
from autopilot.kernel.ledger import EventKind
from autopilot.kernel.states import State
from tests.test_flow import FAIL, FIX, PASS, REPO
from tests.test_review_rounds import TICKET, Rounds, verdict

DISPUTE = "I left it as it is.\nDISPUTE: calc.py: wrong — add() already returns a + b, see calc.py line 2"
UPHELD = "F1: UPHELD - the second operand is still wrong for negative numbers"
WITHDRAWN = "F1: WITHDRAWN - add() returns a + b; nothing is wrong"


class ParseTest(unittest.TestCase):
    def test_dispute_lines_are_read_from_the_end_of_the_message(self) -> None:
        text = "Done.\nDISPUTE: first — because x\n\nDISPUTE: second — because y\n"
        self.assertEqual(diagnosis.writer_disputes(text), ["first — because x", "second — because y"])

    def test_a_dispute_in_a_sentence_or_far_up_is_none(self) -> None:
        self.assertEqual(diagnosis.writer_disputes("I will not DISPUTE: this.\nok"), [])
        far = "DISPUTE: old — x\n" + "\n".join(f"line {n}" for n in range(30))
        self.assertEqual(diagnosis.writer_disputes(far), [])

    def test_at_most_five_each_cut(self) -> None:
        text = "\n".join(f"DISPUTE: p{n} — {'x' * 900}" for n in range(8))
        found = diagnosis.writer_disputes(text)
        self.assertEqual(len(found), diagnosis.MAX_DISPUTES)
        self.assertTrue(all(len(d) <= diagnosis.DISPUTE_CHARS for d in found))


class DisputeFlowTest(Rounds):
    def disputing_writer(self, *, nothing_after: int = 1) -> None:
        """The first run fixes; runs 2..``nothing_after`` change nothing and say DISPUTE; later ones change."""
        writer, original = self.t.writer, self.t.writer.run

        def run(sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
            n = len(writer.started)
            writer.script = FIX if n == 0 else ("true" if n <= nothing_after else FIX + " && echo '# tidy' >> calc.py")
            writer.final_text = "Done." if n == 0 else (DISPUTE if n <= nothing_after else "Fixed it.")
            return original(sandbox, task, budget)

        writer.run = run  # type: ignore[method-assign]

    def test_a_withdrawn_finding_does_not_go_to_the_owner_or_block_again(self) -> None:
        self.disputing_writer()
        self.t.review_agent.answers = [FAIL, WITHDRAWN]
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.review_agent.seen), 2)  # the review and the adjudication: no third look
        self.assertEqual(len(self.t.writer.started), 2)
        self.assertIn("calc.py: wrong", self.t.review_agent.seen[1].instructions)  # the finding it judges
        self.assertIn("add() already returns a + b", self.t.review_agent.seen[1].instructions)  # the dispute
        head = self.t.head_of(TICKET)
        self.assertEqual(self.ledger.review_families_passed(TICKET, head), {"other-family"})
        self.assertEqual(flow._open_findings(TICKET, head), [])
        self.assertFalse([n for n in self.t.notifier.sent if "waiting_human" in n.dedupe_key])
        costs = [e.payload["stage"] for e in self.ledger.events(kind=EventKind.COST)]
        self.assertIn("adjudicate", costs)
        self.assertEqual(flow._rounds(TICKET), 1)  # the adjudication is no review round

    def test_a_dispute_after_a_catch_up_sync_is_still_adjudicated(self) -> None:
        # Review of 267f40e: the base moved during the review, the writer round began with a sync to a new head,
        # and the dispute found no review round of that head: it went to the owner instead of the adjudicator.
        from tests.test_flow import git

        self.disputing_writer()
        self.t.review_agent.answers = [FAIL, WITHDRAWN]
        review = self.t.review_agent.run

        def moving(sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
            if not self.t.review_agent.seen:
                (self.t.origin / "README.md").write_text("other work\n")
                git(self.t.origin, "add", "-A")
                git(self.t.origin, "commit", "-qm", "other work")
            return review(sandbox, task, budget)

        self.t.review_agent.run = moving  # type: ignore[method-assign]
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(self.ledger.facts(TICKET)["base"], git(self.t.origin, "rev-parse", "HEAD"))
        self.assertEqual(len(self.t.review_agent.seen), 2)  # the review and the adjudication
        self.assertFalse([n for n in self.t.notifier.sent if "waiting_human" in n.dedupe_key])

    def test_an_upheld_finding_goes_back_to_the_writer_with_the_reasoning(self) -> None:
        self.disputing_writer()
        self.t.review_agent.answers = [FAIL, UPHELD, PASS]
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        third = self.t.writer.started[2]
        self.assertIn("still wrong for negative numbers", " ".join((third.instructions, *third.hints)))
        self.assertIn("calc.py: wrong", " ".join(third.hints))

    def test_upheld_and_a_writer_that_again_changes_nothing_goes_to_the_owner_with_everything(self) -> None:
        self.disputing_writer(nothing_after=2)
        self.t.review_agent.answers = [FAIL, UPHELD, PASS]
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual(len(self.t.review_agent.seen), 2)  # one adjudication per head
        self.assertEqual(len(self.t.writer.started), 3)
        body = self.t.notifier.sent[-1].body
        self.assertIn("calc.py: wrong", body)  # the open finding
        self.assertIn("add() already returns a + b", body)  # what the writer said
        self.assertIn("UPHELD", body)  # and the adjudicator's verdict
        self.assertIn("negative numbers", body)
        self.assertLess(len(body), 4000)

    def test_an_unparseable_adjudication_counts_as_upheld(self) -> None:
        self.disputing_writer()
        self.t.review_agent.answers = [FAIL, "I think the writer is right, probably.", PASS]
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.writer.started), 3)  # sent back, not waved through

    def test_a_dispute_about_ci_is_not_adjudicated(self) -> None:
        self.writer_scripts(FIX, "true")
        self.t.writer.final_text = DISPUTE
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        head = self.t.head_of(TICKET)
        self.forge.checks[(REPO, head)] = CheckState.FAILED
        self.forge.failures[(REPO, head)] = [FailedCheck("ci / test", "FAILED tests/test_x.py::test_y - boom\n")]
        seen = len(self.t.review_agent.seen)
        flow.run_once()
        self.assertEqual(len(self.t.review_agent.seen), seen)  # tests are facts: nobody judges them
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertIn("ci / test", self.t.notifier.sent[-1].body)
        self.assertIn("add() already returns a + b", self.t.notifier.sent[-1].body)

    def test_a_writer_that_changed_nothing_without_a_dispute_tells_the_owner_what_was_open(self) -> None:
        self.t.review_agent.answers = [verdict("high", "calc.py", "wrong"), PASS]
        self.writer_scripts(FIX, "true")
        self.t.writer.final_text = "I could not find a way."
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        body = self.t.notifier.sent[-1].body
        self.assertIn("changed nothing", body)
        self.assertIn("[high] calc.py: wrong", body)
        self.assertIn("I could not find a way", body)

    def test_the_exhausted_notice_names_the_findings_that_blocked(self) -> None:
        self.t.review_agent.answers = [verdict("high", "calc.py:2", "overflow when both are large")]
        self.writer_scripts(FIX, FIX + " && echo '# a' >> calc.py", FIX + " && echo '# b' >> calc.py")
        flow = self.t.flow(max_rounds=2)
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.EXHAUSTED)
        self.assertIn("overflow when both are large", self.t.notifier.sent[-1].body)


class ReworkDeltaTest(Rounds):
    TIDY = FIX + " && echo '# tidy' >> calc.py"

    def test_a_rework_round_shows_only_what_changed_and_the_open_findings(self) -> None:
        self.t.review_agent.answers = [FAIL, PASS]
        self.writer_scripts(FIX, self.TIDY)
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        first, second = (task.instructions for task in self.t.review_agent.seen)
        self.assertIn("+    return a + b", first)
        self.assertNotIn("+    return a + b", second)  # not sent again
        self.assertIn("+# tidy", second)
        self.assertIn("other-family, high, calc.py: wrong", second)  # the open finding

    def test_a_round_after_the_base_moved_or_for_a_new_reviewer_is_full(self) -> None:
        self.t.review_agent.answers = [FAIL, PASS]
        self.writer_scripts(FIX, self.TIDY)
        flow = self.t.flow()
        flow.run_once()
        earlier = next(str(e.payload["head_sha"]) for e in self.ledger.events(kind=EventKind.EVIDENCE)
                       if e.payload.get("kind") == "review")  # fmt: skip
        base = str(self.ledger.facts(TICKET)["base"])
        self.assertTrue(flow._rework_only(TICKET, earlier, "other-family", base))
        self.assertFalse(flow._rework_only(TICKET, earlier, "other-family", "0" * 40))  # the base moved
        self.assertFalse(flow._rework_only(TICKET, earlier, "never-saw-it", base))
        self.assertFalse(flow._rework_only(TICKET, "", "other-family", base))

    def test_a_medium_correctness_finding_is_never_lowered_by_the_delta(self) -> None:
        delta = Delta({"a.py": frozenset({1})})
        found = [Finding("medium", "b.py:50", "wrong result", "correctness"),
                 Finding("medium", "b.py:50", "slow", "complexity")]  # fmt: skip
        out, lowered = limit_to_delta(found, delta, [])
        self.assertEqual([f.severity for f in out], ["medium", "low"])
        self.assertEqual(lowered, 1)

    def test_a_correctness_medium_far_from_the_change_is_a_follow_up_in_a_later_round(self) -> None:
        # 2026-12-08, the owner: from round 2 only high findings (and checklist categories) block.
        self.t.review_agent.answers = [FAIL, verdict("medium", "calc.py:200", "wrong result far away"), PASS]
        self.writer_scripts(FIX, self.TIDY)
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.review_agent.seen), 2)


class AdjudicatorUnavailableTest(Rounds):
    def test_an_adjudicator_that_cannot_run_is_a_wait_not_a_failure_of_the_writer(self) -> None:
        from unittest import mock

        from autopilot.gate.review import Reviewer
        from autopilot.kernel.interfaces import SandboxBusy

        DisputeFlowTest.disputing_writer(self)  # type: ignore[arg-type]
        self.t.review_agent.answers = [FAIL]
        with mock.patch.object(Reviewer, "adjudicate", side_effect=SandboxBusy("room busy")):
            self.t.flow().run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)
        self.assertFalse([n for n in self.t.notifier.sent if "waiting_human" in n.dedupe_key])
        self.assertNotIn(self.t.head_of(TICKET), diagnosis_heads(self.ledger.facts(TICKET).get("adjudicated_heads")))


def diagnosis_heads(value: object) -> list[str]:
    return [str(v) for v in value] if isinstance(value, list) else []


class E2eWithoutAnalysisTest(unittest.TestCase):
    def test_without_an_analysis_only_a_change_to_the_site_needs_a_browser_spec(self) -> None:
        from autopilot.gate import e2e

        config = e2e.E2eConfig(specs=("apps/web/tests/e2e/**/*.spec.ts",), strip_prefix="apps/web/")
        self.assertTrue(e2e.needs_spec(None, config, unanalysed=True))  # what the writer is told
        self.assertTrue(e2e.needs_spec(None, config, unanalysed=True, changed=["apps/web/src/page.tsx"]))
        self.assertFalse(e2e.needs_spec(None, config, unanalysed=True, changed=["services/api/main.py"]))
        self.assertFalse(e2e.needs_spec(None, config, unanalysed=False, changed=["apps/web/src/page.tsx"]))
