"""What v1's review loop, risk scan and intake taught, exercised through the ticket flow (SPEC §5)."""

from __future__ import annotations

import time
import unittest
from typing import Any
from unittest import mock

from autopilot.gate import checklist, seeds
from autopilot.gate.flow import MAX_REVIEWER_FAULTS, RepoConfig, Step
from autopilot.gate.mirror import GitError
from autopilot.gate.report import Reports
from autopilot.gate.retro import GIVEN, LESSON
from autopilot.kernel.interfaces import CheckState
from autopilot.kernel.ledger import EventKind
from autopilot.kernel.states import State
from autopilot.plugins.fakes import FakeNotifier
from tests import test_flow
from tests.test_flow import FAIL, FIX, PASS, REPO, ScriptedReviewer

GARBAGE = "I looked at it and it seems fine."  # no verdict object: the reviewer itself failed
TICKET = "o/r#1"


class FlowCase(unittest.TestCase):
    """The harness of test_flow, used by composition so that its own tests are not run twice."""

    def setUp(self) -> None:
        self.h = test_flow.FlowTest("test_issue_to_merge")
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)

    def decisions(self, name: str) -> list[dict[str, object]]:
        return [e.payload for e in self.h.ledger.events(kind=EventKind.GATE_DECISION)
                if e.payload.get("decision") == name]  # fmt: skip


class ReviewerFaultTest(FlowCase):
    def test_a_reviewer_that_fails_once_is_asked_again_before_it_counts_as_a_fault(self) -> None:
        h = self.h
        h.review_agent.answers = [GARBAGE, PASS]
        self.assertEqual(h.flow().run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(h.review_agent.seen), 2)  # the one failure and the one retry
        self.assertEqual(len(self.decisions("reviewer_fault")), 1)  # recorded, so it shows in the numbers
        self.assertIn(h.ledger.facts(TICKET).get("reviewer_faults"), (0, None))  # but it was no fault of the ticket's

    def test_a_reviewer_that_keeps_failing_is_retried_once_per_pass_and_then_goes_to_the_owner(self) -> None:
        h = self.h
        h.review_agent.answers = [GARBAGE]
        flow = h.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual(len(h.review_agent.seen), 2)  # asked, then once more, never a third time in the pass
        self.assertIs(h.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)
        self.assertEqual(h.ledger.facts(TICKET).get("reviewer_faults"), 1)
        self.assertEqual(h.ledger.ticket(TICKET).wake, f"at:{int(h.now[0]) + 60}")
        for _ in range(MAX_REVIEWER_FAULTS - 1):
            h.now[0] += 10**6
            flow.run_once()
        self.assertIs(h.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertEqual(len(h.review_agent.seen), 2 * MAX_REVIEWER_FAULTS)

    def test_when_one_of_two_families_fails_the_other_keeps_its_verdict_and_nothing_is_pushed(self) -> None:
        h = self.h
        h.writer.script = FIX + " && mkdir -p auth && echo 'LEVEL = 1' > auth/level.py"  # a high-risk folder
        first = h.review_agent
        second = ScriptedReviewer("fam-third", [GARBAGE], name="second")
        flow = h.flow()
        flow.review_agents = [first, second]
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual(h.forge.pulls, {})  # two families are needed: one pass is not enough to push
        passed = [e.payload["family"] for e in h.ledger.events(kind=EventKind.EVIDENCE, ticket_id=TICKET)
                  if e.payload.get("kind") == "review" and e.payload.get("verdict") == "pass"]  # fmt: skip
        self.assertEqual(passed, ["other-family"])  # the family that finished keeps what it said
        second.answers = [PASS]
        h.now[0] += 10**6
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(first.seen), 1)  # only the missing family was asked again
        self.assertEqual(len(h.forge.pulls), 1)

    def test_findings_for_every_instance_and_the_writer_told_to_fix_the_class(self) -> None:
        h = self.h
        h.review_agent.answers = [FAIL, PASS]
        h.writer.script = FIX + " && echo '# tidy' >> calc.py"
        h.flow().run_once()
        asked = h.review_agent.seen[0].instructions
        self.assertIn("Report every instance of a problem class, not just the first.", asked)
        redo = h.writer.started[1]
        self.assertIn("Fix all of this, every instance", redo.instructions)
        self.assertIn("calc.py: wrong", " ".join(redo.hints))  # and the findings themselves, all of them


class IntakeTest(FlowCase):
    def test_an_issue_still_open_only_because_acceptance_is_pending_is_not_claimed_again(self) -> None:
        h = self.h
        flow = h.flow()
        flow.repos = {REPO: RepoConfig(REPO, assignee="me", delivers=True)}  # delivery closes it, not the gate
        flow.run_once()
        h.forge.checks[(REPO, h.head_of(TICKET))] = CheckState.PASSED
        flow.run_once()
        self.assertIs(h.ledger.ticket(TICKET).state, State.MERGED)
        self.assertEqual([i.number for i in h.forge.issues(REPO, assignee="me")], [1])  # still open, still ours
        before = len(h.ledger.events())
        for _ in range(3):
            self.assertIsNone(flow.intake(flow.repos[REPO]))
            h.now[0] += 4000
            flow.run_once()
        self.assertIs(h.ledger.ticket(TICKET).state, State.MERGED)
        self.assertEqual(len(h.writer.started), 1)  # no new writer run
        self.assertEqual(h.ledger.tickets(State.CLAIMED, State.RUNNING, State.ELIGIBLE), [])
        self.assertEqual(len(h.ledger.events()), before)  # not one more event for it


class RiskScanTest(FlowCase):
    def test_a_scan_that_cannot_look_waits_and_stores_no_verdict_then_is_redone_next_pass(self) -> None:
        h = self.h
        flow = h.flow()
        flow.run_once()
        h.forge.checks[(REPO, h.head_of(TICKET))] = CheckState.PASSED
        with mock.patch("autopilot.gate.irreversible.added_lines", side_effect=GitError("cat-file failed")):
            self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(h.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)  # a wait, not the owner's problem
        self.assertFalse(any(w.startswith("merge") for w in h.forge.writes))
        latest = h.ledger.latest_evidence(TICKET, h.head_of(TICKET))
        self.assertNotIn(("approval", "irreversible"), latest)  # nothing permanent says "irreversible"
        self.assertIn("could not scan the change", self.last_reason())
        h.now[0] += 10**6
        self.assertEqual(flow.run_once(), [(TICKET, Step.MERGED)])  # the next pass looks again and the change goes on

    def last_reason(self) -> str:
        return str(self.h.ledger.events(kind=EventKind.TICKET, ticket_id=TICKET)[-1].payload.get("reason"))


class SeedsInFlowTest(FlowCase):
    def test_a_finished_ticket_installs_the_seeds_and_counts_the_ones_its_lines_trigger(self) -> None:
        h = self.h
        h.writer.script = FIX + " && echo '# if message == \"success\": done()' >> calc.py"
        flow = h.flow()
        flow.run_once()
        h.forge.checks[(REPO, h.head_of(TICKET))] = CheckState.PASSED
        flow.run_once()  # merged
        flow.run_once()  # retrospective: seeds, then the hits
        self.assertEqual(len(checklist.entries(h.ledger, REPO)), 11)  # the defaults declare high-risk folders
        by_check = {e.check: e for e in checklist.entries(h.ledger, REPO)}
        message_rule = by_check[next(s.check for s in seeds.GENERIC if s.slug == "status-from-message-text")]
        always_rule = by_check[next(s.check for s in seeds.GENERIC if s.slug == "every-issue-item-present")]
        billing_rule = by_check[next(s.check for s in seeds.GENERIC if s.slug == "billing-idempotent-generation")]
        self.assertEqual(checklist.stats(h.ledger, message_rule).hits, 1)
        self.assertEqual(checklist.stats(h.ledger, always_rule).hits, 1)
        self.assertEqual(checklist.stats(h.ledger, billing_rule).hits, 0)  # calc.py is in none of the folders
        self.assertEqual(checklist.required(h.ledger, REPO, ["calc.py"]), [])  # report only: nothing is asked


class WriterLessonsTest(FlowCase):
    def lessons(self, *lessons: tuple[str, str, str, str]) -> None:
        for category, scope, text, source in lessons:  # oldest first
            self.h.ledger.record(EventKind.FACT, "retro", {LESSON: {
                "repo": REPO, "category": category, "scope": scope, "text": text, "source": source}})  # fmt: skip

    def given(self, run: int = 0) -> list[str]:
        hints = "\n".join(self.h.writer.started[run].hints)
        if "Lessons from earlier tickets" not in hints:
            return []
        block = hints.split("Lessons from earlier tickets in this repository:\n", 1)[1].split("\n\n", 1)[0]
        return [line for line in block.splitlines() if line.startswith("- ")]

    def test_a_writer_gets_only_lessons_about_where_it_works_and_whole_repo_ones_learned_twice(self) -> None:
        h = self.h
        self.lessons(("tests", "", "general once", "o/r#9"), ("tests", "api", "about api", "o/r#9"),
                     ("scope", "", "scope one", "o/r#7"), ("scope", "", "scope two", "o/r#8"),
                     ("tests", "web/e2e", "about e2e", "o/r#9"), ("tests", "web", "about web", "o/r#9"),
                     ("tests", "", "general again", "o/r#9"))  # fmt: skip
        flow = h.flow()
        with mock.patch.object(type(flow), "_writer_scope", return_value=["web/e2e/a.spec.ts", "calc.py"]):
            flow.run_once()
        # api is not where this round works; "tests" whole-repository advice came from one ticket only.
        self.assertEqual(self.given(), ["- [tests] web/e2e: about e2e", "- [tests] web: about web",
                                        "- [scope] whole repository: scope two"])  # fmt: skip
        given: list[Any] = [e.payload[GIVEN] for e in h.ledger.events(kind=EventKind.FACT, ticket_id=TICKET)
                            if GIVEN in e.payload]  # fmt: skip
        self.assertEqual(len(given), 1)  # one fact for the one round
        self.assertEqual(len(given[0]), 3)
        self.assertTrue(all(isinstance(x, str) and len(x) == 12 for x in given[0]))

    def test_a_round_whose_files_are_unknown_gets_only_whole_repo_lessons_learned_twice(self) -> None:
        h = self.h
        self.lessons(("tests", "api", "about api", "o/r#9"), ("scope", "", "one", "o/r#7"),
                     ("scope", "", "two", "o/r#8"))  # fmt: skip
        flow = h.flow()
        with mock.patch.object(type(flow), "_writer_scope", return_value=[]):
            flow.run_once()
        self.assertEqual(self.given(), ["- [scope] whole repository: two", "- [scope] whole repository: one"])

    def test_no_lesson_that_fits_gives_none_and_records_none(self) -> None:
        h = self.h
        self.lessons(("tests", "api", "about api", "o/r#9"), ("scope", "", "once", "o/r#7"))
        flow = h.flow()
        with mock.patch.object(type(flow), "_writer_scope", return_value=["web/a.ts"]):
            flow.run_once()
        self.assertEqual(self.given(), [])
        self.assertFalse(any(GIVEN in e.payload for e in h.ledger.events(kind=EventKind.FACT, ticket_id=TICKET)))


class ReportFilterTest(FlowCase):
    def test_a_ticket_whose_issue_was_closed_is_not_listed_as_waiting_for_the_owner(self) -> None:
        h = self.h
        flow = h.flow()
        h.ledger.create_ticket(TICKET, REPO)
        h.ledger.record(EventKind.FACT, TICKET, {"issue": 1})
        for state in (State.CLAIMED, State.RUNNING, State.EXHAUSTED):
            h.ledger.move_ticket(TICKET, state, reason="review rounds or writer runs used up", slot_limit=9)
        reports = Reports(h.ledger, flow, FakeNotifier(), clock=lambda: time.time())
        self.assertIn(f"- {TICKET} ｜ 争议拍板（轮次用尽）", reports.daily())
        h.forge.closed_issues.add((REPO, 1))
        flow._views = {}  # the next pass reads the issue again
        self.assertEqual(flow.issue_gone(TICKET), "its issue was closed")
        self.assertNotIn(f"- {TICKET} ｜", reports.daily())

    def test_a_merged_ticket_is_still_listed_whatever_its_issue_says(self) -> None:
        h = self.h
        flow = h.flow()
        flow.run_once()
        h.forge.checks[(REPO, h.head_of(TICKET))] = CheckState.PASSED
        flow.run_once()
        h.forge.closed_issues.add((REPO, 1))
        self.assertEqual(flow.issue_gone(TICKET), "")  # after the merge the owner's part may still be open


if __name__ == "__main__":
    unittest.main()
