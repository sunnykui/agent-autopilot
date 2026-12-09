"""From review round 2, only high findings (and checklist categories) block: every medium finding is a follow-up on
the pull request, not another rework round (review.limit_to_delta ``late``; 2026-12-08: tickets took 10 and 12 rounds
of ever new findings, then 5-6 rounds of medium "correctness" and same-file findings with nothing lowered)."""

from __future__ import annotations

import unittest

from autopilot.gate.flow import Step
from autopilot.gate.review import FOLLOW_UP, LATE_ROUND, Delta, Finding, Prior, limit_to_delta
from tests.test_flow import FAIL, FIX, PASS, REPO
from tests.test_review_rounds import TICKET, Rounds, verdict

TIDY = FIX + " && echo '# tidy' >> calc.py"  # appended again on every run: each rework is a new head


class LateLimitTest(unittest.TestCase):
    def test_a_late_round_lowers_every_medium_finding_and_keeps_high_and_checklist(self) -> None:
        delta = Delta({"a.py": frozenset({1})})
        earlier = [Prior("fam", Finding("medium", "b.py:3", "old", "tests"))]
        found = [
            Finding("medium", "a.py:1", "new, in the changed code", "edge_cases"),
            Finding("medium", "c.py", "new, about the tests", "tests"),
            Finding("medium", "b.py:9", "the earlier one again", "tests"),
            Finding("medium", "d.py", "a wrong result", "correctness"),
            Finding("high", "e.py", "breaks the build", "other"),
            Finding("medium", "f.py", "a checklist answer", "security"),
        ]
        out, lowered = limit_to_delta(found, delta, earlier, frozenset({"security"}), late=True)
        self.assertEqual([f.severity for f in out], ["low", "low", "low", "low", "high", "medium"])
        self.assertEqual(lowered, 4)
        self.assertTrue(all(f.message.startswith(FOLLOW_UP) for f in out[:4]))
        early, _ = limit_to_delta(found, delta, earlier, frozenset({"security"}))
        # Before the late rounds, as before: the same-file repeat and correctness block, the rest by where it is.
        self.assertEqual([f.severity for f in early], ["medium", "medium", "medium", "medium", "high", "medium"])

    def test_security_and_a_defect_back_from_an_older_round_are_follow_ups_too_when_late(self) -> None:
        # The owner, 2026-12-08: no medium back door in late rounds. A real security hole is a high finding.
        delta = Delta({"a.py": frozenset({1})})
        found = [Finding("medium", "a.py:1", "token in the log", "security"),
                 Finding("medium", "g.py", "back again", "edge_cases")]  # fmt: skip
        older = [Prior("fam", Finding("medium", "g.py:4", "first seen in round 1", "edge_cases"))]
        out, lowered = limit_to_delta(found, delta, older, late=True, raised=older)
        self.assertEqual([f.severity for f in out], ["low", "low"])
        self.assertEqual(lowered, 2)

    def test_with_no_reviewed_head_before_a_late_round_every_medium_is_a_follow_up(self) -> None:
        found = [Finding("medium", "a.py:1", "token in the log", "security"),
                 Finding("medium", "b.py", "misses the empty input", "edge_cases"),
                 Finding("high", "c.py", "deletes user data", "correctness")]  # fmt: skip
        out, lowered = limit_to_delta(found, None, [], late=True)
        self.assertEqual([f.severity for f in out], ["low", "low", "high"])
        self.assertEqual(lowered, 2)


class ApprovalTextTest(unittest.TestCase):
    def test_control_and_format_characters_never_reach_a_signed_request(self) -> None:
        from autopilot.gate.approvals import ApprovalError, _clean

        for trick in ("a\rb", "a\x1b[2Kb", "a\x9bb", "a\u202eb", "a\u200bb", "a\u2028b", "a\x00b"):
            with self.assertRaises(ApprovalError, msg=repr(trick)):
                _clean(trick, "what")
        self.assertEqual(_clean("resume o/r#7: 修复登录", "what"), "resume o/r#7: 修复登录")


class InertTest(unittest.TestCase):
    def test_reviewer_words_cannot_close_mention_or_link_on_the_pull_request(self) -> None:
        from autopilot.gate.flow import _inert
        from autopilot.gate.text import closing_keyword

        text = _inert("this fixes #12 and closes https://github.com/o/r/issues/3 @team\n## [x](y) `z` GH-4")
        self.assertFalse(closing_keyword(text))
        self.assertNotIn("@team", text)
        self.assertNotIn("\n", text)
        for raw in ("](", "`", "://", "#1"):
            self.assertNotIn(raw, text)


class LateRoundFlowTest(Rounds):
    def test_new_medium_findings_stop_blocking_at_round_two_and_reach_the_pull_request(self) -> None:
        # 2026-12-08: with round 3 two tickets still took 6 and 10 rounds of ever narrower test viewports.
        self.assertEqual(LATE_ROUND, 2)
        self.t.review_agent.answers = [
            FAIL,
            verdict("medium", "calc.py", "another viewport @someone did not try; fixes #12 only half", "edge_cases"),
        ]
        self.writer_scripts(FIX, TIDY)
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.review_agent.seen), 2)
        self.assertIn("do not invent narrower boundary cases", self.t.review_agent.seen[1].instructions)
        for task in self.t.review_agent.seen:  # every round reads from the diff outwards, not the whole repository
            self.assertIn("Do not scan the whole repository", task.instructions)
        body = self.forge.bodies[(REPO, 1)]
        self.assertIn("Follow-ups the review raised late", body)
        self.assertIn("calc.py: another viewport @\u200bsomeone did not try", body)  # nobody is notified
        self.assertNotIn("fixes #12", body)  # the code host would refuse the body

    def test_a_tests_finding_in_round_two_is_a_follow_up_too(self) -> None:
        self.t.review_agent.answers = [
            FAIL, verdict("medium", "test_calc.py", "the test would also pass on the base", "tests"),
        ]
        self.writer_scripts(FIX, TIDY)
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.review_agent.seen), 2)
        self.assertIn("the test would also pass on the base", self.forge.bodies[(REPO, 1)])

    def test_a_medium_correctness_finding_in_a_late_round_is_a_follow_up(self) -> None:
        self.t.review_agent.answers = [
            FAIL,
            verdict("medium", "calc.py", "wrong for negative numbers", "correctness"),
            PASS,
        ]
        self.writer_scripts(FIX, TIDY)
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.review_agent.seen), 2)
        self.assertIn("wrong for negative numbers", self.forge.bodies[(REPO, 1)])

    def test_a_high_finding_still_blocks_a_late_round(self) -> None:
        self.t.review_agent.answers = [
            FAIL,
            verdict("high", "calc.py", "returns the wrong sum", "correctness"),
            PASS,
        ]
        self.writer_scripts(FIX, TIDY, TIDY)
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.review_agent.seen), 3)
        self.assertNotIn("Follow-ups", self.forge.bodies[(REPO, 1)])

    def test_the_first_round_still_blocks_on_medium_findings(self) -> None:
        self.t.review_agent.answers = [
            verdict("medium", "calc.py", "misses the empty input", "edge_cases"), PASS,
        ]
        self.writer_scripts(FIX, TIDY)
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.review_agent.seen), 2)


if __name__ == "__main__":
    unittest.main()
