"""From review round 3, a new medium finding (not about correctness) is a follow-up on the pull request, not another
rework round (review.limit_to_delta ``late``; 2026-12-08: tickets took 10 and 12 rounds of ever new findings)."""

from __future__ import annotations

import unittest

from autopilot.gate.flow import Step
from autopilot.gate.review import FOLLOW_UP, LATE_ROUND, Delta, Finding, Prior, limit_to_delta
from tests.test_flow import FAIL, FIX, PASS, REPO
from tests.test_review_rounds import TICKET, Rounds, verdict

TIDY = FIX + " && echo '# tidy' >> calc.py"  # appended again on every run: each rework is a new head


class LateLimitTest(unittest.TestCase):
    def test_a_late_round_lowers_new_medium_findings_but_not_correctness_repeats_or_high(self) -> None:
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
        self.assertEqual([f.severity for f in out], ["low", "low", "medium", "medium", "high", "medium"])
        self.assertEqual(lowered, 2)
        self.assertTrue(out[0].message.startswith(FOLLOW_UP))
        early, _ = limit_to_delta(found, delta, earlier, frozenset({"security"}))
        self.assertEqual([f.severity for f in early][:2], ["medium", "medium"])  # before round 3: as before

    def test_security_is_never_a_follow_up_and_a_defect_back_from_an_older_round_still_blocks(self) -> None:
        delta = Delta({"a.py": frozenset({1})})
        found = [Finding("medium", "a.py:1", "token in the log", "security"),
                 Finding("medium", "g.py", "back again", "edge_cases")]  # fmt: skip
        older = [Prior("fam", Finding("medium", "g.py:4", "first seen in round 1", "edge_cases"))]
        out, lowered = limit_to_delta(found, delta, [], late=True, raised=older)
        self.assertEqual([f.severity for f in out], ["medium", "medium"])
        self.assertEqual(lowered, 0)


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
    def test_ever_new_medium_findings_stop_blocking_at_round_three_and_reach_the_pull_request(self) -> None:
        self.assertEqual(LATE_ROUND, 3)
        self.t.review_agent.answers = [
            FAIL,
            verdict("medium", "test_calc.py", "the test would also pass on the base", "tests"),
            verdict("medium", "calc.py", "another viewport @someone did not try; fixes #12 only half", "edge_cases"),
        ]
        self.writer_scripts(FIX, TIDY)
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.review_agent.seen), 3)
        body = self.forge.bodies[(REPO, 1)]
        self.assertIn("Follow-ups the review raised late", body)
        self.assertIn("calc.py: another viewport @​someone did not try", body)  # nobody is notified
        self.assertNotIn("the test would also pass on the base", body)  # fixed in round 3: no follow-up

    def test_a_new_correctness_finding_still_blocks_a_late_round(self) -> None:
        self.t.review_agent.answers = [
            FAIL,
            verdict("medium", "test_calc.py", "the test would also pass on the base", "tests"),
            verdict("medium", "calc.py", "wrong for negative numbers", "correctness"),
            PASS,
        ]
        self.writer_scripts(FIX, TIDY)
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.review_agent.seen), 4)
        self.assertNotIn("Follow-ups", self.forge.bodies[(REPO, 1)])


if __name__ == "__main__":
    unittest.main()
