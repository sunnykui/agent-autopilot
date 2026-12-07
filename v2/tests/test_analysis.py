"""The analysis before work: what counts as an answer (gate/analysis.py)."""

from __future__ import annotations

import json
import unittest

from autopilot.gate.analysis import PROMPT, Analysis, parse, text_key


def answer(**fields: object) -> str:
    value: dict[str, object] = {"verdict": "ready", "reasons": [], "suggestion": "", "plan": "p", "files": ["a.ts"],
             "cases": [{"case": "a 390x844 phone shows the button", "check": "browser"}]}  # fmt: skip
    value.update(fields)
    return "I read the code.\n" + json.dumps(value)


class AnalysisTest(unittest.TestCase):
    def test_a_ready_answer_carries_its_plan_and_cases(self) -> None:
        found = parse(answer())
        assert found is not None
        self.assertEqual((found.verdict, found.files, found.cases[0].check), ("ready", ("a.ts",), "browser"))
        self.assertIn("[browser] a 390x844 phone shows the button", found.for_writer())
        self.assertEqual(Analysis.from_fact(found.to_fact()), found)

    def test_what_is_not_an_answer(self) -> None:
        for bad in (
            "no json",
            answer(verdict="maybe"),
            answer(verdict="blocked", reasons=[]),  # a block says why
            answer(cases=[]),  # ready says what will prove it
            answer() + "\nmore text after the object",
            answer(cases=5),  # a wrong type is no answer (not a crash)
            answer(cases={"case": "x"}),
        ):
            with self.subTest(bad=bad[-60:]):
                self.assertIsNone(parse(bad))

    def test_an_unknown_check_kind_is_read_as_review(self) -> None:
        found = parse(answer(cases=[{"case": "x", "check": "vibes"}]))
        assert found is not None
        self.assertEqual(found.cases[0].check, "review")

    def test_the_text_key_follows_any_edit(self) -> None:
        self.assertNotEqual(text_key("t", "body"), text_key("t", "body "))
        self.assertNotEqual(text_key("a", "bc"), text_key("ab", "c"))

    def test_the_prompt_asks_the_two_questions_that_cost_a_day(self) -> None:
        # videoclaw #322 asked for a site built in another repository; #321's criteria could not hold for every
        # window size. Both went round after round of review instead of to the owner before any work.
        text = " ".join(PROMPT.split())
        self.assertIn("Can it be done completely in THIS repository?", text)
        self.assertIn("Do the acceptance criteria hold together?", text)


if __name__ == "__main__":
    unittest.main()
