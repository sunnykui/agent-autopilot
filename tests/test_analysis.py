"""The analysis before work: what counts as an answer (gate/analysis.py)."""

from __future__ import annotations

import json
import unittest

from autopilot.gate.analysis import PROMPT, ROUTE_PROMPT, RULES_SECTION, Analysis, parse, text_key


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

    def test_the_invariants_are_kept_shown_to_the_writer_and_the_reviewers_and_round_trip(self) -> None:
        found = parse(answer(invariants=["login keeps the session cookie", "  ", "orders stay idempotent"]))
        assert found is not None
        self.assertEqual(found.invariants, ("login keeps the session cookie", "orders stay idempotent"))
        for shown in (found.for_writer(), found.for_review()):
            with self.subTest(shown=shown[:30]):
                self.assertIn("- login keeps the session cookie", shown)
                self.assertIn("- orders stay idempotent", shown)
        self.assertEqual(Analysis.from_fact(found.to_fact()), found)

    def test_an_analysis_without_invariants_shows_no_invariants_section(self) -> None:
        found = parse(answer())
        assert found is not None
        self.assertEqual(found.invariants, ())
        self.assertNotIn("never break", found.for_writer() + found.for_review())

    def test_a_record_written_before_invariants_existed_loads_with_none(self) -> None:
        old = parse(answer())
        assert old is not None
        record = old.to_fact()
        del record["invariants"]  # what the ledger holds from before the field
        loaded = Analysis.from_fact(record)
        assert loaded is not None
        self.assertEqual((loaded.invariants, loaded.plan), ((), "p"))

    def test_at_most_four_invariants_are_kept(self) -> None:
        found = parse(answer(invariants=[f"path {n}" for n in range(9)]))
        assert found is not None
        self.assertEqual(len(found.invariants), 4)

    def test_the_work_order_carries_the_rules_rubrics_and_self_check_to_writer_and_reviewers(self) -> None:
        found = parse(answer(rules=["migrations are generated, never hand-written (AGENTS.md)"],
                             rubrics=[".github/review-rubrics/economy-data.md"],
                             self_check=["python3 .github/scripts/check_i18n_locales.py"]))  # fmt: skip
        assert found is not None
        writer, review = found.for_writer(), found.for_review()
        self.assertIn("- migrations are generated, never hand-written (AGENTS.md)", writer)
        self.assertIn("- migrations are generated, never hand-written (AGENTS.md)", review)
        self.assertIn(".github/review-rubrics/economy-data.md", writer)
        self.assertIn("- python3 .github/scripts/check_i18n_locales.py", writer)
        self.assertNotIn("check_i18n_locales", review)  # the reviewers judge the change, not the writer's commands
        self.assertEqual(Analysis.from_fact(found.to_fact()), found)

    def test_a_record_written_before_the_work_order_loads_without_it(self) -> None:
        record = parse(answer())
        assert record is not None
        fact = record.to_fact()
        for key in ("rules", "rubrics", "self_check"):
            del fact[key]
        loaded = Analysis.from_fact(fact)
        assert loaded is not None
        self.assertEqual((loaded.rules, loaded.rubrics, loaded.self_check), ((), (), ()))

    def test_the_prompt_reads_the_repository_rules_and_asks_for_ci_equal_self_checks(self) -> None:
        text = " ".join(PROMPT.split())
        self.assertNotIn("inspect only the files named", text)  # the analysis is given the reading it needs
        self.assertIn("self_check", text)
        self.assertIn("{rules}", RULES_SECTION)
        self.assertIn("Read every one in full", " ".join(RULES_SECTION.split()))

    def test_the_router_picks_the_higher_tier_when_unsure(self) -> None:
        # The owner, 2026-12-18: a plan made by too weak a model costs a rework; a stronger analysis costs little.
        self.assertIn("pick the higher one", " ".join(ROUTE_PROMPT.split()))

    def test_the_prompt_asks_for_the_invariants_the_change_must_not_break(self) -> None:
        text = " ".join(PROMPT.split())
        self.assertIn("invariants", text)
        self.assertIn("must never break", text)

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
        # app #322 asked for a site built in another repository; #321's criteria could not hold for every
        # window size. Both went round after round of review instead of to the owner before any work.
        text = " ".join(PROMPT.split())
        self.assertIn("Can it be done completely in THIS repository?", text)
        self.assertIn("Do the acceptance criteria hold together?", text)


if __name__ == "__main__":
    unittest.main()
