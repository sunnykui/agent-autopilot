"""A review that does not converge is triaged once by an independent architect before the owner is asked, and a writer
that changed nothing is told how to dispute feedback it thinks is wrong."""

from __future__ import annotations

import contextlib
import json
import unittest

from autopilot.gate.acceptance import Acceptance, AcceptSpec
from autopilot.gate.flow import NO_CHANGE_NOTE, REVIEW_NOTE, STUCK_ROUNDS, Step, TicketFlow
from autopilot.gate.review import Finding, parse_triage
from autopilot.kernel.ledger import EventKind, Verdict
from autopilot.kernel.states import State
from autopilot.plugins.fakes import FakeNotifier
from tests.test_flow import FIX, PASS, REPO, ScriptedReviewer
from tests.test_review_rounds import TICKET, Rounds, verdict

CHURN = FIX + " && echo \"# $(date +%s%N)\" >> calc.py"  # a different candidate every round
STILL_WRONG = verdict("high", "calc.py", "still wrong for a huge input")


def answer(decision: str, **more: object) -> str:
    return json.dumps({"decision": decision, "reason": "the core case holds", **more})


DEFER = answer("DEFER_FOLLOWUP", deferred=[1])
RESET = answer("ARCHITECTURAL_RESET", plan=["The cause: add() is patched per input.", "Use one checked path.",
                                            "Route every caller through it."])  # fmt: skip
OWNER = answer("NEEDS_OWNER", question="需求要求同时截断和保留原值，选哪个？ / Truncate or keep the value?")


class TriageParseTest(unittest.TestCase):
    def test_a_defer_must_name_every_finding(self) -> None:
        self.assertIsNotNone(parse_triage(answer("DEFER_FOLLOWUP", deferred=[1, 2]), 2))
        self.assertIsNone(parse_triage(answer("DEFER_FOLLOWUP", deferred=[1]), 2))
        self.assertIsNone(parse_triage(answer("DEFER_FOLLOWUP", deferred=[3]), 2))
        self.assertIsNone(parse_triage(answer("DEFER_FOLLOWUP", deferred=[True]), 1))

    def test_a_reset_needs_three_to_five_plan_lines_and_an_owner_answer_its_question(self) -> None:
        self.assertIsNone(parse_triage(answer("ARCHITECTURAL_RESET", plan=["one", "two"]), 1))
        self.assertIsNone(parse_triage(answer("ARCHITECTURAL_RESET", plan=["x"] * 6), 1))
        self.assertEqual(len(parse_triage(RESET, 1).plan), 3)  # type: ignore[union-attr]
        self.assertIsNone(parse_triage(answer("NEEDS_OWNER", question=" "), 1))

    def test_an_unknown_decision_extra_keys_or_prose_are_no_answer(self) -> None:
        self.assertIsNone(parse_triage(answer("MERGE_IT"), 1))
        self.assertIsNone(parse_triage(answer("NEEDS_OWNER", question="q", verdict="pass"), 1))
        self.assertIsNone(parse_triage("I would defer it.", 1))
        self.assertIsNone(parse_triage(OWNER + "\nmore words", 1))


class StuckTriageTest(Rounds):
    def stuck_flow(self, triage: list[str], reviews: list[str] | None = None, **limits: int):  # type: ignore[no-untyped-def]
        """The reviewer (other-family) blocks every round on calc.py; ``triage`` answers as third-family."""
        self.t.review_agent.answers = reviews or [STILL_WRONG]
        self.t.writer.script = CHURN
        self.triager = ScriptedReviewer("third-family", triage, name="architect")
        flow = self.t.flow(**{"max_writer_runs": 8, "max_rounds": 12, **limits})
        flow.review_agents = [self.t.review_agent, self.triager]
        return flow

    def notice(self) -> str:
        return self.t.notifier.sent[-1].body

    def test_a_defer_downgrades_the_current_findings_and_the_pull_request_lists_them_as_follow_ups(self) -> None:
        flow = self.stuck_flow([DEFER])
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.writer.started), STUCK_ROUNDS)
        self.assertEqual(len(self.triager.seen), 1)
        asked = self.triager.seen[0].instructions
        self.assertIn("F1: [high] calc.py: still wrong for a huge input", asked)
        self.assertIn("DEFER_FOLLOWUP", asked)
        head = self.t.head_of(TICKET)
        facts = self.ledger.facts(TICKET)
        self.assertEqual(facts["deferred_followups"], ["calc.py: still wrong for a huge input"])
        self.assertIs(facts["stuck_triage_done"], True)
        # The audit trail: the reviewer's verdict on the head recorded again without the deferred finding, and the
        # gate's decision naming who decided and what.
        reviews = [e.payload for e in self.ledger.events(kind=EventKind.EVIDENCE, ticket_id=TICKET)
                   if e.payload.get("kind") == "review" and e.payload.get("head_sha") == head]  # fmt: skip
        self.assertEqual((reviews[-1]["verdict"], reviews[-1]["withdrawn"]), (Verdict.PASS.value, 1))
        decided = [d for d in self.decisions() if d.get("decision") == "stuck_deferred_followup"]
        self.assertEqual(len(decided), 1)
        self.assertEqual(decided[0]["family"], "third-family")
        triaged = [d for d in self.decisions() if d.get("decision") == "stuck_triaged"]
        self.assertEqual([(d["agent"], d["independent"]) for d in triaged], [("architect", True)])
        self.assertEqual(decided[0]["deferred"], ["calc.py: still wrong for a huge input"])
        pull = self.forge.find_pull_request(REPO, str(facts["branch"]))
        assert pull is not None
        body = self.forge.bodies[(REPO, pull.number)]
        self.assertIn("以下超出本单核心路径的边缘项已记录为后续跟进", body)
        self.assertIn("- calc.py: still wrong for a huge input", body)

    def test_a_crash_while_a_defer_withdraws_the_findings_never_leaves_them_withdrawn_without_the_follow_up_note(
        self,
    ) -> None:
        flow = self.stuck_flow([DEFER])
        withdraw = flow._withdraw
        seen: list[tuple[object, bool]] = []

        def crash(ticket, head, gone):  # type: ignore[no-untyped-def]
            # What the note and the decision look like the moment the first finding is withdrawn.
            decided = any(d.get("decision") == "stuck_deferred_followup" for d in self.decisions())
            seen.append((self.ledger.facts(ticket).get("deferred_followups"), decided))
            withdraw(ticket, head, gone)
            raise RuntimeError("the worker died here")

        flow._withdraw = crash
        with contextlib.suppress(RuntimeError):  # however the flow reports a crash, the ledger is what is checked
            flow.run_once()
        self.assertEqual(seen, [(["calc.py: still wrong for a huge input"], True)])
        self.assertEqual(self.ledger.facts(TICKET)["deferred_followups"], ["calc.py: still wrong for a huge input"])

    def test_a_defer_of_a_security_finding_is_not_accepted_and_the_owner_decides(self) -> None:
        flow = self.stuck_flow([DEFER], [verdict("high", "calc.py", "leaks the session", "security")])
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertFalse([d for d in self.decisions() if d.get("decision") == "stuck_deferred_followup"])
        self.assertNotIn("deferred_followups", self.ledger.facts(TICKET))
        self.assertIn("only the owner may let go", self.notice())
        self.assertEqual(self.ledger.review_families_passed(TICKET, self.t.head_of(TICKET)), set())

    def test_a_defer_of_a_finding_about_a_protected_file_is_not_accepted(self) -> None:
        two = json.dumps({"verdict": "fail", "findings": [
            {"severity": "high", "path": "calc.py", "message": "still wrong for a huge input",
             "category": "correctness"},
            {"severity": "high", "path": ".github/ci.yml", "message": "the job is not run", "category": "tests"},
        ]})  # fmt: skip
        flow = self.stuck_flow([answer("DEFER_FOLLOWUP", deferred=[1, 2])], [two])
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual(len(self.triager.seen), 1)  # it was asked, and its defer was not accepted
        self.assertFalse([d for d in self.decisions() if d.get("decision") == "stuck_deferred_followup"])
        self.assertIn(".github/ci.yml (a protected file)", self.notice())

    def test_a_reset_gives_the_writer_one_last_round_and_a_blocked_one_goes_to_the_owner_without_a_second_triage(
        self,
    ) -> None:
        flow = self.stuck_flow([RESET])
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertEqual(len(self.t.writer.started), STUCK_ROUNDS + 1)  # exactly one more writer round
        self.assertEqual(len(self.triager.seen), 1)  # never triaged twice
        last = self.t.writer.started[-1]
        told = " ".join((last.instructions, *last.hints))
        self.assertIn("Route every caller through it.", told)
        self.assertIn("last round", last.instructions)
        self.assertIn("redesign", self.notice())
        self.assertIs(self.ledger.facts(TICKET)["stuck_triage_done"], True)

    def test_a_reset_with_no_round_left_asks_the_owner_with_the_architects_plan_instead_of_running_out(self) -> None:
        flow = self.stuck_flow([RESET], max_rounds=STUCK_ROUNDS)
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertEqual(len(self.t.writer.started), STUCK_ROUNDS)  # no last round was promised and lost
        self.assertIn("Route every caller through it.", self.notice())
        self.assertIn("does not converge", self.notice())
        self.assertEqual(self.ledger.facts(TICKET)["stuck_triage"], {"decision": "NEEDS_OWNER",
                                                                     "head": self.t.head_of(TICKET)})

    def test_a_reset_whose_round_passes_is_published(self) -> None:
        flow = self.stuck_flow([RESET], [STILL_WRONG, STILL_WRONG, STILL_WRONG, PASS])
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.writer.started), STUCK_ROUNDS + 1)

    def test_needs_owner_waits_with_the_question(self) -> None:
        flow = self.stuck_flow([OWNER])
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIn("Truncate or keep the value?", self.notice())
        self.assertIn("does not converge", self.notice())
        self.assertEqual(len(self.t.writer.started), STUCK_ROUNDS)

    def test_an_unreadable_triage_answer_waits_for_the_owner_as_before(self) -> None:
        flow = self.stuck_flow(["I would merge it."])
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIn("does not converge", self.notice())
        self.assertIs(self.ledger.facts(TICKET)["stuck_triage_done"], True)

    def test_without_any_agent_that_neither_wrote_nor_raised_the_findings_the_owner_decides_as_before(self) -> None:
        flow = self.stuck_flow([DEFER])
        the_writer = ScriptedReviewer("writer-family", [DEFER], name=self.t.writer.name)  # the writer itself
        flow.review_agents = [self.t.review_agent, the_writer]
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual((len(self.triager.seen), len(the_writer.seen)), (0, 0))
        self.assertIn("does not converge", self.notice())
        self.assertNotIn("stuck_triage_done", self.ledger.facts(TICKET))

    def two_families(self, answers: list[str]) -> tuple[TicketFlow, ScriptedReviewer]:
        """Only the writer's family and the blocking reviewer's family are configured (2026-12-09: the triage then
        never ran): another model of the writer's family that neither wrote nor blocked is the triager left."""
        flow = self.stuck_flow(answers)
        analyst = ScriptedReviewer("writer-family", answers, name="writer-family-analyst")
        flow.review_agents = [self.t.review_agent, analyst]
        return flow, analyst

    def test_a_triager_of_a_family_already_involved_may_not_defer_and_the_owner_decides(self) -> None:
        flow, analyst = self.two_families([DEFER])
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual(len(analyst.seen), 1)
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        triaged = [d for d in self.decisions() if d.get("decision") == "stuck_triaged"]
        self.assertEqual([(d["agent"], d["independent"], d["answer"]) for d in triaged],
                         [("writer-family-analyst", False, "DEFER_FOLLOWUP")])  # fmt: skip
        self.assertFalse([d for d in self.decisions() if d.get("decision") == "stuck_deferred_followup"])
        self.assertNotIn("deferred_followups", self.ledger.facts(TICKET))
        self.assertEqual(self.ledger.facts(TICKET)["stuck_triage"], {"decision": "NEEDS_OWNER",
                                                                     "head": self.t.head_of(TICKET)})
        self.assertIn("only an independent family may defer", " ".join(self.notice().split()))
        self.assertEqual(self.ledger.review_families_passed(TICKET, self.t.head_of(TICKET)), set())

    def test_a_triager_of_a_family_already_involved_may_still_give_the_writer_a_redesign(self) -> None:
        flow, analyst = self.two_families([RESET])
        flow.run_once()
        self.assertEqual(len(analyst.seen), 1)
        self.assertEqual(len(self.t.writer.started), STUCK_ROUNDS + 1)  # the one last round of the redesign
        triaged = [d for d in self.decisions() if d.get("decision") == "stuck_triaged"]
        self.assertEqual([(d["independent"], d["answer"]) for d in triaged], [(False, "ARCHITECTURAL_RESET")])

    def test_an_owner_resume_clears_the_mark_and_allows_one_more_triage(self) -> None:
        flow = self.stuck_flow([OWNER])
        flow.run_once()
        self.assertIs(self.ledger.facts(TICKET)["stuck_triage_done"], True)
        flow.resume(TICKET)
        self.assertIsNone(self.ledger.facts(TICKET)["stuck_triage_done"])
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertEqual(len(self.triager.seen), 2)  # once per resume, never more

    def test_a_fix_forward_clears_the_mark(self) -> None:
        self.ledger.create_ticket(TICKET, REPO)
        self.ledger.record(EventKind.FACT, TICKET, {"issue": 1, "merge_sha": "m" * 40, "stuck_triage_done": True,
                                                    "stuck_triage": {"decision": "ARCHITECTURAL_RESET", "head": "h"},
                                                    "deferred_followups": ["calc.py: x"]})  # fmt: skip
        for target in (State.CLAIMED, State.RUNNING, State.PUBLISHED, State.ENQUEUED, State.MERGED):
            self.ledger.move_ticket(TICKET, target, reason="test", slot_limit=9)
        acceptance = Acceptance(self.ledger, None, {REPO: AcceptSpec("accept")}, FakeNotifier(),  # type: ignore[arg-type]
                                clock=lambda: self.now[0])  # fmt: skip
        acceptance._fix_forward(TICKET, AcceptSpec("accept"), "broken", "run-1")
        self.assertIs(self.ledger.ticket(TICKET).state, State.RUNNING)
        facts = self.ledger.facts(TICKET)
        self.assertIsNone(facts["stuck_triage_done"])
        self.assertIsNone(facts["stuck_triage"])
        self.assertEqual(facts["deferred_followups"], [])


class NotDeferrableTest(Rounds):
    """What a triage may never defer (the adversarial review of 2026-12-09): reviewers file data, money and access
    findings as ``correctness``, so the words decide as well as the category, and a high-risk change defers nothing."""

    def barred(self, message: str, category: str = "correctness", paths: tuple[str, ...] = ("calc.py",)) -> list[str]:
        flow = self.t.flow()
        return flow._not_deferrable(flow.repos[REPO], paths, [Finding("high", "calc.py", message, category)])

    def test_data_money_and_access_findings_filed_as_correctness_are_never_deferred(self) -> None:
        for message in ("deletes every row when the filter is empty", "drops the column", "overwrites existing records",
                        "credits are deducted twice", "quota check is skipped", "unauthenticated callers reach it",
                        "the session token is logged", "PII leaks into the export",
                        "other tenants' videos are readable (IDOR)", "removes the S3 bucket", "未校验用户权限",
                        "重复扣积分", "a duplicate charge when the user clicks twice"):  # fmt: skip
            self.assertTrue(self.barred(message), message)

    def test_a_security_or_unknown_category_finding_is_never_deferred_whatever_its_words(self) -> None:
        for category in ("security", "other", "something-new"):
            self.assertTrue(self.barred("the empty list renders a blank row", category), category)

    def test_a_plain_edge_case_finding_on_a_plain_change_is_still_deferrable(self) -> None:
        for category in ("correctness", "edge_cases", "tests", "scope", "complexity"):
            self.assertEqual(self.barred("the empty list renders a blank row", category), [], category)

    def test_a_high_risk_change_never_has_a_finding_deferred(self) -> None:
        for paths in (("calc.py", "auth/session_store.py"), ("calc.py", "billing/plan.py"),
                      ("calc.py", "pyproject.toml")):  # fmt: skip
            self.assertTrue(self.barred("the empty list renders a blank row", paths=paths), paths)
        flow = self.t.flow()
        self.assertTrue(flow._not_deferrable(flow.repos[REPO], ["calc.py"], [
            Finding("high", "calc.py", "the empty list renders a blank row", "edge_cases")], ["a new dependency"]))

    def test_a_defer_of_a_money_finding_filed_as_correctness_waits_for_the_owner(self) -> None:
        flow = StuckTriageTest.stuck_flow(self, [DEFER],  # type: ignore[arg-type]
                                          [verdict("high", "calc.py", "credits are deducted twice on retry")])
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertFalse([d for d in self.decisions() if d.get("decision") == "stuck_deferred_followup"])
        self.assertIn("only the owner may let go", self.t.notifier.sent[-1].body)


class NothingChangedTest(Rounds):
    def test_a_writer_that_changed_nothing_without_a_dispute_is_told_how_to_dispute_on_its_retry(self) -> None:
        self.t.review_agent.answers = [verdict("high", "calc.py", "wrong"), PASS]
        self.writer_scripts(FIX, "true", FIX + " && echo '# tidy' >> calc.py")
        self.t.writer.final_text = "Looked again; nothing to do."
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        second, third = self.t.writer.started[1], self.t.writer.started[2]
        self.assertNotIn("changed no file and wrote no DISPUTE: line", second.instructions)
        self.assertIn("changed no file and wrote no DISPUTE: line", third.instructions)
        self.assertIn("DISPUTE: <the disputed point> - <evidence: the file and line numbers", third.instructions)

    def test_a_writer_that_changed_nothing_with_a_dispute_is_not_told_again(self) -> None:
        from tests.test_writer_dispute import DISPUTE, UPHELD

        self.t.review_agent.answers = [verdict("high", "calc.py", "wrong"), UPHELD, PASS]
        writer, original = self.t.writer, self.t.writer.run

        def run(sandbox, task, budget):  # type: ignore[no-untyped-def]
            n = len(writer.started)
            writer.script = FIX if n == 0 else ("true" if n == 1 else FIX + " && echo '# tidy' >> calc.py")
            writer.final_text = DISPUTE if n == 1 else "Done."
            return original(sandbox, task, budget)

        writer.run = run  # type: ignore[method-assign]
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertNotIn("changed no file and wrote no DISPUTE: line", self.t.writer.started[2].instructions)

    def test_the_dispute_guidance_is_given_only_for_feedback_an_adjudicator_would_judge(self) -> None:
        # The adversarial review of 2026-12-09: a dispute of test or CI feedback was invited and then ignored.
        flow = self.t.flow()
        self.ledger.create_ticket(TICKET, REPO)
        for feedback in (["The tests failed: test_add"], [f"{REVIEW_NOTE} x", "The tests failed: test_add"],
                         ["CI failed on the head"]):  # fmt: skip
            self.ledger.record(EventKind.FACT, TICKET, {"feedback": feedback})
            flow._ask_for_dispute(TICKET)
            self.assertEqual(self.ledger.facts(TICKET)["feedback"], feedback)
        self.ledger.record(EventKind.FACT, TICKET, {"feedback": [f"{REVIEW_NOTE} x"]})
        flow._ask_for_dispute(TICKET)
        self.assertEqual(self.ledger.facts(TICKET)["feedback"], [f"{REVIEW_NOTE} x\n{NO_CHANGE_NOTE}"])




class TriagersTest(Rounds):
    def test_triagers_provide_independent_defer_and_fallback_on_no_answer(self) -> None:
        self.t.review_agent.answers = [STILL_WRONG]
        self.t.writer.script = CHURN
        triager = ScriptedReviewer("third-family", [DEFER], name="agy")
        flow = self.t.flow(max_writer_runs=8, max_rounds=12)
        flow.review_agents = [self.t.review_agent]
        flow.triagers = [triager]
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(triager.seen), 1)

    def test_broken_primary_triager_falls_back_to_second_candidate(self) -> None:
        self.t.review_agent.answers = [STILL_WRONG]
        self.t.writer.script = CHURN
        bad_triager = ScriptedReviewer("third-family", ["not valid json"], name="agy")
        backup = ScriptedReviewer("fourth-family", [DEFER], name="backup-architect")
        flow = self.t.flow(max_writer_runs=8, max_rounds=12)
        flow.review_agents = [self.t.review_agent]
        flow.triagers = [bad_triager, backup]
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(bad_triager.seen), 1)
        self.assertEqual(len(backup.seen), 1)


if __name__ == "__main__":
    unittest.main()
