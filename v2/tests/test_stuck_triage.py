"""A review that does not converge is triaged once by an independent architect before the owner is asked, and a writer
that changed nothing is told how to dispute feedback it thinks is wrong."""

from __future__ import annotations

import json
import unittest

from autopilot.gate.acceptance import Acceptance, AcceptSpec
from autopilot.gate.flow import STUCK_ROUNDS, Step
from autopilot.gate.review import parse_triage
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
        self.assertEqual(decided[0]["deferred"], ["calc.py: still wrong for a huge input"])
        pull = self.forge.find_pull_request(REPO, str(facts["branch"]))
        assert pull is not None
        body = self.forge.bodies[(REPO, pull.number)]
        self.assertIn("以下超出本单核心路径的边缘项已记录为后续跟进", body)
        self.assertIn("- calc.py: still wrong for a huge input", body)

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

    def test_without_a_family_that_neither_wrote_nor_raised_the_findings_the_owner_decides_as_before(self) -> None:
        flow = self.stuck_flow([DEFER])
        writer_family = ScriptedReviewer("writer-family", [DEFER], name="same-as-writer")
        flow.review_agents = [self.t.review_agent, writer_family]
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual((len(self.triager.seen), len(writer_family.seen)), (0, 0))
        self.assertIn("does not converge", self.notice())
        self.assertNotIn("stuck_triage_done", self.ledger.facts(TICKET))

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


if __name__ == "__main__":
    unittest.main()
