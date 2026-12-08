"""Options autonomy.decide_ambiguities and autonomy.release_outside_repo (2026-12-09): the gate settles reversible
details itself and lets go of tickets whose cause is outside the repository, instead of stopping for the owner.
Both are off by default and host-only; the signed stops of SPEC §3 stay as they are."""

from __future__ import annotations

import dataclasses
import json
import unittest

from autopilot.gate.analysis import DECIDE_POLICY
from autopilot.gate.flow import WRITER_DECIDE, Step
from autopilot.kernel.config import HOST_ONLY
from autopilot.kernel.ledger import EventKind
from autopilot.kernel.options import BUILTIN
from autopilot.kernel.states import State
from tests.test_flow import REPO
from tests.test_references import READY, TICKET, Harness

OUTSIDE = json.dumps({"verdict": "blocked", "reasons": ["not in this repository: the mail provider drops the messages",
                                                        "the code sends them"],
                      "suggestion": "", "plan": "", "files": [], "cases": []})  # fmt: skip


class OptionsTest(unittest.TestCase):
    def test_both_are_off_by_default_and_only_the_host_file_sets_them(self) -> None:
        for key in ("autonomy.decide_ambiguities", "autonomy.release_outside_repo"):
            option = next(o for o in BUILTIN.options if o.key == key)
            self.assertIs(option.default, False)
            self.assertEqual(option.settable_in, HOST_ONLY, key)


class Configured(Harness):
    def configure(self, **options: bool) -> None:
        self.options = options

    def analysed_flow(self, answers: list[str]):  # type: ignore[no-untyped-def]
        flow, analyst = self.h.analysed(answers)
        flow.repos = {REPO: dataclasses.replace(flow.repos[REPO], hold_labels=("needs-decision",),
                                                **getattr(self, "options", {}))}  # fmt: skip
        return flow, analyst


class ReleaseOutsideTest(Configured):
    def test_off_the_ticket_waits_for_the_owner_as_before(self) -> None:
        flow, _ = self.analysed_flow([OUTSIDE])
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertEqual(self.forge.notes.get((REPO, 1), []), [])

    def test_on_the_diagnosis_is_posted_once_labelled_and_the_ticket_let_go(self) -> None:
        self.configure(release_outside_repo=True)
        flow, analyst = self.analysed_flow([OUTSIDE])
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)
        notes = self.forge.notes[(REPO, 1)]
        self.assertEqual(len(notes), 1)
        self.assertIn("the mail provider drops the messages", notes[0])
        self.assertIn("needs-decision", notes[0])
        issue = self.forge.open_issues[REPO][0]
        self.assertIn("needs-decision", issue.labels)
        self.assertEqual(len(self.h.writer.started), 0)
        self.assertFalse(any(n.urgent for n in self.h.notifier.sent))
        decisions = [e.payload.get("decision") for e in self.ledger.events(kind=EventKind.GATE_DECISION)]
        self.assertIn("outside_released", decisions)
        self.h.now[0] += 100_000  # long after: the label keeps the intake off the open issue
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)
        self.assertEqual(len(analyst.seen), 1)
        self.assertEqual(len(self.forge.notes[(REPO, 1)]), 1)

    def test_a_restart_after_the_comment_posts_no_second_one(self) -> None:
        self.configure(release_outside_repo=True)
        flow, _ = self.analysed_flow([OUTSIDE])
        real = self.forge.add_label

        def down(repo: str, number: int, label: str) -> None:
            from autopilot.kernel.interfaces import ForgeRejected

            raise ForgeRejected("POST labels: 502")

        self.forge.add_label = down  # type: ignore[method-assign]
        flow.run_once()  # the comment went out, the label did not: the owner decides, as without the option
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertEqual(len(self.forge.notes[(REPO, 1)]), 1)
        self.forge.add_label = real  # type: ignore[method-assign]

    def test_words_the_code_host_refuses_leave_it_waiting_for_the_owner(self) -> None:
        self.configure(release_outside_repo=True)
        closing = OUTSIDE.replace("the code sends them", "this fixes #12 once the provider is changed")
        flow, _ = self.analysed_flow([closing])
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertNotIn("needs-decision", self.forge.open_issues[REPO][0].labels)

    def test_a_blocked_ticket_that_is_not_about_another_place_still_waits(self) -> None:
        self.configure(release_outside_repo=True, decide_ambiguities=True)
        contradiction = json.dumps({"verdict": "blocked", "reasons": ["the criteria contradict each other"],
                                    "suggestion": "", "plan": "", "files": [], "cases": []})  # fmt: skip
        flow, _ = self.analysed_flow([contradiction])
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)


class DecideTest(Configured):
    def test_off_nothing_changes_in_the_prompts(self) -> None:
        flow, analyst = self.analysed_flow([READY])
        flow.run_once()
        self.assertNotIn("AUTONOMOUS DECISION POLICY", analyst.seen[0].instructions)
        self.assertNotIn(WRITER_DECIDE, self.h.writer.started[0].instructions)

    def test_on_the_analyst_and_the_writer_are_told_and_assumptions_reach_the_pull_request(self) -> None:
        self.configure(decide_ambiguities=True)
        self.h.writer.final_text = ("Changed add().\nASSUMPTION: empty input returns 0 - like sum() @team\n"
                                    "ASSUMPTION: this fixes #9 too - same place")  # fmt: skip
        flow, analyst = self.analysed_flow([READY])
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertIn(DECIDE_POLICY.strip()[:60], analyst.seen[0].instructions)
        self.assertIn(WRITER_DECIDE, self.h.writer.started[0].instructions)
        body = self.forge.bodies[(REPO, 1)]
        self.assertIn("Decisions & Assumptions", body)
        self.assertIn("empty input returns 0 - like sum() @​team", body)  # nobody is notified
        self.assertNotIn("fixes #9", body)  # a closing keyword never reaches the body


if __name__ == "__main__":
    unittest.main()
