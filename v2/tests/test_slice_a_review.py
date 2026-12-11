"""Flow, broker and acceptance faults found by an independent review of the ticket flow (slice A)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import autopilot.__main__ as cli
from autopilot.gate.broker import ReviewPolicy
from autopilot.gate.flow import MAX_PR_NOTES, RepoConfig, Step, TicketFlow
from autopilot.kernel.interfaces import CheckState, EndReason, PullRequest, ReviewNote
from autopilot.kernel.ledger import EventKind
from autopilot.kernel.states import State
from autopilot.plugins.fakes import FakeAgent
from tests.test_diagnosis import TICKET, Harness
from tests.test_e2e_specs import BROWSER, RULES
from tests.test_flow import FIX, PASS, REPO, ScriptedReviewer

SECRET = "AKIA" + "IOSFODNN7EXAMPLE"  # the shape of a cloud access key id
ADD_TEST = "printf '    def test_two(self):\\n        self.assertEqual(add(2, 2), 4)\\n' >> test_calc.py"


class Published(Harness):
    def published(self) -> tuple[TicketFlow, str, int]:
        flow = self.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        head = str(self.ledger.facts(TICKET)["head"])
        return flow, head, int(str(self.ledger.facts(TICKET)["pull"]))

    def enqueued(self) -> tuple[TicketFlow, str, int]:
        """Published, checks green, the merge held back by the brake: enqueued and nothing sent."""
        flow = self.flow()
        flow.run_once()
        head = str(self.ledger.facts(TICKET)["head"])
        pull = int(str(self.ledger.facts(TICKET)["pull"]))
        self.forge.checks[(REPO, head)] = CheckState.PASSED
        flow.broker.merge_stop = lambda repo: "brake"
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.ENQUEUED)
        flow.broker.merge_stop = lambda repo: ""
        return flow, head, pull


class ReleaseAndMergeTest(Published):
    def test_a_ticket_whose_merge_landed_is_not_released_when_its_issue_is_closed(self) -> None:
        flow, head, pull = self.enqueued()
        flow.repos = {REPO: RepoConfig(REPO, assignee="me", delivers=True)}  # delivery closes it, not the gate
        # The merge went through on the host while the gate was down; the issue was closed meanwhile.
        self.forge.pulls[(REPO, pull)] = PullRequest(pull, f"agent/{'o-r-1'}", head, True, "main", "m" * 40)
        self.forge.closed_issues.add((REPO, 1))
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.MERGED)
        self.assertEqual(self.ledger.facts(TICKET)["merge_sha"], "m" * 40)

    def test_a_ticket_with_an_unknown_merge_outcome_is_not_released_either(self) -> None:
        flow, head, pull = self.enqueued()
        self.forge.closed_issues.add((REPO, 1))
        self.ledger.prepare_intent("merge", f"{REPO}#{pull}", generation=1, precondition=head, ticket_id=TICKET,
                                   detail={"repo": REPO, "number": pull, "branch": "b"})  # fmt: skip
        flow._let_go()
        self.assertIs(self.ledger.ticket(TICKET).state, State.ENQUEUED)

    def test_an_issue_closed_while_the_checks_ran_stops_the_merge(self) -> None:
        flow, head, pull = self.published()
        self.forge.checks[(REPO, head)] = CheckState.PASSED
        real = self.forge.check_state

        def closing(repo: str, sha: str, base: str) -> CheckState:  # the maintainer acts during the long look
            self.forge.closed_issues.add((REPO, 1))
            return real(repo, sha, base)

        self.forge.check_state = closing  # type: ignore[method-assign,assignment]
        flow.settle(TICKET)
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)
        self.assertFalse(self.forge.pulls[(REPO, pull)].merged)

    def test_a_hold_label_added_while_the_checks_ran_stops_the_merge(self) -> None:
        flow, head, pull = self.published()
        self.forge.checks[(REPO, head)] = CheckState.PASSED
        real = self.forge.check_state

        def holding(repo: str, sha: str, base: str) -> CheckState:
            self.forge.open_issues[REPO][0] = self.forge.open_issues[REPO][0].__class__(
                1, "add() subtracts", "", frozenset({"autopilot-hold"}), frozenset({"me"}))
            return real(repo, sha, base)

        self.forge.check_state = holding  # type: ignore[method-assign,assignment]
        flow.settle(TICKET)
        self.assertFalse(self.forge.pulls[(REPO, pull)].merged)
        self.assertIs(self.ledger.ticket(TICKET).state, State.PUBLISHED)


class ReviewNotesTest(Published):
    def test_notes_past_the_batch_limit_are_kept_for_the_next_pass_not_marked_handed_over(self) -> None:
        flow, head, pull = self.published()
        total = MAX_PR_NOTES + 2
        self.forge.reviews[(REPO, pull)] = [ReviewNote(f"review:{n}", "alice", f"remark number {n:03d}", head)
                                            for n in range(1, total + 1)]  # fmt: skip
        flow.run_once()
        first = "\n".join(self.writer.started[-1].hints)
        self.assertIn("remark number 001", first)
        self.assertNotIn(f"remark number {total:03d}", first)
        runs = len(self.writer.started)
        flow.run_once()  # the new head is up; what did not fit is still owed to the writer
        self.assertEqual(len(self.writer.started), runs + 1)
        second = "\n".join(self.writer.started[-1].hints)
        self.assertIn(f"remark number {total:03d}", second)
        self.assertIn(f"remark number {total - 1:03d}", second)
        runs = len(self.writer.started)
        flow.run_once()
        self.assertEqual(len(self.writer.started), runs)  # all handed over, once each

    def test_a_review_note_left_while_the_merge_was_held_back_still_reaches_the_writer(self) -> None:
        flow, head, pull = self.enqueued()
        self.forge.reviews[(REPO, pull)] = [ReviewNote("review:1", "alice", "this breaks the empty case", head)]
        runs = len(self.writer.started)
        steps = flow.run_once()
        self.assertIn((TICKET, Step.REWORK), steps)
        self.assertEqual(len(self.writer.started), runs + 1)
        self.assertNotIn((TICKET, Step.MERGED), steps)


class WritersTest(Harness):
    def setUp(self) -> None:
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def test_the_review_must_come_from_a_family_that_wrote_none_of_the_head(self) -> None:
        # A backup family wrote the earlier part of this ticket's change; the primary writer finishes it. The
        # backup family's review is no independent review of the whole.
        self.ledger.create_ticket(TICKET, REPO)
        self.ledger.record(EventKind.FACT, TICKET, {"writer_families": ["backup-family"]})
        flow = self.flow()
        flow.review_agents = [ScriptedReviewer("backup-family", [PASS])]
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertIn("review families", self.reason())
        self.assertEqual(self.forge.writes, [])  # nothing was pushed

    def test_a_review_from_a_third_family_still_counts(self) -> None:
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py"
        self.writer.end_reason = EndReason.QUOTA
        flow = self.flow()
        flow.backup_writers = [FakeAgent(family="backup-family", name="backup", script=ADD_TEST)]
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(set(self.ledger.facts(TICKET)["writer_families"]), {"writer-family", "backup-family"})  # type: ignore[call-overload]

    def test_the_policy_names_every_family_that_wrote(self) -> None:
        policy = ReviewPolicy(1, "b", frozenset(), frozenset({"a"}))
        self.assertFalse(policy.satisfied_by(frozenset({"a"})))
        self.assertFalse(policy.satisfied_by(frozenset({"a", "b"})))
        self.assertTrue(policy.satisfied_by(frozenset({"c"})))
        self.assertTrue(ReviewPolicy(1, "b", frozenset()).satisfied_by(frozenset({"a"})))  # the old rule

    def test_an_unfinished_patch_with_a_credential_is_never_kept_or_handed_on(self) -> None:
        # A timed-out run left a credential and a link the gate refuses first: the refusal is not the secret one.
        self.writer.end_reason = EndReason.TIMEOUT
        self.writer.script = f"echo 'key = {SECRET}' > notes.txt && ln -s /etc/passwd leak"
        flow = self.flow()
        flow.run_once()
        facts = self.ledger.facts(TICKET)
        self.assertFalse(facts.get("seed_patch"))
        self.assertFalse(facts.get("seed_start"))

    def test_the_backup_writer_never_receives_a_patch_with_a_credential(self) -> None:
        self.writer.end_reason = EndReason.QUOTA
        self.writer.script = f"echo 'key = {SECRET}' > notes.txt"
        flow = self.flow()
        backup = FakeAgent(family="backup-family", name="backup",
                           script=f"if [ -e notes.txt ]; then touch {self.tmp}/leaked; fi")
        flow.backup_writers = [backup]
        flow.run_once()
        self.assertTrue(backup.started)
        self.assertFalse((self.tmp / "leaked").exists())  # the backup's room never held the credential


class AnalysisTest(Harness):
    def test_a_refreshed_context_does_not_make_the_writer_lose_the_analysis(self) -> None:
        flow, analyst = self.h.analysed([BROWSER])
        flow.repos = {REPO: RepoConfig(REPO, assignee="me", e2e_rules=RULES)}
        # A comment arrives (the scheduler rewrites the context) while the writer is at work: its second turn,
        # and the checks after it, still know the analysis asked for a browser spec.
        original = self.writer.run
        turns = []

        def run(sandbox, task, budget):  # type: ignore[no-untyped-def]
            turns.append(task)
            if len(turns) == 1:
                ctx = {"comments": [{"author": "x", "body": "a late remark", "id": 1}], "links": [], "images": []}
                self.ledger.record(EventKind.FACT, TICKET, {"context": ctx})
            return original(sandbox, task, budget)

        self.writer.run = run  # type: ignore[method-assign]
        flow.run_once()
        self.assertGreaterEqual(len(turns), 2)  # no spec: sent back for one although the context changed
        self.assertIn("adds or modifies no end-to-end spec", turns[1].instructions)


class PullRequestBodyTest(Harness):
    def flow_with_rules(self) -> TicketFlow:
        flow, analyst = self.h.analysed([BROWSER])
        flow.repos = {REPO: RepoConfig(REPO, assignee="me", e2e_rules=RULES)}
        return flow

    def body(self) -> str:
        pull = self.forge.find_pull_request(REPO, str(self.ledger.facts(TICKET)["branch"]))
        assert pull is not None
        return self.forge.bodies[(REPO, pull.number)]

    def test_a_spec_the_change_deletes_is_not_listed_for_the_acceptance_run(self) -> None:
        self.h.origin.joinpath("e2e").mkdir()
        self.h.origin.joinpath("e2e", "old.spec.ts").write_text("test(0)\n")
        from tests.test_flow import git

        git(self.h.origin, "add", "-A")
        git(self.h.origin, "commit", "-q", "-m", "an old spec")
        self.writer.script = f"{FIX} && rm e2e/old.spec.ts && echo 'test(1)' > e2e/new.spec.ts"
        flow = self.flow_with_rules()
        flow.run_once()
        self.assertIn("Verify-E2E-Spec: e2e/new.spec.ts", self.body())
        self.assertNotIn("old.spec.ts", self.body())

    def test_a_rework_that_swaps_the_spec_updates_the_body_of_the_open_pull_request(self) -> None:
        self.writer.script = (f"{FIX} && mkdir -p e2e && if [ -e e2e/a.spec.ts ]; then rm e2e/a.spec.ts; "
                              "echo 'test(2)' > e2e/b.spec.ts; else echo 'test(1)' > e2e/a.spec.ts; fi")
        flow = self.flow_with_rules()
        flow.run_once()
        self.assertIn("Verify-E2E-Spec: e2e/a.spec.ts", self.body())
        self.forge.failures[(REPO, str(self.ledger.facts(TICKET)["head"]))] = []
        self.forge.checks[(REPO, str(self.ledger.facts(TICKET)["head"]))] = CheckState.FAILED
        flow.run_once()
        self.assertEqual(self.ledger.ticket(TICKET).state, State.PUBLISHED)
        self.assertIn("Verify-E2E-Spec: e2e/b.spec.ts", self.body())
        self.assertNotIn("a.spec.ts", self.body())


class SchedulerOrderTest(unittest.TestCase):
    def test_a_fix_waiting_for_a_slot_is_tried_before_new_issues_are_taken(self) -> None:
        source = Path(cli.__file__).read_text(encoding="utf-8")
        loop = source[source.index("def _run(") :]
        self.assertLess(loop.index("gate.acceptance.fix_waiting()"), loop.index("gate.flow.run_once()"))


class PromptDiffTest(unittest.TestCase):
    def test_oversized_single_file_is_omitted_while_source_files_stay_in_full(self) -> None:
        from autopilot.gate import review

        small = "diff --git a/src/a.ts b/src/a.ts\n+export const x = 1;\n"
        huge = (
            "diff --git a/openapi/economy.json b/openapi/economy.json\n-"
            + ("a" * 350_000)
            + "\n+"
            + ("b" * 350_000)
            + "\n"
        )
        other = "diff --git a/src/b.ts b/src/b.ts\n+export const y = 2;\n"
        shown = review._prompt_diff(small + huge + other, max_chars=500_000)
        self.assertLessEqual(len(shown), 500_000)
        self.assertIn("export const x = 1;", shown)
        self.assertIn("export const y = 2;", shown)
        self.assertIn("diff --git a/openapi/economy.json b/openapi/economy.json", shown)
        self.assertIn("omitted from prompt", shown)

    def test_small_diff_passes_through_unchanged(self) -> None:
        from autopilot.gate import review

        small = "diff --git a/src/a.ts b/src/a.ts\n+export const x = 1;\n"
        self.assertEqual(review._prompt_diff(small, max_chars=500_000), small)


if __name__ == "__main__":
    unittest.main()
