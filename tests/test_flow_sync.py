"""Keeping up with the base, salvage of an unfinished writer run, a red base and a stuck remote CI (SPEC §5.1, §5.4)."""

from __future__ import annotations

import unittest
from dataclasses import dataclass

from autopilot.gate.flow import MAX_BASE_RED_WAITS, MAX_BASE_SYNCS, Step, TicketFlow
from autopilot.kernel.interfaces import AgentResult, Budget, CheckState, EndReason, Sandbox, TaskPackage
from autopilot.kernel.ledger import EventKind, Verdict
from autopilot.kernel.states import State
from tests import test_flow
from tests.fakes import FakeAgent
from tests.test_flow import CALC, PASS, REPO, ScriptedReviewer, git

# Two functions far enough apart that two tickets changing one each merge without a conflict.
TWO_FUNCTIONS = CALC + "\n" * 8 + "def mul(a, b):\n    return a + b\n"
FIX_ADD = (
    "sed -i 's/return a - b/return a + b/' calc.py && "
    "printf '    def test_two(self):\\n        self.assertEqual(add(2, 2), 4)\\n' >> test_calc.py"
)
FIX_MUL = (
    "sed -i 's/return a + b$/return a * b/' calc.py && sed -i '1,5s/return a * b/return a + b/' calc.py && "
    "printf 'import unittest\\nfrom calc import mul\\n\\nclass M(unittest.TestCase):\\n"
    "    def test_mul(self):\\n        self.assertEqual(mul(3, 4), 12)\\n' > test_mul.py"
)


@dataclass
class TimedOutWriter(FakeAgent):
    """Ends its first ``early`` runs with ``reason`` (its edits made), then behaves like a normal writer."""

    early: int = 1
    reason: EndReason = EndReason.TIMEOUT
    later_script: str = "true"

    def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
        first = len(self.started) < self.early
        self.end_reason = self.reason if first else EndReason.COMPLETED
        done = self.script
        if not first:
            self.script = self.later_script
        try:
            return super().run(sandbox, task, budget)
        finally:
            self.script = done


class SyncTest(unittest.TestCase):
    """The harness of test_flow, used by composition so that its own tests are not run twice."""

    def setUp(self) -> None:
        self.h = test_flow.FlowTest("test_issue_to_merge")
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)
        (self.h.origin / "calc.py").write_text(TWO_FUNCTIONS)
        git(self.h.origin, "commit", "-qam", "two functions")

    def advance_origin(self, name: str, text: str) -> str:
        """Someone else's change reaches the base branch."""
        (self.h.origin / name).write_text(text)
        git(self.h.origin, "add", "-A")
        git(self.h.origin, "commit", "-qm", f"change {name}")
        return git(self.h.origin, "rev-parse", "HEAD")

    def publish_two(self) -> tuple[TicketFlow, str, str]:
        """Tickets 1 (add) and 2 (mul) both published on the same base, both touching calc.py."""
        h = self.h
        flow = h.flow()
        h.writer.script = FIX_ADD
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        h.issue(2, "mul adds")
        h.writer.script = FIX_MUL
        self.assertIn(("o/r#2", Step.PUBLISHED), flow.run_once())
        return flow, h.head_of("o/r#1"), h.head_of("o/r#2")

    def merge_first(self, flow: TicketFlow, head1: str, head2: str) -> None:
        h = self.h
        h.forge.checks[(REPO, head1)] = CheckState.PASSED
        self.assertIn(("o/r#1", Step.MERGED), flow.run_once())
        # What the code host did with ticket 1 (the fake host does not move the base by itself).
        (h.origin / "calc.py").write_text(TWO_FUNCTIONS.replace("return a - b", "return a + b"))
        (h.origin / "test_calc.py").write_text(
            (h.origin / "test_calc.py").read_text()
            + "    def test_two(self):\n        self.assertEqual(add(2, 2), 4)\n"
        )
        git(h.origin, "commit", "-qam", "ticket 1 merged")
        pull = h.forge.find_pull_request(REPO, str(h.ledger.facts("o/r#2")["branch"]))
        assert pull is not None
        h.forge.behind.add((REPO, pull.number))  # the code host now calls ticket 2's pull request out of date

    def test_the_second_of_two_tickets_on_one_file_is_brought_up_to_date_by_the_gate(self) -> None:
        h = self.h
        flow, head1, head2 = self.publish_two()
        self.merge_first(flow, head1, head2)
        runs = len(h.writer.started)
        reviews = len(h.review_agent.seen)
        h.forge.checks[(REPO, head2)] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [("o/r#2", Step.REWORK), ("o/r#2", Step.PUBLISHED)])
        facts = h.ledger.facts("o/r#2")
        new_base = git(h.origin, "rev-parse", "HEAD")
        self.assertEqual((facts["base"], h.mirror.resolve(f"{facts['head']}^")), (new_base, new_base))
        self.assertNotEqual(facts["head"], head2)
        self.assertEqual(len(h.writer.started), runs, "no agent is needed for a clean update")
        self.assertEqual(facts["base_syncs"], 1)
        # The update changed calc.py, a file of the change: the reviewer sees only what the update changed there.
        self.assertEqual(len(h.review_agent.seen), reviews + 1)
        self.assertIn("follow-up review", h.review_agent.seen[-1].instructions)
        self.assertEqual(flow._rounds("o/r#2"), 1, "keeping up with the base is no review round")
        evidence = h.ledger.latest_evidence("o/r#2", str(facts["head"]))
        self.assertEqual(evidence.get(("test_validity", None)), Verdict.PASS)
        h.forge.checks[(REPO, str(facts["head"]))] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [("o/r#2", Step.MERGED)])
        self.assertEqual([n for n in h.notifier.sent if "waiting_human" in n.dedupe_key], [])

    def test_an_update_that_touches_no_file_of_the_change_keeps_its_reviews(self) -> None:
        h = self.h
        flow = h.flow()
        h.writer.script = FIX_ADD
        flow.run_once()
        head = h.head_of("o/r#1")
        reviews = len(h.review_agent.seen)
        self.advance_origin("README.md", "other work\n")
        pull = h.forge.find_pull_request(REPO, str(h.ledger.facts("o/r#1")["branch"]))
        assert pull is not None
        h.forge.behind.add((REPO, pull.number))
        h.forge.checks[(REPO, head)] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [("o/r#1", Step.REWORK), ("o/r#1", Step.PUBLISHED)])
        new = h.head_of("o/r#1")
        self.assertNotEqual(new, head)
        self.assertEqual(len(h.review_agent.seen), reviews, "nobody is asked again")
        self.assertEqual(h.ledger.review_families_passed("o/r#1", new), {"other-family"})
        self.assertEqual(flow._rounds("o/r#1"), 1)
        self.assertEqual(h.ledger.latest_evidence("o/r#1", new).get(("test_validity", None)), Verdict.PASS)
        h.forge.checks[(REPO, new)] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [("o/r#1", Step.MERGED)])

    def test_a_conflicting_update_is_a_writer_round_on_the_new_base(self) -> None:
        h = self.h
        flow = h.flow()
        h.writer.script = FIX_ADD
        flow.run_once()
        head = h.head_of("o/r#1")
        self.advance_origin("calc.py", TWO_FUNCTIONS.replace("return a - b", "return (a - b)"))
        pull = h.forge.find_pull_request(REPO, str(h.ledger.facts("o/r#1")["branch"]))
        assert pull is not None
        h.forge.behind.add((REPO, pull.number))
        h.forge.checks[(REPO, head)] = CheckState.PASSED
        h.writer.script = "sed -i 's/return (a - b)/return a + b/' calc.py && " + FIX_ADD.split("&& ", 1)[1]
        self.assertEqual(flow.run_once(), [("o/r#1", Step.REWORK), ("o/r#1", Step.PUBLISHED)])
        self.assertEqual(len(h.writer.started), 2)
        second = h.writer.started[1]
        self.assertIn("calc.py", second.instructions)
        self.assertIn("conflicts with it in calc.py", second.instructions)
        self.assertTrue(any("Your earlier change" in hint for hint in second.hints))
        self.assertEqual(h.ledger.facts("o/r#1")["writer_runs"], 2)
        self.assertEqual(h.ledger.facts("o/r#1")["base"], git(h.origin, "rev-parse", "HEAD"))
        self.assertNotIn("waiting_human", " ".join(n.dedupe_key for n in h.notifier.sent))

    def moving_reviewer(self, answers: list[str], name: str, text: str) -> None:
        """The reviewer's first run happens while someone else's change reaches the base branch."""
        h, run = self.h, self.h.review_agent.run
        h.review_agent.answers = answers

        def review(sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
            if len(h.review_agent.seen) == 0:
                self.advance_origin(name, text)
            return run(sandbox, task, budget)

        h.review_agent.run = review  # type: ignore[method-assign]

    def test_a_base_that_moved_during_the_reviews_is_merged_in_before_the_push(self) -> None:
        # app #307 (2026-12-09): twice the pull request was pushed on the old base and called conflicting 13-22 s
        # later; the push now waits for the change to be brought up to the base, with no agent and no round.
        h = self.h
        h.writer.script = FIX_ADD
        self.moving_reviewer([test_flow.PASS], "README.md", "other work\n")
        flow = h.flow()
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        facts = h.ledger.facts("o/r#1")
        new_base = git(h.origin, "rev-parse", "HEAD")
        self.assertEqual((facts["base"], h.mirror.resolve(f"{facts['head']}^")), (new_base, new_base))
        pull = h.forge.find_pull_request(REPO, str(facts["branch"]))
        assert pull is not None
        self.assertEqual(pull.head_sha, facts["head"])  # what was pushed is the change on the new base
        self.assertEqual((len(h.writer.started), len(h.review_agent.seen)), (1, 1))  # reviews carried over
        self.assertEqual(facts["base_syncs"], 1)
        self.assertEqual(flow._rounds("o/r#1"), 1)

    def test_a_ticket_that_used_up_its_syncs_is_pushed_as_before(self) -> None:
        # Review of 267f40e: the check before the push must not turn a push that would merge into an owner's wait.
        h = self.h
        h.writer.script = FIX_ADD
        flow = h.flow()
        original = flow._fact

        def capped(ticket: str, **facts: object) -> None:
            original(ticket, **facts)
            if "head" in facts and facts["head"]:
                original(ticket, base_syncs=MAX_BASE_SYNCS)

        flow._fact = capped  # type: ignore[method-assign]
        self.moving_reviewer([test_flow.PASS], "README.md", "other work\n")
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.assertNotEqual(h.ledger.facts("o/r#1")["base"], git(h.origin, "rev-parse", "HEAD"))  # not synced

    def test_a_sync_with_no_reason_and_an_unmoved_base_just_goes_on(self) -> None:
        # The base went back between the check and the sync (a force push): nothing to ask the owner.
        h, flow = self.h, self.h.flow()
        h.writer.script = FIX_ADD
        flow.run_once()
        self.assertIs(flow._sync_base("o/r#1", flow.repos[REPO], running=True, why=""), Step.AGAIN)
        self.assertIs(h.ledger.ticket("o/r#1").state, State.PUBLISHED)

    def test_a_catch_up_keeps_the_writer_failure_count(self) -> None:
        h, flow = self.h, self.h.flow()
        h.writer.script = FIX_ADD
        flow.run_once()
        cfg = flow.repos[REPO]
        flow._fact("o/r#1", feedback=["Reviewers found problems"], writer_failures=2)
        self.advance_origin("README.md", "other work\n")
        self.assertIs(flow._catch_up_base("o/r#1", cfg, h.ledger.facts("o/r#1")), Step.AGAIN)
        facts = h.ledger.facts("o/r#1")
        self.assertEqual((facts["writer_failures"], facts["feedback"]), (2, ["Reviewers found problems"]))

    def test_a_writer_round_starts_from_the_moved_base_and_keeps_the_findings_it_fixes(self) -> None:
        h = self.h
        h.writer.script = FIX_ADD
        self.moving_reviewer([test_flow.FAIL, test_flow.PASS], "README.md", "other work\n")
        flow = h.flow()
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        new_base = git(h.origin, "rev-parse", "HEAD")
        facts = h.ledger.facts("o/r#1")
        self.assertEqual(len(h.writer.started), 2)
        second = h.writer.started[1]
        self.assertTrue(any("calc.py: wrong" in hint for hint in second.hints))  # the finding to fix is still there
        self.assertIn("other work", (h.origin / "README.md").read_text())
        self.assertEqual(facts["base"], new_base)
        self.assertEqual(git(h.mirror.git_dir, "merge-base", new_base, str(facts["head"])), new_base)
        self.assertEqual(facts.get("base_syncs", 0), 0)  # a catch-up before a writer round is not counted

    def test_a_writer_round_with_no_candidate_just_starts_from_the_moved_base(self) -> None:
        # After a conflicting sync the candidate is gone (head "") and the findings wait for the writer.
        h, flow = self.h, self.h.flow()
        h.writer.script = FIX_ADD
        flow.run_once()
        cfg = flow.repos[REPO]
        flow._fact("o/r#1", head="", feedback=["the base moved and your change conflicts with it"])
        self.assertIsNone(flow._catch_up_base("o/r#1", cfg, h.ledger.facts("o/r#1")))  # nothing moved
        new_base = self.advance_origin("README.md", "other work\n")
        self.assertIs(flow._catch_up_base("o/r#1", cfg, h.ledger.facts("o/r#1")), Step.AGAIN)
        facts = h.ledger.facts("o/r#1")
        conflict = ["the base moved and your change conflicts with it"]
        self.assertEqual((facts["base"], facts["feedback"]), (new_base, conflict))
        # Unfinished edits made on the old base keep it: moving would throw them away.
        flow._fact("o/r#1", base="0" * 40, seed_patch="eA==", seed_start="0" * 40)
        self.assertIsNone(flow._catch_up_base("o/r#1", cfg, h.ledger.facts("o/r#1")))
        self.assertEqual(h.ledger.facts("o/r#1")["base"], "0" * 40)

    def test_a_refusal_with_the_base_unmoved_still_goes_to_the_owner(self) -> None:
        h = self.h
        flow, head1, _ = self.publish_two()
        pull = h.forge.find_pull_request(REPO, str(h.ledger.facts("o/r#1")["branch"]))
        assert pull is not None
        h.forge.behind.add((REPO, pull.number))
        h.forge.checks[(REPO, head1)] = CheckState.PASSED
        flow.run_once()
        self.assertIs(h.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)
        self.assertIn("merge refused", h.notifier.sent[-1].body)

    def test_a_ticket_is_not_kept_up_forever(self) -> None:
        h = self.h
        flow = h.flow()
        h.writer.script = FIX_ADD
        flow.run_once()
        pull = h.forge.find_pull_request(REPO, str(h.ledger.facts("o/r#1")["branch"]))
        assert pull is not None
        for n in range(4):
            self.advance_origin("README.md", f"other work {n}\n")
            h.forge.behind.add((REPO, pull.number))
            h.forge.checks[(REPO, h.head_of("o/r#1"))] = CheckState.PASSED
            flow.run_once()
        self.assertIs(h.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)
        self.assertEqual(h.ledger.facts("o/r#1")["base_syncs"], 3)

    # -- an unfinished writer run -------------------------------------------

    def test_a_writer_that_runs_out_of_time_after_a_good_change_is_judged_on_what_it_did(self) -> None:
        h = self.h
        h.writer = TimedOutWriter(family="writer-family", script=FIX_ADD, early=1)
        flow = h.flow()
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.assertEqual(len(h.writer.started), 1)
        self.assertEqual(h.ledger.facts("o/r#1")["writer_runs"], 1)  # the timeout still counts as a run
        notes = [e.payload for e in h.ledger.events(kind=EventKind.GATE_DECISION, ticket_id="o/r#1")]
        self.assertTrue(any(n.get("decision") == "salvaged" for n in notes))

    def test_unfinished_edits_the_gate_refuses_start_the_next_run(self) -> None:
        h = self.h
        # The first run leaves a link out of the repository (refused by the patch gate) and runs out of time.
        h.writer = TimedOutWriter(
            family="writer-family", script="ln -s /etc/hosts evil && echo '# half' >> calc.py", early=1,
            later_script=f"test -L evil && test \"$(tail -n1 calc.py)\" = '# half' && rm evil && {FIX_ADD}",
        )  # fmt: skip
        flow = h.flow()
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.assertEqual(len(h.writer.started), 2)
        self.assertIn("its edits are in your working tree", h.writer.started[1].instructions)
        self.assertIsNone(h.ledger.facts("o/r#1").get("seed_patch"))  # used up once a candidate exists

    def test_a_timeout_with_no_edits_is_not_a_candidate(self) -> None:
        h = self.h
        h.writer = TimedOutWriter(family="writer-family", script="true", early=1, later_script=FIX_ADD)
        flow = h.flow()
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.assertEqual(len(h.writer.started), 2)  # the plain retry of an earlier gate, as before

    def test_a_writer_that_ran_out_of_quota_hands_its_edits_to_the_next(self) -> None:
        h = self.h
        backup = FakeAgent(name="backup", family="other-writer", script="test -f calc.py && " + FIX_ADD)
        h.writer = TimedOutWriter(family="writer-family", script="echo '# started' >> calc.py", early=1,
                                  reason=EndReason.QUOTA)  # fmt: skip
        flow = h.flow()
        flow.backup_writers = [backup]
        flow.run_once()
        self.assertEqual(len(backup.started), 1)
        patch = h.ledger.facts("o/r#1")
        self.assertIsNotNone(patch.get("head"))
        mirror_text = h.mirror.diff(str(patch["base"]), str(patch["head"]), max_bytes=100_000)
        self.assertIn("# started", mirror_text)  # the backup went on from the first writer's edits

    def test_a_hand_over_that_would_leave_no_independent_reviewer_waits_for_the_first_writer(self) -> None:
        # meme-sticker#1849/#1870/#1871 (2026-12-10): claude ran out of quota, codex went on from its edits, both
        # families had written the head and the two reviewer families left none independent: "needs 1 review
        # families, one not the writer's; passed: openai: configure more reviewers", hours after the reset.
        h = self.h
        backup = FakeAgent(name="backup", family="backup-family", script=FIX_ADD)
        h.writer = TimedOutWriter(family="writer-family", script="echo '# started' >> calc.py", early=1,
                                  reason=EndReason.QUOTA, later_script=FIX_ADD)  # fmt: skip
        h.writer.detail = "usage limit reached, try again in 2h"
        flow = h.flow()
        flow.backup_writers = [backup]
        flow.review_agents = [ScriptedReviewer("backup-family", [PASS], name="other"),
                              ScriptedReviewer("writer-family", [PASS], name="fresh")]  # fmt: skip
        flow.run_once()
        self.assertEqual(backup.started, [])  # its edits would leave no family to review the head independently
        self.assertNotIn("backup-family", str(h.ledger.facts("o/r#1").get("writer_families")))
        self.assertIsNot(h.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)
        self.assertEqual([n for n in h.notifier.sent if "waiting_human" in n.dedupe_key], [])

    def test_a_hand_over_waits_for_the_first_writer_at_most_six_hours_in_all(self) -> None:
        # Review of the hand-over wait: a first writer that keeps running out of quota with no reset time named would
        # keep the ticket waiting for ever, a fixed wait at a time; the wait is counted per ticket and ends.
        h = self.h
        backup = FakeAgent(name="backup", family="backup-family", script=FIX_ADD)
        h.writer = TimedOutWriter(family="writer-family",
                                  script="grep -q '# started' calc.py || echo '# started' >> calc.py",
                                  early=10_000, reason=EndReason.QUOTA)  # fmt: skip
        h.writer.detail = "usage limit reached"
        flow = h.flow()
        flow.backup_writers = [backup]
        flow.review_agents = [ScriptedReviewer("backup-family", [PASS], name="other"),
                              ScriptedReviewer("writer-family", [PASS], name="fresh")]  # fmt: skip
        start = h.now[0]
        while not backup.started and h.now[0] - start < 12 * 3600:
            flow.run_once()
            h.now[0] += 1800
        self.assertEqual(len(backup.started), 1)
        self.assertGreaterEqual(h.now[0] - start, 6 * 3600)

    def test_a_hand_over_with_an_independent_reviewer_left_goes_on_at_once(self) -> None:
        h = self.h
        backup = FakeAgent(name="backup", family="backup-family", script=FIX_ADD)
        h.writer = TimedOutWriter(family="writer-family", script="true", early=1, reason=EndReason.QUOTA)
        h.writer.detail = "usage limit reached, try again in 2h"
        flow = h.flow()
        flow.backup_writers = [backup]
        flow.review_agents = [ScriptedReviewer("backup-family", [PASS], name="other"),
                              ScriptedReviewer("writer-family", [PASS], name="fresh")]  # fmt: skip
        flow.run_once()
        self.assertEqual(len(backup.started), 1)  # the first writer wrote nothing of it: the head stays reviewable
        self.assertEqual(h.ledger.facts("o/r#1").get("writer_families"), ["backup-family"])

    # -- remote CI ------------------------------------------------------------

    def test_checks_pending_for_hours_tell_the_owner_once(self) -> None:
        h = self.h
        flow = h.flow()
        flow.run_once()
        flow.run_once()  # first look at the pending checks
        self.assertEqual([n for n in h.notifier.sent if "pending" in n.dedupe_key], [])
        h.now[0] += 7300
        for _ in range(3):
            flow.run_once()
        told = [n for n in h.notifier.sent if "ci pending" in n.dedupe_key]
        self.assertEqual(len(told), 1)
        self.assertIs(h.ledger.ticket("o/r#1").state, State.PUBLISHED)  # no state change

    def test_checks_failing_on_the_base_too_make_the_ticket_wait_not_rework(self) -> None:
        h = self.h
        flow = h.flow()
        flow.run_once()
        head = h.head_of("o/r#1")
        base = h.mirror.resolve(str(h.ledger.facts("o/r#1")["base"]))
        h.forge.branches[(REPO, "main")] = base
        h.forge.checks[(REPO, head)] = CheckState.FAILED
        h.forge.checks[(REPO, base)] = CheckState.FAILED
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        self.assertIs(h.ledger.ticket("o/r#1").state, State.WAITING_RESOURCE)
        self.assertEqual(len(h.writer.started), 1)
        self.assertEqual(len([n for n in h.notifier.sent if "base red" in n.dedupe_key]), 1)
        for _ in range(MAX_BASE_RED_WAITS):  # woken again and again while the base stays red
            h.now[0] += 3601
            flow.run_once()
        self.assertEqual(len(h.writer.started), 1)
        self.assertIs(h.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)
        self.assertEqual(len([n for n in h.notifier.sent if "base red" in n.dedupe_key]), 1)

    def test_checks_failing_only_on_the_change_still_go_back_to_the_writer(self) -> None:
        h = self.h
        flow = h.flow()
        flow.run_once()
        head = h.head_of("o/r#1")
        h.forge.branches[(REPO, "main")] = h.mirror.resolve(str(h.ledger.facts("o/r#1")["base"]))
        h.forge.checks[(REPO, head)] = CheckState.FAILED
        h.forge.checks[(REPO, h.forge.branches[(REPO, "main")])] = CheckState.PASSED
        self.assertEqual(flow.run_once()[0], ("o/r#1", Step.REWORK))

    def test_a_base_that_recovered_is_merged_into_the_change_before_the_writer_is_blamed(self) -> None:
        h = self.h
        flow = h.flow()
        flow.run_once()
        head = h.head_of("o/r#1")
        old_base = h.mirror.resolve(str(h.ledger.facts("o/r#1")["base"]))
        h.forge.branches[(REPO, "main")] = old_base
        h.forge.checks[(REPO, head)] = CheckState.FAILED
        h.forge.checks[(REPO, old_base)] = CheckState.FAILED
        flow.run_once()
        fixed = self.advance_origin("README.md", "the base is fixed\n")
        h.forge.branches[(REPO, "main")] = fixed
        h.forge.checks[(REPO, fixed)] = CheckState.PASSED
        h.now[0] += 3601
        flow.run_once()
        self.assertEqual(len(h.writer.started), 1, "the writer was not blamed")
        self.assertEqual(h.ledger.facts("o/r#1")["base"], fixed)

    def test_a_main_flow_that_fails_on_the_base_too_waits_and_follows_the_base_when_it_is_fixed(self) -> None:
        h = self.h
        (h.origin / ".autopilot" / "verify").write_text("echo 'database unreachable'; exit 1\n")
        git(h.origin, "commit", "-qam", "verify broken on main")
        flow = h.flow()
        flow.run_once()
        head = h.head_of("o/r#1")
        h.forge.checks[(REPO, head)] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        self.assertIs(h.ledger.ticket("o/r#1").state, State.WAITING_RESOURCE)
        self.assertEqual(len(h.writer.started), 1)  # not sent back
        self.assertEqual(len([n for n in h.notifier.sent if "base red" in n.dedupe_key]), 1)
        self.assertEqual(h.ledger.facts("o/r#1")["base_red_waits"], 1)
        (h.origin / ".autopilot" / "verify").write_text("exit 0\n")  # the base is repaired
        git(h.origin, "commit", "-qam", "verify repaired")
        h.now[0] += 3601
        self.assertEqual(flow.run_once(), [("o/r#1", Step.REWORK), ("o/r#1", Step.PUBLISHED)])
        self.assertEqual(len(h.writer.started), 1)
        h.forge.checks[(REPO, h.head_of("o/r#1"))] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [("o/r#1", Step.MERGED)])

    def test_a_first_review_is_one_round(self) -> None:
        h = self.h
        flow = h.flow()
        flow.run_once()
        self.assertEqual(flow._rounds("o/r#1"), 1)

    def test_required_status_check_merge_refusal_waits_then_merges(self) -> None:
        from autopilot.gate.flow_types import MERGE_CHECK_WAIT_SECONDS
        from autopilot.kernel.interfaces import ForgeNotMergeable

        h = self.h
        flow = h.flow()
        h.writer.script = FIX_ADD
        flow.run_once()
        head = h.head_of("o/r#1")
        h.forge.checks[(REPO, head)] = CheckState.PASSED
        real_merge = h.forge.merge

        def refusing_merge(repo: str, number: int, *, expected_head: str, expected_base: str) -> str:
            raise ForgeNotMergeable(
                f'PUT /repos/{repo}/pulls/{number}/merge: 405 Required status check "ai-review-verified" is failing.'
            )

        h.forge.merge = refusing_merge  # type: ignore[method-assign]
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PENDING)])
        self.assertIs(h.ledger.ticket("o/r#1").state, State.ENQUEUED)
        self.assertIsInstance(h.ledger.facts("o/r#1").get("merge_refused"), dict)
        # Still inside the grace window: stays pending rather than jumping to WAITING_HUMAN.
        h.now[0] += MERGE_CHECK_WAIT_SECONDS - 1
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PENDING)])
        self.assertIs(h.ledger.ticket("o/r#1").state, State.ENQUEUED)
        # Check turns green before timeout: merges cleanly and clears merge_refused.
        h.forge.merge = real_merge  # type: ignore[method-assign]
        self.assertEqual(flow.run_once(), [("o/r#1", Step.MERGED)])
        self.assertIsNone(h.ledger.facts("o/r#1").get("merge_refused"))

    def test_required_status_check_merge_refusal_escalates_after_timeout(self) -> None:
        from autopilot.gate.flow_types import MERGE_CHECK_WAIT_SECONDS
        from autopilot.kernel.interfaces import ForgeNotMergeable

        h = self.h
        flow = h.flow()
        h.writer.script = FIX_ADD
        flow.run_once()
        head = h.head_of("o/r#1")
        h.forge.checks[(REPO, head)] = CheckState.PASSED

        def refusing_merge(repo: str, number: int, *, expected_head: str, expected_base: str) -> str:
            raise ForgeNotMergeable(
                f'PUT /repos/{repo}/pulls/{number}/merge: 405 Required status check "ai-review-verified" is failing.'
            )

        h.forge.merge = refusing_merge  # type: ignore[method-assign]
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PENDING)])
        h.now[0] += MERGE_CHECK_WAIT_SECONDS + 1
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        self.assertIs(h.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)
        self.assertIn("merge refused", h.notifier.sent[-1].body)

    def test_required_pr_only_check_merge_refusal_triggers_local_review_without_respawn(self) -> None:
        from dataclasses import replace

        from autopilot.gate.local_review import LocalReviewSpec
        from autopilot.kernel.interfaces import FailedCheck, ForgeNotMergeable
        from tests.test_investigate import FakeOwner

        h = self.h
        flow = h.flow()
        owner = FakeOwner(state="running", polls=5)
        flow.owner = owner
        flow.local_reviews = {REPO: LocalReviewSpec(command="repo-review", release_comment="", providers={"o": "p"})}
        flow.repos = {REPO: replace(flow.repos[REPO], pr_only_checks=("ai-review-verified",))}
        h.writer.script = FIX_ADD
        flow.run_once()
        head = h.head_of("o/r#1")
        h.forge.checks[(REPO, head)] = CheckState.PASSED
        failing = (FailedCheck("ai-review-verified", ""),)
        h.forge.failed_checks = lambda repo, sha, base_branch: failing  # type: ignore[method-assign]

        def refusing_merge(repo: str, number: int, *, expected_head: str, expected_base: str) -> str:
            raise ForgeNotMergeable(
                f'PUT /repos/{repo}/pulls/{number}/merge: 405 Required status check "ai-review-verified" is failing.'
            )

        h.forge.merge = refusing_merge  # type: ignore[method-assign]
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PENDING)])
        self.assertIs(h.ledger.ticket("o/r#1").state, State.ENQUEUED)
        self.assertEqual(len(owner.started), 1)
        self.assertEqual(owner.started[0][0], "repo-review")
        # Pass 2 while check_state still reports PASSED must poll the running review, not spawn a second one.
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PENDING)])
        self.assertEqual(len(owner.started), 1)
        self.assertGreaterEqual(owner.looked, 1)


if __name__ == "__main__":
    unittest.main()
