"""The quality brake (SPEC §6.5): reverts, acceptance failures and runs without a result pause merging by themselves."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from autopilot.gate.approvals import ApprovalError, Approvals
from autopilot.gate.approve import apply, ask, give
from autopilot.gate.brake import DAY, Brake, Evidence, Rules, pull_title, reverted_tickets
from autopilot.gate.flow import Step
from autopilot.gate.mirror import GitError, Mirror
from autopilot.gate.ramp import WORKER_CRASH
from autopilot.kernel.interfaces import CheckState, Notice
from autopilot.kernel.ledger import EventKind, Ledger
from autopilot.plugins.fakes import FakeNotifier
from tests import test_flow
from tests.test_flow import REPO, SIGNATURE, git

NOW = 10_000_000.0


class BrakeCase(unittest.TestCase):
    """A brake over a ledger with a clock we move, and reverts we choose."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.now = [NOW]
        self.ledger = Ledger(self.root / "ledger.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)
        self.notifier = FakeNotifier()
        self.reverts: int | None = 0
        self.rules = Rules()
        self.brake = Brake(
            self.ledger, lambda repo: self.rules, lambda repo, since: self.reverts, self.notifier,
            lambda: [REPO], clock=lambda: self.now[0],
        )  # fmt: skip

    def claim(self, number: int) -> str:
        ticket = f"{REPO}#{number}"
        self.ledger.create_ticket(ticket, REPO)
        from autopilot.kernel.states import State

        self.ledger.move_ticket(ticket, State.CLAIMED, reason="t", slot_limit=99)
        return ticket

    def fail_acceptance(self, ticket: str, round_: int) -> None:
        self.ledger.record(EventKind.FACT, ticket, {"acceptance_failures": round_, "acceptance_round": f"r{round_}"})

    def crash(self, ticket: str) -> None:
        self.ledger.record(EventKind.FACT, ticket, {WORKER_CRASH: "died"})

    def arm(self) -> None:
        self.assertIn("armed", self.brake.evaluate(REPO))
        self.now[0] += EVALUATE_PAUSE

    def look(self) -> str:
        self.now[0] += EVALUATE_PAUSE
        return self.brake.evaluate(REPO)


EVALUATE_PAUSE = 700.0


class Signals(BrakeCase):
    def test_a_brake_that_has_not_looked_yet_lets_merging_go(self) -> None:
        self.assertEqual(self.brake.stopped(REPO), "")
        self.assertEqual(self.brake.status(REPO), "not evaluated yet")

    def test_two_reverts_pause_merging_and_the_owner_hears_once(self) -> None:
        self.arm()
        self.reverts = 2
        self.assertIn("paused", self.look())
        self.assertIn("2 of its merges were reverted", self.brake.stopped(REPO))
        self.assertEqual(len(self.notifier.sent), 1)
        self.assertTrue(self.notifier.sent[0].urgent)
        self.look()
        self.look()
        self.assertEqual(len(self.notifier.sent), 1)  # still paused: told once

    def test_a_pause_whose_notice_failed_tells_the_owner_on_a_later_look(self) -> None:
        real = self.notifier.notify
        calls = []

        def flaky(notice: Notice) -> None:
            calls.append(notice)
            if len(calls) == 1:
                raise OSError("channel down")
            real(notice)

        self.notifier.notify = flaky  # type: ignore[method-assign]
        self.arm()
        self.reverts = 2
        with self.assertRaises(OSError):
            self.look()
        self.assertIn("2 of its merges", self.brake.stopped(REPO))  # the pause itself stands
        self.look()
        self.assertEqual(len(self.notifier.sent), 1)
        self.look()
        self.assertEqual(len(calls), 2)  # told once it went out; not again

    def test_it_opens_by_itself_when_the_window_is_clean_again(self) -> None:
        self.arm()
        self.reverts = 2
        self.look()
        self.reverts = 1
        self.assertIn("opened", self.look())
        self.assertEqual(self.brake.stopped(REPO), "")
        self.assertEqual(self.brake.status(REPO), "open")

    def test_acceptance_failures_pause_merging_and_ageing_out_opens_it(self) -> None:
        self.arm()
        one, two = self.claim(1), self.claim(2)
        self.fail_acceptance(one, 1)
        self.assertEqual(self.look(), "")
        self.fail_acceptance(two, 1)
        self.assertIn("2 acceptance failures", self.look())
        self.now[0] += 8 * DAY  # both fall out of the 7 day window
        self.assertIn("opened", self.look())

    def test_runs_without_a_result_count_as_a_share_of_claims_with_a_minimum(self) -> None:
        self.arm()
        tickets = [self.claim(n) for n in range(1, 5)]
        self.crash(tickets[0])
        self.crash(tickets[1])
        self.assertEqual(self.look(), "")  # 2 of 4: under the minimum of 5 claims
        tickets.append(self.claim(5))
        self.assertIn("2 of 5 claimed tickets ended without a result", self.look())

    def test_a_limit_of_zero_turns_its_signal_off_and_never_pauses_everything(self) -> None:
        self.rules = Rules(max_reverts=0, max_acceptance_failures=0, max_no_result_percent=0)
        self.arm()
        self.reverts = 50
        ticket = self.claim(1)
        self.crash(ticket)
        self.fail_acceptance(ticket, 1)
        self.assertEqual(self.look(), "")
        self.assertEqual(self.brake.stopped(REPO), "")

    def test_what_happened_before_the_brake_looked_first_does_not_trip_it(self) -> None:
        ticket = self.claim(1)
        self.crash(ticket)
        self.fail_acceptance(ticket, 1)
        self.fail_acceptance(ticket, 2)
        self.now[0] += 100
        self.arm()
        self.assertEqual(self.look(), "")
        self.assertEqual(self.brake.stopped(REPO), "")


class Unknown(BrakeCase):
    def test_a_revert_count_that_cannot_be_read_never_trips_a_closed_brake(self) -> None:
        self.arm()
        self.reverts = None
        self.assertEqual(self.look(), "")
        self.assertEqual(self.brake.stopped(REPO), "")

    def test_a_revert_count_that_cannot_be_read_never_opens_a_paused_brake(self) -> None:
        self.arm()
        self.reverts = 3
        self.look()
        self.reverts = None
        self.assertEqual(self.look(), "")
        self.assertIn("quality brake", self.brake.stopped(REPO))

    def test_known_bad_evidence_trips_even_when_another_signal_is_unknown(self) -> None:
        self.arm()
        self.reverts = None
        ticket = self.claim(1)
        self.fail_acceptance(ticket, 1)
        self.fail_acceptance(ticket, 2)
        self.assertIn("acceptance failures", self.look())

    def test_a_git_failure_in_the_revert_reader_is_unknown(self) -> None:
        def broken(repo: str, since: float) -> int:
            raise GitError("no history")

        self.brake.reverts = broken
        self.arm()
        evidence = self.brake.evidence(REPO, self.rules, 0.0)
        self.assertIsNone(evidence.reverts)
        self.assertFalse(Brake.readable(self.rules, evidence))
        self.assertEqual(Brake.trips(self.rules, Evidence(None, 0, 0, 0)), [])


class OwnerHoldAndState(BrakeCase):
    def test_hold_stop_keeps_it_stopped_with_a_clean_window_and_go_keeps_it_going(self) -> None:
        self.arm()
        self.brake.hold(REPO, "stop", "a1")
        self.assertEqual(self.look(), "")
        self.assertIn("owner holds merging stopped", self.brake.stopped(REPO))
        self.reverts = 5
        self.brake.hold(REPO, "go", "a2")
        self.assertIn("paused", self.look())  # the signals still show what they show ...
        self.assertEqual(self.brake.stopped(REPO), "")  # ... but the owner's hold decides
        self.brake.hold(REPO, "", "a3")
        self.assertIn("quality brake", self.brake.stopped(REPO))

    def test_handing_back_to_the_signals_counts_from_the_hand_back(self) -> None:
        # The owner let merging go over failures they judged not the product's; handing back must not re-trip on them.
        self.arm()
        ticket = self.claim(1)
        self.fail_acceptance(ticket, 1)
        self.fail_acceptance(ticket, 2)
        self.assertIn("acceptance failures", self.look())
        self.brake.hold(REPO, "go", "a1")
        self.now[0] += EVALUATE_PAUSE
        self.brake.hold(REPO, "", "a2")
        self.look()
        self.assertEqual(self.brake.stopped(REPO), "")
        self.fail_acceptance(ticket, 3)  # a new failure after the hand-back counts as before
        self.fail_acceptance(ticket, 4)
        self.assertIn("acceptance failures", self.look())

    def test_a_fix_forward_retrying_for_a_slot_does_not_count_its_old_failure_again(self) -> None:
        # 2026-12-09 review: a fix forward waiting for a slot writes its failed round again on every try, and after
        # the hand-back those retries counted the old failures as new ones.
        self.arm()
        ticket = self.claim(1)

        def failed(n: int) -> None:
            self.ledger.record(EventKind.FACT, ticket, {"acceptance_failed": f"run-{n}"})

        failed(1)
        failed(2)
        self.assertIn("acceptance failures", self.look())
        self.brake.hold(REPO, "go", "a1")
        self.now[0] += EVALUATE_PAUSE
        self.brake.hold(REPO, "", "a2")
        self.now[0] += 10
        failed(1)  # the retries carry the old rounds' names
        failed(2)
        self.look()
        self.assertEqual(self.brake.stopped(REPO), "")

    def test_an_owner_hold_given_during_a_slow_evaluation_is_never_overwritten(self) -> None:
        self.arm()
        self.reverts = 3

        def slow(repo: str, since: float) -> int:
            self.brake.hold(REPO, "go", "owner")  # the owner signs while the signals are being read
            return 3

        self.brake.reverts = slow
        self.look()
        self.assertEqual(self.brake.stopped(REPO), "")
        self.assertIn("lets merging go", self.brake.status(REPO))

    def test_an_unreadable_state_means_stopped(self) -> None:
        wrong = {"paused": "yes", "since": 1, "reason": ""}
        for bad in ({"auto": "garbage"}, {"auto": wrong}, {"hold": {"mode": "x"}}):
            ledger = Ledger(self.root / f"bad{len(str(bad))}.db")
            self.addCleanup(ledger.close)
            ledger.record(EventKind.FACT, f"brake:{REPO}", bad)
            brake = Brake(ledger, lambda r: self.rules, lambda r, s: 0, self.notifier, lambda: [REPO])
            self.assertIn("cannot be read", brake.stopped(REPO), bad)
            self.assertIn("merging is stopped", brake.status(REPO))
            self.assertEqual(brake.evaluate(REPO), "")  # no automatic repair of a state nobody understands

    def test_a_ledger_that_fails_reading_means_stopped(self) -> None:
        def broken(ticket_id: str) -> dict[str, object]:
            raise OSError("disk")

        self.ledger.facts = broken  # type: ignore[method-assign]
        self.assertIn("cannot be read", self.brake.stopped(REPO))


class RevertDetection(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        git(self.repo, "init", "-q", "-b", "main")
        self.ledger = Ledger(self.root / "ledger.db")
        self.addCleanup(self.ledger.close)
        self.mirror = Mirror.init(self.root / "m.git")
        self.commit("base")

    def commit(self, message: str) -> str:
        (self.repo / "f.txt").write_text(message + "\n" + str(len(list(self.repo.iterdir()))) + message)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", message)
        return git(self.repo, "rev-parse", "HEAD")

    def merged(self, number: int, title: str, sha: str) -> str:
        ticket = f"{REPO}#{number}"
        self.ledger.create_ticket(ticket, REPO)
        self.ledger.record(EventKind.FACT, ticket, {"title": title, "merge_sha": sha})
        return ticket

    def tip(self) -> str:
        git(self.mirror.git_dir, "fetch", "-q", str(self.repo), "+refs/heads/main:refs/heads/main")
        return "refs/heads/main"

    def found(self, since: float = 0.0) -> set[str]:
        return reverted_tickets(self.mirror, self.ledger, REPO, self.tip(), since)

    def test_a_revert_commit_names_the_merge_it_undoes_whatever_its_age(self) -> None:
        sha = self.commit("autopilot: fix a")
        ticket = self.merged(1, "fix a", sha)
        self.commit("more work")
        self.assertEqual(self.found(), set())
        self.commit(f'Revert "autopilot: fix a"\n\nThis reverts commit {sha}.')
        self.assertEqual(self.found(), {ticket})

    def test_a_github_button_revert_without_a_commit_id_is_found_by_title_and_counted_once(self) -> None:
        sha = self.commit("autopilot: fix b")
        ticket = self.merged(2, "fix  b", sha)  # an issue title with a double space: the pull title has one
        self.commit('Revert "autopilot: fix b" (#41)')
        self.commit(f'Revert "autopilot: fix b"\n\nThis reverts commit {sha}.')  # the same merge, reverted again
        self.assertEqual(self.found(), {ticket})

    def test_a_merge_replaced_by_a_fix_forward_can_still_be_found_reverted(self) -> None:
        sha = self.commit("autopilot: fix d")
        ticket = self.merged(4, "fix d", sha)
        self.ledger.record(EventKind.FACT, ticket, {"merge_sha": "", "fixed_merge_sha": sha})  # as acceptance does
        self.commit(f'Revert "autopilot: fix d"\n\nThis reverts commit {sha}.')
        self.assertEqual(self.found(), {ticket})

    def test_the_gates_own_revert_after_a_failed_release_counts(self) -> None:
        sha = self.commit("autopilot: fix g")
        ticket = self.merged(7, "fix g", sha)
        self.commit(f"Revert {ticket} after a failed release\n\nTakes {sha[:12]} back out.\n\nRefs #7")
        self.assertEqual(self.found(), {ticket})

    def test_a_window_longer_than_the_history_read_is_unknown_not_zero(self) -> None:
        sha = self.commit("autopilot: fix e")
        self.merged(5, "fix e", sha)
        self.commit(f"Revert it\n\nThis reverts commit {sha}.")
        for n in range(5):
            self.commit(f"later {n}")
        with self.assertRaises(GitError):
            self.mirror.log(self.tip(), since=0.0, limit=4, complete=True)
        self.assertEqual(len(self.mirror.log(self.tip(), since=0.0, limit=4)), 4)  # the old call is unchanged

    def test_a_revert_of_a_revert_and_unknown_merges_count_for_nothing(self) -> None:
        sha = self.commit("autopilot: fix c")
        self.merged(3, "fix c", sha)
        self.commit('Revert "Revert "autopilot: fix c""')
        self.commit("This reverts commit " + "ab" * 20)
        self.commit('Revert "something somebody else wrote"')
        self.assertEqual(self.found(), set())

    def test_reverts_older_than_the_window_are_not_counted(self) -> None:
        sha = self.commit("autopilot: fix d")
        self.merged(4, "fix d", sha)
        self.commit(f"Revert it\n\nThis reverts commit {sha}.")
        self.assertEqual(self.found(since=4_000_000_000.0), set())
        self.assertEqual(pull_title("x\ny"), "autopilot: x y")


class MergeIsHeld(unittest.TestCase):
    """The brake as the flow and the broker see it, with the flow's own fake code host."""

    def setUp(self) -> None:
        self.h = test_flow.FlowTest("test_issue_to_merge")
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)
        self.stop = ""
        self.flow = self.h.flow()
        self.flow.broker.merge_stop = lambda repo: self.stop

    def publish(self) -> str:
        self.assertEqual(self.flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.h.forge.checks[(REPO, self.h.head_of("o/r#1"))] = CheckState.PASSED
        return "o/r#1"

    def test_tickets_are_still_published_but_nothing_merges_while_merging_is_stopped(self) -> None:
        self.stop = "quality brake: test"
        ticket = self.publish()
        self.assertEqual(self.flow.run_once(), [(ticket, Step.PENDING)])
        self.assertFalse(any(p.merged for p in self.h.forge.pulls.values()))
        self.stop = ""
        self.assertEqual(self.flow.run_once(), [(ticket, Step.MERGED)])

    def test_the_merge_re_reads_the_brake_right_before_sending(self) -> None:
        ticket = self.publish()
        self.flow.merge_hold = lambda repo: ""  # the flow's own look found it free ...
        self.stop = "quality brake: closed a moment ago"  # ... and the brake closed before the send
        self.assertEqual(self.flow.settle(ticket), Step.PENDING)
        self.assertEqual([w for w in self.h.forge.writes if w.startswith("merge")], [])
        self.assertFalse(any(p.merged for p in self.h.forge.pulls.values()))
        self.assertEqual(self.h.ledger.unresolved_intents(), [])  # nothing was prepared, so nothing to reconcile


class OwnerApproval(unittest.TestCase):
    """A hold is a signed approval, applied by the scheduler like the others."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ledger = Ledger(Path(tmp.name) / "l.db")
        self.addCleanup(self.ledger.close)
        self.notifier = FakeNotifier()
        self.brake = Brake(self.ledger, lambda r: Rules(), lambda r, s: 0, self.notifier, lambda: [REPO])
        self.approvals = Approvals(self.ledger, Path(tmp.name) / "signers", verify=lambda *a: True)

        class Flow:
            notifier = self.notifier

        class Gate:
            pass

        self.gate = Gate()
        self.gate.ledger, self.gate.approvals, self.gate.brake = self.ledger, self.approvals, self.brake  # type: ignore[attr-defined]
        self.gate.flow = Flow()  # type: ignore[attr-defined]
        signers = Path(tmp.name) / "signers"
        signers.write_text("owner ssh-ed25519 AAAA\n")
        signers.chmod(0o600)
        Path(tmp.name).chmod(0o700)

    def args(self, what: str):  # type: ignore[no-untyped-def]
        import argparse

        return argparse.Namespace(what=what, repo=REPO)

    def test_the_owner_holds_the_brake_with_a_signature_and_the_hold_is_applied_once(self) -> None:
        request = ask(self.gate, self.args("brake-stop"))
        self.assertEqual(request.action, "brake-stop")
        self.assertEqual(self.brake.stopped(REPO), "")  # nothing changes before the signature comes back
        give(self.gate, request.id, SIGNATURE)
        self.assertEqual(self.brake.stopped(REPO), "")  # nor before the scheduler applies it
        self.assertEqual(len(apply(self.gate)), 1)
        self.assertIn("owner holds merging stopped", self.brake.stopped(REPO))
        with self.assertRaises(ApprovalError):
            give(self.gate, request.id, SIGNATURE)  # used up
        again = ask(self.gate, self.args("brake-auto"))
        give(self.gate, again.id, SIGNATURE)
        apply(self.gate)
        self.assertEqual(self.brake.stopped(REPO), "")

    def test_a_hold_asked_for_before_the_brake_moved_is_not_accepted_after(self) -> None:
        request = ask(self.gate, self.args("brake-go"))
        self.brake.evaluate(REPO)  # the brake arms: its state moved on
        with self.assertRaises(ApprovalError):
            give(self.gate, request.id, SIGNATURE)

    def test_two_approvals_bound_to_one_state_cannot_both_be_applied(self) -> None:
        stop = ask(self.gate, self.args("brake-stop"))
        go = ask(self.gate, self.args("brake-go"))  # asked while the state was the same
        give(self.gate, stop.id, SIGNATURE)
        give(self.gate, go.id, SIGNATURE)  # both checks pass: nothing has been applied yet
        apply(self.gate)
        apply(self.gate)
        self.assertIn("owner holds merging stopped", self.brake.stopped(REPO))  # the later one did not override it

    def test_an_applied_hold_found_again_after_a_crash_is_not_refused(self) -> None:
        stop = ask(self.gate, self.args("brake-stop"))
        give(self.gate, stop.id, SIGNATURE)
        self.brake.hold(REPO, "stop", stop.id)  # applied, but the gate died before marking it
        self.assertEqual(len(apply(self.gate)), 1)
        self.assertIn("owner holds merging stopped", self.brake.stopped(REPO))




class SteadyStateFacts(BrakeCase):
    def test_steady_state_evaluate_writes_no_extra_facts(self) -> None:
        self.arm()
        before = len(self.ledger.events(kind=EventKind.FACT, ticket_id=f"brake:{REPO}"))
        for _ in range(5):
            self.assertEqual(self.look(), "")
        after = len(self.ledger.events(kind=EventKind.FACT, ticket_id=f"brake:{REPO}"))
        self.assertEqual(after, before)
        # Releasing an owner hold resets checked=0.0 and still re-evaluates immediately.
        self.brake.hold(REPO, "", "a1")
        self.reverts = 2
        self.assertIn("paused", self.brake.evaluate(REPO))


if __name__ == "__main__":
    unittest.main()
