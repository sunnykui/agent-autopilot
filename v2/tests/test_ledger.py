from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from autopilot.kernel.ledger import (
    EventKind,
    IntentStatus,
    Ledger,
    LedgerError,
    SlotsFull,
    StaleGeneration,
    Verdict,
)
from autopilot.kernel.states import State, TransitionError

S = State


class LedgerCase(unittest.TestCase):
    def setUp(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.path = Path(self._dir.name) / "ledger.db"
        self.ledger = self.open()

    def open(self) -> Ledger:
        ledger = Ledger(self.path, clock=lambda: 1000.0)
        self.addCleanup(ledger.close)
        return ledger

    def advance(self, ticket: str, *targets: State) -> None:
        for target in targets:
            self.ledger.move_ticket(ticket, target, reason="test", slot_limit=10)


class AuditTest(LedgerCase):
    def test_events_cannot_be_changed_or_deleted(self) -> None:
        self.ledger.create_ticket("t1", "repo-a")
        raw = sqlite3.connect(self.path)
        self.addCleanup(raw.close)
        for sql in ("UPDATE events SET payload = '{}'", "DELETE FROM events"):
            with self.subTest(sql=sql), self.assertRaises(sqlite3.DatabaseError):
                raw.execute(sql)

    def test_every_state_change_has_an_audit_event(self) -> None:
        self.ledger.create_ticket("t1", "repo-a")
        self.advance("t1", S.CLAIMED, S.RUNNING)
        events = self.ledger.events(kind=EventKind.TICKET, ticket_id="t1")
        self.assertEqual([e.payload["to"] for e in events], ["eligible", "claimed", "running"])

    def test_refused_transition_leaves_no_trace(self) -> None:
        self.ledger.create_ticket("t1", "repo-a")
        with self.assertRaises(TransitionError):
            self.ledger.move_ticket("t1", S.MERGED, reason="skip")
        self.assertEqual(self.ledger.ticket("t1").state, S.ELIGIBLE)
        self.assertEqual(len(self.ledger.events(ticket_id="t1")), 1)

    def test_reserved_kinds_cannot_be_forged_through_record(self) -> None:
        with self.assertRaises(LedgerError):
            self.ledger.record(EventKind.INTENT, None, {"event": "done"})
        self.ledger.record(EventKind.HUMAN_ACTION, None, {"action": "manual_merge", "minutes": 10})

    def test_state_survives_reopen(self) -> None:
        self.ledger.create_ticket("t1", "repo-a")
        self.advance("t1", S.CLAIMED)
        self.ledger.move_ticket("t1", S.WAITING_RESOURCE, reason="quota", wake="at:2000")
        again = self.open().ticket("t1")
        self.assertEqual(
            (again.state, again.resume_to, again.wake), (S.WAITING_RESOURCE, S.CLAIMED, "at:2000")
        )


class CountingTest(LedgerCase):
    def test_slots_and_published_cap(self) -> None:
        for ticket in ("t1", "t2", "t3"):
            self.ledger.create_ticket(ticket, "repo-a")
        self.ledger.create_ticket("other", "repo-b")
        self.advance("t1", S.CLAIMED, S.RUNNING)
        self.advance("t2", S.CLAIMED, S.RUNNING, S.PUBLISHED)
        self.advance("other", S.CLAIMED, S.RUNNING, S.PUBLISHED)
        self.assertEqual(self.ledger.slots_in_use(), 1)
        self.assertEqual(self.ledger.published_open("repo-a"), 1)
        # Not-yet-pushed waiting tickets take neither a slot nor a place under the cap.
        self.ledger.move_ticket("t1", S.WAITING_HUMAN, reason="ask", wake="approval:1")
        self.assertEqual(self.ledger.slots_in_use(), 0)
        self.assertEqual(self.ledger.published_open("repo-a"), 1)
        # A pushed ticket sent back for rework is still on the remote.
        self.advance("t2", S.RUNNING)
        self.assertEqual(self.ledger.published_open("repo-a"), 1)
        self.ledger.move_ticket("t2", S.WAITING_RESOURCE, reason="ci", wake="at:9")
        self.assertEqual(self.ledger.published_open("repo-a"), 1)
        self.advance("t2", S.RELEASED)
        self.assertEqual(self.ledger.published_open("repo-a"), 0)


class SlotTest(LedgerCase):
    def test_resuming_a_waiting_ticket_cannot_exceed_the_slot_limit(self) -> None:
        for ticket in ("a", "b"):
            self.ledger.create_ticket(ticket, "repo-a")
        for target in (S.CLAIMED, S.RUNNING):
            self.ledger.move_ticket("a", target, reason="t", slot_limit=1)
        self.ledger.move_ticket("a", S.WAITING_RESOURCE, reason="quota", wake="at:5")
        with self.assertRaises(LedgerError):
            self.ledger.move_ticket("b", S.CLAIMED, reason="no limit given")
        for target in (S.CLAIMED, S.RUNNING):
            self.ledger.move_ticket("b", target, reason="t", slot_limit=1)
        with self.assertRaises(SlotsFull):
            self.ledger.move_ticket("a", S.RUNNING, reason="resume", slot_limit=1)
        self.assertEqual(self.ledger.ticket("a").state, S.WAITING_RESOURCE)
        self.assertEqual(self.ledger.slots_in_use(), 1)
        self.ledger.move_ticket("b", S.PUBLISHED, reason="pushed")
        self.ledger.move_ticket("a", S.RUNNING, reason="resume", slot_limit=1)
        # Rework of a pushed ticket also needs a free slot.
        with self.assertRaises(SlotsFull):
            self.ledger.move_ticket("b", S.RUNNING, reason="rework", slot_limit=1)


class AttemptTest(LedgerCase):
    def test_every_run_gets_an_outcome(self) -> None:
        self.ledger.create_ticket("t1", "repo-a")
        first = self.ledger.start_attempt("t1")
        second = self.ledger.start_attempt("t1")
        self.ledger.finish_attempt(first, "published")
        with self.assertRaises(LedgerError):
            self.ledger.finish_attempt(first, "again")
        with self.assertRaises(LedgerError):
            self.ledger.finish_attempt(second, "")
        # Simulated crash: a new process finds the run without an outcome and back-fills it.
        reopened = self.open()
        self.assertEqual([a.attempt_id for a in reopened.unfinished_attempts()], [second])
        reopened.finish_attempt(second, "killed")
        self.assertEqual(reopened.unfinished_attempts(), [])


class IntentTest(LedgerCase):
    def test_intent_then_result(self) -> None:
        op = self.ledger.prepare_intent("push", "repo-a:agent/t1", generation=1, precondition="abc")
        self.assertEqual(self.ledger.begin_send(op).precondition, "abc")
        with self.assertRaises(LedgerError):
            self.ledger.begin_send(op)
        self.ledger.complete_intent(op, {"head": "def"})
        self.assertEqual(self.ledger.intent(op).status, IntentStatus.DONE)
        with self.assertRaises(LedgerError):
            self.ledger.begin_send(op)
        with self.assertRaises(LedgerError):
            self.ledger.complete_intent(op, {})

    def test_crash_between_remote_success_and_result(self) -> None:
        """The remote accepted the write, the gate died before recording it (SPEC §4.3)."""
        op = self.ledger.prepare_intent("merge", "repo-a#7", generation=1, precondition="head1")
        self.ledger.begin_send(op)
        self.ledger.close()
        restarted = self.open()
        pending = restarted.open_intents()
        self.assertEqual([i.op_id for i in pending], [op])
        self.assertEqual(pending[0].status, IntentStatus.SENDING)
        # Handed to the sender once; whether it went out is unknown, so it must not go out again.
        with self.assertRaises(LedgerError):
            restarted.begin_send(op)
        with self.assertRaises(LedgerError):
            restarted.prepare_intent("merge", "repo-a#7", generation=1)
        # Reconciliation found the merge on the remote: record it, do not send again.
        restarted.complete_intent(op, {"found_on_remote": True})
        self.assertEqual(restarted.open_intents(), [])
        with self.assertRaises(LedgerError):
            restarted.begin_send(op)

    def test_undecided_reconciliation_escalates_and_never_resends(self) -> None:
        op = self.ledger.prepare_intent("deploy", "target-a", generation=1)
        self.assertEqual(self.ledger.reconcile_undecided(op, max_tries=2), IntentStatus.RECONCILING)
        with self.assertRaises(LedgerError):
            self.ledger.begin_send(op)
        self.assertEqual(self.ledger.reconcile_undecided(op, max_tries=2), IntentStatus.NEEDS_HUMAN)
        self.assertEqual(self.ledger.open_intents(), [])
        self.assertEqual([i.op_id for i in self.ledger.unresolved_intents()], [op])
        with self.assertRaises(LedgerError):
            self.ledger.reconcile_undecided(op, max_tries=2)
        # While the owner has not settled it, the same write cannot be issued under a new id.
        with self.assertRaises(LedgerError):
            self.ledger.prepare_intent("deploy", "target-a", generation=1)
        # The owner settles it.
        self.ledger.fail_intent(op, {"settled_by": "owner"})
        self.assertEqual(self.ledger.intent(op).status, IntentStatus.FAILED)

    def test_old_generation_cannot_send(self) -> None:
        op = self.ledger.prepare_intent("comment", "repo-a#7", generation=1)
        self.assertEqual(self.ledger.advance_generation("cut-over"), 2)
        with self.assertRaises(StaleGeneration):
            self.ledger.begin_send(op)
        with self.assertRaises(StaleGeneration):
            self.ledger.prepare_intent("comment", "repo-a#7", generation=1)
        # The stale intent was never handed to the sender, so it is settled as not executed
        # before the write is issued again under the new generation.
        self.ledger.fail_intent(op, {"reason": "stale generation, never sent"})
        self.ledger.prepare_intent("comment", "repo-a#7", generation=2)


class EvidenceTest(LedgerCase):
    def test_evidence_is_bound_to_the_head(self) -> None:
        self.ledger.create_ticket("t1", "repo-a")
        self.ledger.record_evidence("t1", "review", "head1", Verdict.PASS, family="fam-a")
        self.ledger.record_evidence("t1", "review", "head1", Verdict.FAIL, family="fam-b")
        self.ledger.record_evidence("t1", "checks", "head1", Verdict.PASS)
        self.assertEqual(self.ledger.review_families_passed("t1", "head1"), {"fam-a"})
        self.assertEqual(self.ledger.review_families_passed("t1", "head2"), frozenset())
        with self.assertRaises(LedgerError):
            self.ledger.record_evidence("t1", "review", "", Verdict.PASS, family="fam-a")

    def test_detail_cannot_override_the_verdict_or_the_head(self) -> None:
        self.ledger.create_ticket("t1", "repo-a")
        for detail in ({"verdict": "pass"}, {"head_sha": "head2"}, {"family": "fam-b"}, {"kind": "x"}):
            with self.subTest(detail=detail), self.assertRaises(LedgerError):
                self.ledger.record_evidence(
                    "t1", "review", "head1", Verdict.FAIL, family="fam-a", detail=detail
                )
        self.assertEqual(self.ledger.events(kind=EventKind.EVIDENCE), [])
        with self.assertRaises(LedgerError):
            self.ledger.start_attempt("t1", {"event": "finish"})

    def test_evidence_cannot_be_written_through_record(self) -> None:
        with self.assertRaises(LedgerError):
            self.ledger.record(
                EventKind.EVIDENCE,
                "t1",
                {"kind": "review", "head_sha": "h", "verdict": "pass", "family": "a"},
            )

    def test_latest_verdict_wins(self) -> None:
        self.ledger.create_ticket("t1", "repo-a")
        self.ledger.record_evidence("t1", "review", "head1", Verdict.PASS, family="fam-a")
        self.ledger.record_evidence("t1", "review", "head1", Verdict.FAIL, family="fam-a")
        self.assertEqual(self.ledger.review_families_passed("t1", "head1"), frozenset())


if __name__ == "__main__":
    unittest.main()
