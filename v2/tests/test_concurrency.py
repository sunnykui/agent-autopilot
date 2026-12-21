"""Several gate processes at once: locks, the slot cap, workers and the throughput ramp."""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from autopilot.gate import ramp
from autopilot.gate.broker import Broker
from autopilot.gate.report import Digest
from autopilot.gate.rooms import QueuedRooms
from autopilot.gate.workers import MAX_CRASHES, Workers, holding_lock, ticket_lock
from autopilot.kernel import locks
from autopilot.kernel.interfaces import Notice, Role, SandboxBusy
from autopilot.kernel.ledger import EventKind, IntentStatus, Ledger, SlotsFull
from autopilot.kernel.states import State
from autopilot.plugins.fakes import FakeForge, FakeIsolation, FakeNotifier

ROOT = Path(__file__).resolve().parent.parent


class Base(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.ledger = Ledger(self.dir / "ledger.db")
        self.addCleanup(self.ledger.close)

    def hold_elsewhere(self, path: Path) -> subprocess.Popen[bytes]:
        """Another process holding the lock at ``path`` until killed."""
        code = (
            "import fcntl, os, sys, time; fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT); "
            "fcntl.flock(fd, fcntl.LOCK_EX); print('held', flush=True); time.sleep(60)"
        )
        proc = subprocess.Popen([sys.executable, "-c", code, str(path)], stdout=subprocess.PIPE)
        assert proc.stdout is not None and proc.stdout.readline() == b"held\n"
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        return proc


class LockTest(Base):
    def test_a_lock_is_let_go_when_its_holder_dies(self) -> None:
        path = self.dir / "x.lock"
        proc = self.hold_elsewhere(path)
        self.assertTrue(locks.is_held(path))
        with self.assertRaises(locks.Busy), locks.held(path, wait=0.3):
            pass
        proc.kill()
        proc.wait()
        with locks.held(path, wait=5):  # had at once now that the holder is gone
            self.assertTrue(locks.is_held(path))

    def test_two_holders_in_one_process_exclude_each_other(self) -> None:
        path = self.dir / "y.lock"
        with locks.held(path):
            self.assertTrue(locks.is_held(path))
        self.assertFalse(locks.is_held(path))


class SlotCapTest(Base):
    def test_the_ramp_cap_bounds_every_move_into_a_slot(self) -> None:
        for n in (1, 2, 3):
            self.ledger.create_ticket(f"o/r#{n}", "o/r")
        self.ledger.set_slot_cap(1, {"reason": "test"})
        self.ledger.move_ticket("o/r#1", State.CLAIMED, reason="x", slot_limit=3)
        with self.assertRaises(SlotsFull):  # configured for 3, the ramp allows 1
            self.ledger.move_ticket("o/r#2", State.CLAIMED, reason="x", slot_limit=3)
        self.ledger.set_slot_cap(3, {"reason": "test"})
        self.ledger.move_ticket("o/r#2", State.CLAIMED, reason="x", slot_limit=2)
        with self.assertRaises(SlotsFull):  # and the configured limit still holds
            self.ledger.move_ticket("o/r#3", State.CLAIMED, reason="x", slot_limit=2)

    def test_events_after_a_sequence_number(self) -> None:
        first = self.ledger.record(EventKind.FACT, "t", {"a": 1})
        self.ledger.record(EventKind.FACT, "t", {"a": 2})
        self.assertEqual([e.payload for e in self.ledger.events(after=first)], [{"a": 2}])


class BrokerLockTest(Base):
    def test_reconciliation_leaves_a_write_in_flight_in_another_process_alone(self) -> None:
        broker = Broker(FakeForge(), self.ledger)
        op = self.ledger.prepare_intent("push", "o/r:b", generation=1, detail={"repo": "o/r", "branch": "b"})
        holder = self.hold_elsewhere(self.ledger.lock_path("broker"))  # a worker between prepare and send
        self.assertEqual(broker.reconcile(), {})
        self.assertEqual([i.op_id for i in self.ledger.open_intents()], [op])
        holder.kill()
        holder.wait()
        self.assertEqual(broker.reconcile(), {op: IntentStatus.FAILED})  # nobody sends it: never sent

    def test_every_write_of_the_broker_holds_the_lock(self) -> None:
        # A static contract: a write method added later without the lock would let reconciliation race it.
        source = (ROOT / "autopilot/gate/broker.py").read_text()
        writers = set(re.findall(r"\n    def (\w+)\([^)]*?\)[^:]*:(?:(?!\n    def ).)*?prepare_intent", source, re.S))
        locked = set(re.findall(r"@_one_writer\n    def (\w+)", source))
        self.assertTrue(writers)
        self.assertEqual(writers, locked)


class FetchContractTest(unittest.TestCase):
    def test_only_the_mirror_fetches(self) -> None:
        # Fetching outside Mirror.fetch skips its lock: two processes could read each other's branch tip.
        offenders = [
            str(path.relative_to(ROOT))
            for path in (ROOT / "autopilot").rglob("*.py")
            if path.name not in ("mirror.py",) and "plugins" not in path.parts
            and re.search(r"forge\.fetch\(", path.read_text())
        ]  # fmt: skip
        self.assertEqual(offenders, [])


class RampTest(Base):
    PATH = (State.RUNNING, State.PUBLISHED, State.ENQUEUED, State.MERGED, State.DEPLOYED, State.VERIFIED,
            State.CLOSED)  # fmt: skip

    def close(self, n: int, *, claim: bool = True) -> None:
        ticket = f"o/r#{n}"
        if claim:
            self.ledger.create_ticket(ticket, "o/r")
            self.ledger.move_ticket(ticket, State.CLAIMED, reason="x", slot_limit=99)
        for state in self.PATH:
            self.ledger.move_ticket(ticket, state, reason="x", slot_limit=99)

    def test_it_climbs_one_level_per_quiet_stretch_up_to_the_owners_ceiling(self) -> None:
        self.assertIsNone(ramp.step(self.ledger, 3))
        self.assertEqual((ramp.current(self.ledger).level, self.ledger.slot_cap()), (1, 1))
        for n in range(ramp.LEVEL_UP - 1):
            self.close(n)
        self.assertIsNone(ramp.step(self.ledger, 3))
        self.close(99)
        self.assertIn("up to 2 slots", ramp.step(self.ledger, 3) or "")
        self.assertEqual(self.ledger.slot_cap(), 2)
        self.assertIsNone(ramp.step(self.ledger, 3))  # the same tickets do not count twice
        for n in range(100, 100 + ramp.LEVEL_UP):
            self.close(n)
        ramp.step(self.ledger, 3)
        for n in range(200, 200 + ramp.LEVEL_UP):
            self.close(n)
        self.assertIsNone(ramp.step(self.ledger, 3))  # at the ceiling
        self.assertEqual(self.ledger.slot_cap(), 3)
        ramp.step(self.ledger, 2)  # the owner lowered slots.max
        self.assertEqual(self.ledger.slot_cap(), 2)

    def test_only_tickets_claimed_at_the_level_count(self) -> None:
        for n in range(ramp.LEVEL_UP):  # claimed before the level was set, closed after it
            self.ledger.create_ticket(f"o/r#{n}", "o/r")
            self.ledger.move_ticket(f"o/r#{n}", State.CLAIMED, reason="x", slot_limit=99)
        ramp.step(self.ledger, 2)
        for n in range(ramp.LEVEL_UP):
            self.close(n, claim=False)
        self.assertIsNone(ramp.step(self.ledger, 2))

    def test_an_incident_drops_it_to_one_and_starts_the_count_again(self) -> None:
        ramp.step(self.ledger, 3)
        for n in range(ramp.LEVEL_UP):
            self.close(n)
        ramp.step(self.ledger, 3)
        self.ledger.record(EventKind.GATE_DECISION, "o/r#7", {"gate": "flow", "decision": "fault", "note": "boom"})
        self.assertIn("back to 1 slot", ramp.step(self.ledger, 3) or "")
        self.assertEqual(self.ledger.slot_cap(), 1)
        for n in range(10, 10 + ramp.LEVEL_UP - 1):
            self.close(n)
        self.ledger.record(EventKind.FACT, "o/r#8", {"worker_crashes": 1, ramp.WORKER_CRASH: "exited with 1"})
        self.assertIsNone(ramp.step(self.ledger, 3))  # already at 1: nothing new to say, but the count restarts
        self.close(50)
        self.assertIsNone(ramp.step(self.ledger, 3))
        self.assertEqual(self.ledger.slot_cap(), 1)

    def test_with_the_ramp_off_it_stays_at_the_ceiling_through_incidents(self) -> None:
        ramp.step(self.ledger, 3)
        self.assertEqual(self.ledger.slot_cap(), 1)
        self.assertIn("ramp off", ramp.fixed(self.ledger, 3) or "")
        self.assertEqual(self.ledger.slot_cap(), 3)
        self.ledger.record(EventKind.GATE_DECISION, "o/r#7", {"gate": "flow", "decision": "fault", "note": "boom"})
        self.assertIsNone(ramp.fixed(self.ledger, 3))
        self.assertEqual(self.ledger.slot_cap(), 3)
        ramp.fixed(self.ledger, 2)  # the owner lowered slots.max
        self.assertEqual(self.ledger.slot_cap(), 2)

    def test_an_event_that_came_in_while_deciding_is_never_skipped(self) -> None:
        # Found in review: a fault written between the read and the level change was never looked at again.
        ramp.step(self.ledger, 3)
        for n in range(ramp.LEVEL_UP):
            self.close(n)
        seen = self.ledger.events()[-1].seq
        self.ledger.record(EventKind.GATE_DECISION, "o/r#7", {"decision": "fault", "note": "meanwhile"})
        self.assertFalse(self.ledger.set_slot_cap(2, {"reason": "late"}, seen=seen))
        self.assertIsNone(ramp.step(self.ledger, 3))  # decided again: the fault is seen, it stays at 1
        self.assertEqual(self.ledger.slot_cap(), 1)

    def test_what_counts_as_an_incident(self) -> None:
        cases: list[tuple[EventKind, dict[str, object]]] = [
            (EventKind.GATE_DECISION, {"decision": "fault"}),
            (EventKind.FACT, {ramp.WORKER_CRASH: "hung"}),
            (EventKind.FACT, {"batch": {"phase": "failed"}}),
        ]
        for kind, payload in cases:
            seq = self.ledger.record(kind, "o/r#1", payload)
            self.assertIsNotNone(ramp.incident(self.ledger.events(after=seq - 1)[0]), payload)
        seq = self.ledger.record(EventKind.FACT, "o/r#1", {"batch": {"phase": "verified"}, "worker_crashes": 0})
        self.assertIsNone(ramp.incident(self.ledger.events(after=seq - 1)[0]))
        self.ledger.create_ticket("o/r#2", "o/r")
        for state in (State.CLAIMED, State.RUNNING, State.EXHAUSTED):
            self.ledger.move_ticket("o/r#2", state, reason="x", slot_limit=99)
        self.assertIn("ran out", ramp.incident(self.ledger.events(kind=EventKind.TICKET)[-1]) or "")


class WorkersTest(Base):
    def workers(self, codes: list[int], *, deadline: float = 60.0) -> tuple[Workers, list[tuple[str, str]], list[int]]:
        failed: list[tuple[str, str]] = []
        cleaned: list[int] = []
        script = iter(codes)

        def spawn(argv: object) -> subprocess.Popen[bytes]:
            code = next(script)
            body = f"import sys, time; time.sleep({0.0 if code >= 0 else 30}); sys.exit({max(code, 0)})"
            return subprocess.Popen([sys.executable, "-c", body], start_new_session=True)

        def too_many(ticket: str, why: str) -> None:
            failed.append((ticket, why))
            raise RuntimeError("the notice could not go out")  # must not count the same crash twice

        workers = Workers(self.ledger, lambda t: ["x", t], time.monotonic, deadline, too_many,
                          lambda: cleaned.append(1), spawn=spawn)  # fmt: skip
        return workers, failed, cleaned

    def test_a_clean_exit_resets_the_count_and_crashes_go_to_the_owner(self) -> None:
        self.ledger.create_ticket("o/r#1", "o/r")
        workers, failed, cleaned = self.workers([3, 0, 1, 1, 1])
        self.assertTrue(workers.start("o/r#1"))
        self.assertFalse(workers.start("o/r#1"))  # one worker per ticket
        self.assertEqual(workers.wait_all(), [("o/r#1", "crashed: exited with status 3")])
        self.assertEqual(cleaned, [1])  # rooms it may have left: cleaned once none is alive
        workers.start("o/r#1")
        self.assertEqual(workers.wait_all(), [("o/r#1", "done")])
        self.assertEqual(self.ledger.facts("o/r#1")["worker_crashes"], 0)
        for n in range(MAX_CRASHES):
            self.assertEqual(failed, [])
            workers.start("o/r#1")
            if n < MAX_CRASHES - 1:
                workers.wait_all()
        with self.assertRaises(RuntimeError):
            workers.wait_all()
        self.assertEqual([t for t, _ in failed], ["o/r#1"])
        self.assertEqual(workers.reap(), [])  # accounted for once, even though sending it to the owner failed
        self.assertEqual(self.ledger.facts("o/r#1")["worker_crashes"], 0)  # after a resume: a fresh count

    def test_rooms_are_cleaned_only_once_no_worker_is_alive(self) -> None:
        for n in (1, 2):
            self.ledger.create_ticket(f"o/r#{n}", "o/r")
        workers, _, cleaned = self.workers([1, -1], deadline=30)
        workers.start("o/r#1")
        workers.start("o/r#2")  # still at work: its rooms are in use
        time.sleep(0.5)
        self.assertEqual(workers.reap(), [("o/r#1", "crashed: exited with status 1")])
        self.assertEqual(cleaned, [])
        workers.deadline_seconds = 0
        workers.reap()
        self.assertEqual(cleaned, [1])

    def test_a_hung_worker_is_stopped_and_counted(self) -> None:
        self.ledger.create_ticket("o/r#1", "o/r")
        workers, _, _ = self.workers([-1], deadline=0.5)
        workers.start("o/r#1")
        time.sleep(0.8)
        (result,) = workers.reap()
        self.assertIn("ran over", result[1])
        self.assertEqual(workers.alive(), 0)

    def test_a_ticket_another_process_works_on_is_not_started(self) -> None:
        workers, _, _ = self.workers([0])
        holder = self.hold_elsewhere(ticket_lock(self.ledger, "o/r#1"))
        self.assertFalse(workers.start("o/r#1"))
        holder.kill()
        holder.wait()
        self.assertTrue(workers.start("o/r#1"))
        workers.wait_all()

    def test_stopping_a_held_worker_does_not_count_as_a_crash(self) -> None:
        self.ledger.create_ticket("o/r#1", "o/r")
        workers, failed, cleaned = self.workers([-1], deadline=30)
        self.assertTrue(workers.start("o/r#1"))
        self.assertEqual(workers.running_tickets(), ["o/r#1"])
        self.assertTrue(workers.stop("o/r#1"))
        self.assertEqual(workers.alive(), 0)
        self.assertEqual(cleaned, [1])
        self.assertEqual(failed, [])
        self.assertNotIn("worker_crashes", self.ledger.facts("o/r#1"))

    def test_holding_lock_keeps_reap_from_counting_a_crash_or_restarting(self) -> None:
        self.ledger.create_ticket("o/r#1", "o/r")
        workers, _, _ = self.workers([143], deadline=30)
        self.assertTrue(workers.start("o/r#1"))
        time.sleep(0.3)
        with locks.held(holding_lock(self.ledger, "o/r#1")):
            self.assertEqual(workers.reap(), [("o/r#1", "held")])
            self.assertFalse(workers.start("o/r#1"))
        self.assertNotIn("worker_crashes", self.ledger.facts("o/r#1"))


class RoomQueueTest(Base):
    def test_the_exclusive_room_is_taken_in_turn(self) -> None:
        rooms = QueuedRooms(FakeIsolation(), lambda role: self.dir / f"{role.value}.lock", {Role.EXEC}, 0.3)
        first = rooms.open(Role.EXEC)
        with self.assertRaises(SandboxBusy):
            rooms.open(Role.EXEC)
        rooms.open(Role.WORK).close()  # other rooms do not queue
        first.close()
        rooms.open(Role.EXEC).close()

    def test_one_turn_per_lane(self) -> None:
        inner = FakeIsolation()
        inner.capacity = lambda role: 2  # type: ignore[attr-defined]
        rooms = QueuedRooms(inner, lambda role: self.dir / f"{role.value}.lock", {Role.EXEC}, 0.3, poll=0.05)
        one, two = rooms.open(Role.EXEC), rooms.open(Role.EXEC)
        with self.assertRaises(SandboxBusy):
            rooms.open(Role.EXEC)
        two.close()
        rooms.open(Role.EXEC).close()
        one.close()


class NoticeTest(Base):
    def test_two_processes_send_a_notice_once(self) -> None:
        sent = FakeNotifier()
        one, two = Digest(self.ledger, sent), Digest(Ledger(self.ledger.path), sent)
        two.notify(Notice("other", "t", "b", False))  # fills its cache before "k" exists
        one.notify(Notice("k", "t", "b", True))
        two.notify(Notice("k", "t", "b", True))  # its cache is old: the ledger says it went out
        one.notify(Notice("k", "t", "b", True))
        notices = [e for e in self.ledger.events(kind=EventKind.GATE_DECISION) if e.payload.get("key") == "k"]
        self.assertEqual((len(sent.sent), len(notices)), (1, 1))


if __name__ == "__main__":
    unittest.main()
