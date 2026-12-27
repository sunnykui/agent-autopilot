"""The command line: one scheduler per ledger."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from autopilot.__main__ import _hold_lock, _ticket_hold, _ticket_workers
from autopilot.gate.workers import ticket_lock
from autopilot.kernel import locks
from autopilot.kernel.ledger import Ledger


class LockTest(unittest.TestCase):
    def test_a_second_scheduler_on_the_same_ledger_is_refused(self) -> None:
        # Found in review: a second `run` would have destroyed the rooms the first one was using.
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "ledger.db"
            first = _hold_lock(ledger)
            self.assertIsNotNone(first)
            self.assertIsNone(_hold_lock(ledger))
            assert first is not None
            first.close()
            again = _hold_lock(ledger)
            self.assertIsNotNone(again)
            assert again is not None
            again.close()


class TicketHoldTest(unittest.TestCase):
    def test_hold_takes_the_tickets_lock_from_the_ledger(self) -> None:
        # Both hosts, 2026-12-17: `autopilot ticket hold` died with AttributeError: 'PosixPath' object has no
        # attribute 'lock_path' (it handed the ledger's file path where the ledger belongs).
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "ledger.db")
            self.addCleanup(ledger.close)
            held: list[bool] = []

            def hold_and_release(ticket: str, why: str) -> None:
                held.append(locks.is_held(ticket_lock(ledger, ticket)))

            gate = SimpleNamespace(
                ledger=ledger, flow=SimpleNamespace(repos={"o/r": object()}, hold_and_release=hold_and_release)
            )
            with mock.patch("autopilot.wiring.build", return_value=gate):
                self.assertEqual(_ticket_hold(Path(tmp) / "host.toml", "o/r#1", "taken over"), 0)
            self.assertEqual(held, [True])
            self.assertFalse(locks.is_held(ticket_lock(ledger, "o/r#1")))

    def test_hold_stops_the_tickets_running_worker_first(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "ledger.db")
            self.addCleanup(ledger.close)
            cfg_path = Path(tmp) / "host.toml"
            gate = SimpleNamespace(
                ledger=ledger, flow=SimpleNamespace(repos={"o/r": object()}, hold_and_release=lambda t, w: None)
            )
            with (
                mock.patch("autopilot.wiring.build", return_value=gate),
                mock.patch("autopilot.__main__._stop_ticket_workers", return_value=[4242]) as stop,
            ):
                self.assertEqual(_ticket_hold(cfg_path, "o/r#1", "taken over"), 0)
            stop.assert_called_once_with("o/r#1", config=cfg_path)

    def test_a_worker_is_found_by_its_last_argument_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp)
            cases = (("101", ["py", "work-ticket", "--config", "c", "o/r#1"]), ("102", ["py", "work-ticket", "o/r#12"]))
            for pid, argv in cases:
                (proc / pid).mkdir()
                (proc / pid / "cmdline").write_bytes(b"\x00".join(w.encode() for w in argv) + b"\x00")
            (proc / "self").mkdir()
            self.assertEqual(_ticket_workers("o/r#1", proc), [101])

    def test_hold_reports_permission_error_when_stopping_worker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "ledger.db")
            self.addCleanup(ledger.close)
            gate = SimpleNamespace(
                ledger=ledger, flow=SimpleNamespace(repos={"o/r": object()}, hold_and_release=lambda t, w: None)
            )
            with (
                mock.patch("autopilot.wiring.build", return_value=gate),
                mock.patch(
                    "autopilot.__main__._stop_ticket_workers",
                    side_effect=PermissionError("Operation not permitted"),
                ),
            ):
                self.assertEqual(_ticket_hold(Path(tmp) / "host.toml", "o/r#1", "taken over"), 1)


if __name__ == "__main__":
    unittest.main()
