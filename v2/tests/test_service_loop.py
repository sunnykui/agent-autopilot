"""The scheduler's loop: a pass that raises is logged, told once an hour, backed off, and the service goes on."""

from __future__ import annotations

import contextlib
import io
import unittest
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

from autopilot import __main__ as cli
from autopilot.kernel.interfaces import Interrupted
from autopilot.plugins.fakes import FakeNotifier


class Stop(BaseException):
    """Ends the test's loop from inside the fake sleep."""


class Flow:
    def __init__(self, outcomes: list[BaseException | None]) -> None:
        self.outcomes = outcomes  # one per pass: None succeeds, an exception is raised
        self.notifier = FakeNotifier()
        self.passes = 0

    def reap_workers(self) -> list[Any]:
        return []

    def ramp_step(self) -> None:
        pass

    def run_once(self) -> list[Any]:
        self.passes += 1
        outcome = self.outcomes.pop(0) if self.outcomes else None
        if outcome is not None:
            raise outcome
        return []


class LoopTest(unittest.TestCase):
    def setUp(self) -> None:
        self.now = [1_796_637_600.0]
        self.slept: list[float] = []

    def gate(self, outcomes: list[BaseException | None]) -> Any:
        return SimpleNamespace(flow=Flow(outcomes), refresh=lambda: None, approvals=SimpleNamespace(unapplied=list),
                               doctor=None, brake=None, acceptance=None, delivery=None, routines=None, reports=None)

    def sleeper(self, passes: int) -> Callable[[float], None]:
        def sleep(seconds: float) -> None:
            self.slept.append(seconds)
            self.now[0] += seconds
            if len(self.slept) >= passes:
                raise Stop

        return sleep

    def serve(self, gate: Any, passes: int, *, once: bool = False) -> int:
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            workers: Any = SimpleNamespace(wait_all=list)
            return cli._serve(gate, workers, once=once, interval=30, sleep=self.sleeper(passes),
                              clock=lambda: self.now[0])  # fmt: skip

    def test_a_failing_pass_backs_off_doubling_to_15_minutes_tells_once_an_hour_and_a_good_pass_resets(self) -> None:
        gate = self.gate([RuntimeError("boom")] * 7 + [None, RuntimeError("again")])
        with self.assertRaises(Stop):
            self.serve(gate, 9)
        self.assertEqual(self.slept, [60, 120, 240, 480, 900, 900, 900, 30, 60])
        self.assertEqual(gate.flow.passes, 9)  # the service never stopped
        sent = gate.flow.notifier.sent
        self.assertTrue(all(n.urgent for n in sent))
        self.assertEqual(len({n.dedupe_key for n in sent}), len(sent))
        # 60+120+240+480+900+900+900+30 s = about an hour: two hours' keys at most, never one per pass
        self.assertLessEqual(len(sent), 3)
        self.assertIn("RuntimeError: boom", sent[0].body)

    def test_a_notifier_that_fails_too_does_not_stop_the_loop(self) -> None:
        gate = self.gate([RuntimeError("boom"), None])

        def broken(notice: object) -> None:
            raise OSError("log not writable")

        gate.flow.notifier.notify = broken
        with self.assertRaises(Stop):
            self.serve(gate, 2)
        self.assertEqual(self.slept, [60, 30])

    def test_stopping_and_interruptions_are_not_caught(self) -> None:
        for error in (KeyboardInterrupt(), SystemExit(3), Interrupted("signal 15")):
            with self.subTest(error=type(error).__name__), self.assertRaises(type(error)):
                self.serve(self.gate([error]), 5)
        self.assertEqual(self.slept, [])

    def test_one_pass_still_raises_what_it_raised(self) -> None:
        with self.assertRaises(RuntimeError):
            self.serve(self.gate([RuntimeError("boom")]), 5, once=True)
        self.assertEqual(self.serve(self.gate([None]), 5, once=True), 0)


if __name__ == "__main__":
    unittest.main()
