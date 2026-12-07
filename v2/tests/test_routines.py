"""The routine runner and post-merge acceptance, against a fake owner-command helper."""

from __future__ import annotations

import json
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path

from autopilot.gate.acceptance import Acceptance, AcceptSpec
from autopilot.gate.acceptance import parse as parse_acceptance
from autopilot.gate.routines import Routine, Routines
from autopilot.gate.routines import parse as parse_routines
from autopilot.kernel.interfaces import OwnerRunError, RunState
from autopilot.kernel.ledger import EventKind, Ledger
from autopilot.kernel.states import State
from autopilot.plugins.fakes import FakeNotifier


class FakeOwner:
    """Commands finish when the test says so: ``results[name]`` is the exit code (None: still running)."""

    def __init__(self) -> None:
        self.started: list[tuple[str, str, dict[str, str]]] = []
        self.results: dict[str, int | None] = {}
        self.files: dict[str, dict[str, str]] = {}
        self.broken: set[str] = set()  # "start" / "status": the helper fails

    def start(self, name: str, run_id: str, env: Mapping[str, str] | None = None) -> None:
        if "start" in self.broken:
            raise OwnerRunError("helper down")
        self.started.append((name, run_id, dict(env or {})))

    def status(self, name: str, run_id: str) -> RunState:
        if "status" in self.broken:
            raise OwnerRunError("helper down")
        code = self.results.get(name)
        if code is None:
            return RunState("running")
        if code < 0:
            return RunState("lost", None, "killed")
        return RunState("done", code, f"{name} said {code}", self.files.get(name, {}))

    def stop(self, name: str, run_id: str) -> None:
        self.results[name] = -1

    def names(self) -> list[str]:
        return [name for name, _, _ in self.started]


class Base(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now = [1_000_000.0]
        self.ledger = Ledger(Path(tmp.name) / "ledger.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)
        self.owner = FakeOwner()
        self.notifier = FakeNotifier()


class RoutinesTest(Base):
    def runner(self, *routines: Routine) -> Routines:
        return Routines(self.ledger, self.owner, routines, self.notifier, clock=lambda: self.now[0])

    def test_the_probe_decides_whether_the_run_starts(self) -> None:
        runner = self.runner(Routine("sync", run="sync", probe="sync-probe", interval=600))
        runner.run_once()
        self.assertEqual(self.owner.names(), ["sync-probe"])
        runner.run_once()  # probe still running: nothing new
        self.assertEqual(self.owner.names(), ["sync-probe"])
        self.owner.results["sync-probe"] = 1  # nothing to do
        runner.run_once()
        self.now[0] += 300
        runner.run_once()  # not before the interval
        self.assertEqual(self.owner.names(), ["sync-probe"])
        self.now[0] += 301
        self.owner.results["sync-probe"] = 0
        runner.run_once()  # probe started
        runner.run_once()  # probe said yes: the run starts
        self.assertEqual(self.owner.names(), ["sync-probe", "sync-probe", "sync"])
        self.owner.results["sync"] = 0
        self.assertIn("routine sync: done", runner.run_once())
        self.assertEqual(self.notifier.sent, [])

    def test_a_failure_is_news_once_and_its_recovery_too(self) -> None:
        runner = self.runner(Routine("pin", run="pin", interval=300, retry_seconds=180))
        self.owner.results["pin"] = 2
        runner.run_once()
        runner.run_once()
        self.assertEqual([n.title for n in self.notifier.sent], ["routine pin"])
        self.assertTrue(self.notifier.sent[0].urgent)
        self.now[0] += 181  # tried again after retry_seconds, not after the whole interval
        runner.run_once()
        runner.run_once()
        self.assertEqual(len(self.notifier.sent), 1)  # still failing: no second notice
        self.owner.results["pin"] = 0
        self.now[0] += 181
        runner.run_once()
        runner.run_once()
        self.assertEqual([n.body for n in self.notifier.sent][-1], "works again")
        self.owner.results["pin"] = -1  # killed at its limit
        self.now[0] += 301
        runner.run_once()
        self.assertIn("failed (lost", " ".join(runner.run_once()))

    def test_runs_a_day_are_capped(self) -> None:
        runner = self.runner(Routine("promote", run="promote", interval=60, max_per_day=2))
        self.owner.results["promote"] = 0
        for _ in range(6):
            runner.run_once()
            self.now[0] += 61
        self.assertEqual(self.owner.names().count("promote"), 2)

    def test_a_restart_picks_up_the_run_still_going(self) -> None:
        self.runner(Routine("long", run="long", interval=600)).run_once()
        again = self.runner(Routine("long", run="long", interval=600))
        again.run_once()
        self.assertEqual(self.owner.names(), ["long"])  # not started twice
        self.owner.results["long"] = 0
        self.assertIn("routine long: done", again.run_once())

    def test_an_unreadable_state_never_starts_a_second_copy(self) -> None:
        runner = self.runner(Routine("sync", run="sync", interval=60, retry_seconds=60))
        runner.run_once()
        self.owner.broken = {"status"}
        for _ in range(5):
            self.now[0] += 120
            self.assertIn("unavailable", " ".join(runner.run_once()))
        self.assertEqual(self.owner.names(), ["sync"])
        self.now[0] += 7 * 3600  # given up after the stale limit: counted as a failure, then tried again
        runner.run_once()
        self.assertEqual([n.title for n in self.notifier.sent], ["routine sync"])
        self.owner.broken = set()
        self.now[0] += 61
        runner.run_once()
        self.assertEqual(self.owner.names(), ["sync", "sync"])

    def test_a_failed_start_waits_before_trying_again(self) -> None:
        runner = self.runner(Routine("sync", run="sync", interval=600, retry_seconds=120))
        self.owner.broken = {"start"}
        runner.run_once()
        self.owner.broken = set()
        runner.run_once()
        self.assertEqual(self.owner.names(), [])
        self.now[0] += 121
        runner.run_once()
        self.assertEqual(self.owner.names(), ["sync"])

    def test_a_broken_probe_is_a_failure_not_a_quiet_no(self) -> None:
        runner = self.runner(Routine("pin", run="pin", probe="pin-probe", interval=300))
        self.owner.results["pin-probe"] = 2
        runner.run_once()
        self.assertIn("probe failed", " ".join(runner.run_once()))
        self.assertEqual([n.title for n in self.notifier.sent], ["routine pin"])

    def test_parse(self) -> None:
        (r,) = parse_routines({"pin": {"run": "pin", "probe": "pin-probe", "interval": 300, "max_per_day": 24}})
        self.assertEqual(
            (r.name, r.probe, r.interval, r.max_per_day, r.retry_seconds), ("pin", "pin-probe", 300, 24, 180)
        )
        for bad in ({"run": "x", "interval": 10}, {"interval": 300}, {"run": "x", "interval": 300, "shell": "rm"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse_routines({"x": bad})


class AcceptanceTest(Base):
    def merged(self, number: int) -> str:
        ticket = f"o/r#{number}"
        self.ledger.create_ticket(ticket, "o/r")
        self.ledger.record(EventKind.FACT, ticket, {"issue": number})
        for target in (State.CLAIMED, State.RUNNING, State.PUBLISHED, State.ENQUEUED, State.MERGED):
            self.ledger.move_ticket(ticket, target, reason="test", slot_limit=99)
        return ticket

    def acceptance(self) -> Acceptance:
        return Acceptance(self.ledger, self.owner, {"o/r": AcceptSpec("accept", interval=600, max_failures=2)},
                          self.notifier, clock=lambda: self.now[0])  # fmt: skip

    def test_passed_closes_deferred_waits_failed_goes_to_the_owner_in_the_end(self) -> None:
        for n in (1, 2, 3):
            self.merged(n)
        acceptance = self.acceptance()
        acceptance.run_once()
        self.assertEqual(self.owner.started[0][2], {"AP_ACCEPT_ISSUES": "1,2,3"})
        summary = {"passedIssues": [1], "failedIssues": {"3": "button missing"}, "deferredIssues": [{"issueNo": 2}]}
        self.owner.results["accept"] = 1
        self.owner.files["accept"] = {"summary.json": json.dumps(summary)}
        self.assertIn("#1 accepted", " ".join(acceptance.run_once()))
        self.assertIs(self.ledger.ticket("o/r#1").state, State.CLOSED)
        self.assertIs(self.ledger.ticket("o/r#2").state, State.MERGED)
        self.assertIs(self.ledger.ticket("o/r#3").state, State.MERGED)
        acceptance.run_once()  # not before the interval
        self.assertEqual(len(self.owner.started), 1)
        self.now[0] += 601
        acceptance.run_once()
        self.assertEqual(self.owner.started[1][2], {"AP_ACCEPT_ISSUES": "2,3"})
        acceptance.run_once()
        self.assertIs(self.ledger.ticket("o/r#3").state, State.WAITING_HUMAN)  # second failure: the owner's
        self.assertEqual([n.title for n in self.notifier.sent], ["o/r#3: acceptance"])

    def test_no_summary_decides_nothing_and_in_the_end_is_news(self) -> None:
        self.merged(1)
        acceptance = self.acceptance()
        acceptance.run_once()
        self.owner.results["accept"] = 0  # exit 0 but no summary: not a pass
        self.assertIn("nothing decided", " ".join(acceptance.run_once()))
        self.assertIs(self.ledger.ticket("o/r#1").state, State.MERGED)
        self.assertEqual(self.notifier.sent, [])
        self.now[0] += 601
        acceptance.run_once()
        acceptance.run_once()
        self.assertEqual([n.title for n in self.notifier.sent], ["acceptance o/r"])  # max_failures=2 blind rounds

    def test_a_busy_shared_test_account_is_a_wait_not_a_blind_round(self) -> None:
        # The owner helper ends a command with 75 when its account lock stayed taken for the whole wait.
        self.merged(1)
        acceptance = self.acceptance()
        acceptance.run_once()
        self.owner.results["accept"] = 75
        for _ in range(3):  # more rounds than max_failures: still no news, nothing decided
            self.assertIn("busy", " ".join(acceptance.run_once()))
            self.now[0] += 601
            acceptance.run_once()
        self.assertEqual(self.notifier.sent, [])
        self.assertIs(self.ledger.ticket("o/r#1").state, State.MERGED)

    def test_settling_again_after_a_crash_finishes_the_job(self) -> None:
        ticket = self.merged(1)
        self.merged(2)
        acceptance = self.acceptance()
        acceptance.run_once()
        self.ledger.move_ticket(ticket, State.DEPLOYED, reason="crash half way")
        self.owner.results["accept"] = 1
        summary = {"passedIssues": [1], "failedIssues": {"2": "no"}}
        self.owner.files["accept"] = {"summary.json": json.dumps(summary)}
        state = acceptance._state("o/r")
        acceptance._settle("o/r", acceptance.specs["o/r"], state, [1, 2], self.owner.files["accept"], "")
        acceptance.run_once()  # the round is still recorded: settled again
        self.assertIs(self.ledger.ticket(ticket).state, State.CLOSED)
        self.assertEqual(self.ledger.facts("o/r#2").get("acceptance_failures"), 1)  # counted once

    def test_a_failed_start_waits_for_the_interval(self) -> None:
        self.merged(1)
        acceptance = self.acceptance()
        self.owner.broken = {"start"}
        acceptance.run_once()
        self.owner.broken = set()
        acceptance.run_once()
        self.assertEqual(self.owner.started, [])
        self.now[0] += 601
        acceptance.run_once()
        self.assertEqual(len(self.owner.started), 1)

    def test_parse(self) -> None:
        self.assertEqual(parse_acceptance({"command": "accept"}, "x"), AcceptSpec("accept"))
        with self.assertRaises(ValueError):
            parse_acceptance({"command": "accept", "interval": 0}, "x")


if __name__ == "__main__":
    unittest.main()
