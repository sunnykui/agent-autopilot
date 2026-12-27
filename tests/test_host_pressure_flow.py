"""Which rooms wait for a loaded host, and the drain an install asks for (gate/pressure.py, install/app.sh)."""

from __future__ import annotations

import unittest

from autopilot.gate.flow import Step, TicketFlow
from autopilot.kernel.states import State
from tests import test_flow


class HostPressureFlowTest(unittest.TestCase):
    """Only a writer waits for a loaded host; analysis, review and tests (limited by their lanes) do not, and an
    install that drains the gate stops every new room (gate/pressure.py, install/app.sh)."""

    def setUp(self) -> None:
        self.h = test_flow.FlowTest("test_issue_to_merge")
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)
        self.ledger, self.writer, self.review_agent = self.h.ledger, self.h.writer, self.h.review_agent

    def flow(self) -> TicketFlow:
        return self.h.flow()

    def test_a_loaded_host_holds_the_writer_back(self) -> None:
        flow = self.flow()
        flow.pressure = lambda: "the host is busy: load 9.0 on 4 CPUs"
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_RESOURCE)
        self.assertEqual(self.writer.started, [])

    def test_a_loaded_host_does_not_hold_back_the_judging_of_a_finished_candidate(self) -> None:
        # Found on the real machine (2026-12-08): the gate's own test runs pushed the load over the limit and
        # every other ticket's review waited five minutes at a time, although a review only waits on a model.
        flow = self.flow()
        calls: list[int] = []

        def loaded() -> str:
            calls.append(1)
            return "" if len(calls) == 1 else "the host is busy: load 9.0 on 4 CPUs"

        flow.pressure = loaded
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.assertEqual(len(self.writer.started), 1)
        self.assertTrue(self.review_agent.seen)

    def test_an_install_stops_every_new_room(self) -> None:
        flow = self.flow()
        flow.light_pressure = lambda: "a new version of the gate is being installed"
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        self.assertEqual(self.writer.started, [])
        self.assertEqual(self.review_agent.seen, [])

    def test_drain_does_not_bounce_waiting_tickets_and_wakes_immediately_when_install_ends(self) -> None:
        from autopilot.gate.pressure import DRAIN_REASON
        from autopilot.kernel.ledger import EventKind

        flow = self.flow()
        draining = [True]
        flow.light_pressure = lambda: DRAIN_REASON if draining[0] else ""
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_RESOURCE)

        # Advance past pressure_wait_seconds twice while still draining: ZERO RUNNING <-> WAITING_RESOURCE bounces!
        self.h.now[0] += flow.pressure_wait_seconds + 10
        self.assertEqual(flow.run_once(), [])
        self.h.now[0] += flow.pressure_wait_seconds + 10
        self.assertEqual(flow.run_once(), [])
        waits = [
            e for e in self.ledger.events(kind=EventKind.TICKET, ticket_id="o/r#1")
            if e.payload.get("to") == "waiting_resource"
        ]
        self.assertEqual(len(waits), 1)

        # Clear drain WITHOUT advancing clock further: wakes immediately on the very first pass ("install finished")!
        draining[0] = False
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.assertIsNone(self.ledger.facts("o/r#1").get("wait_drain"))
