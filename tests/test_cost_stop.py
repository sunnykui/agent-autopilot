"""The hard cost stop per ticket (option work.ticket_cost_stop_usd): a ticket not merged yet that has cost the stop goes
to the owner once, and a resume gives it the same amount again. 0 (the default) is today's behaviour."""

from __future__ import annotations

import dataclasses

from autopilot.gate.flow import Step
from autopilot.kernel.interfaces import AgentResult, Budget, Sandbox, TaskPackage, Usage
from autopilot.kernel.ledger import EventKind
from autopilot.kernel.states import State
from tests.test_flow import FAIL, FIX, PASS
from tests.test_review_rounds import TICKET, Rounds


class CostStopTest(Rounds):
    def priced_writer(self, usd: float) -> None:
        """Every writer run costs ``usd``."""
        writer, original = self.t.writer, self.t.writer.run

        def run(sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
            result = original(sandbox, task, budget)
            return dataclasses.replace(result, usage=Usage(known=True, cost_usd=usd, source="test"))

        writer.run = run  # type: ignore[method-assign]
        writer.script = FIX + " && echo \"# $(date +%s%N)\" >> calc.py"  # a new head every run

    def test_a_ticket_that_reaches_the_stop_goes_to_the_owner_once_and_a_resume_gives_the_same_again(self) -> None:
        self.priced_writer(6.0)
        self.t.review_agent.answers = [FAIL] * 8 + [PASS]
        flow = self.t.flow(ticket_cost_stop_usd=10.0)  # type: ignore[arg-type]
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual(len(self.t.writer.started), 2)  # 6 USD, then 12 USD: stopped before a third run
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        said = self.t.notifier.sent[-1].body
        self.assertIn("this ticket has cost 12.00 USD", said)
        self.assertIn("resume it to give it the same amount (10.00 USD) again", said)
        self.assertEqual(self.ledger.facts(TICKET)["cost_stop"], {"spent": 12.0, "base": 0.0, "limit": 10.0})
        told = len(self.t.notifier.sent)
        self.now[0] += 7200
        flow.run_once()
        self.assertEqual((len(self.t.writer.started), len(self.t.notifier.sent)), (2, told))  # once, nothing more
        flow.resume(TICKET)
        self.assertEqual(self.ledger.facts(TICKET)["cost_allowance_base"], 12.0)
        flow.run_once()
        # 18 and 24 USD: the second allowance (12 + 10) is reached after two more runs, and the owner hears again.
        self.assertEqual(len(self.t.writer.started), 4)
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        said = self.t.notifier.sent[-1].body
        self.assertIn("this ticket has cost 24.00 USD (12.00 USD since you last resumed it)", said)

    def test_a_ticket_in_flight_when_the_stop_is_switched_on_gets_its_allowance_from_then(self) -> None:
        self.priced_writer(6.0)
        self.t.review_agent.answers = [FAIL] * 8 + [PASS]
        # Spent before the stop was switched on, with no allowance recorded: it does not count against the stop.
        self.ledger.record(EventKind.COST, TICKET, {"stage": "writer", "agent": "w", "usd": 50.0})
        flow = self.t.flow(ticket_cost_stop_usd=10.0)  # type: ignore[arg-type]
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual(self.ledger.facts(TICKET)["cost_allowance_base"], 50.0)
        self.assertEqual(len(self.t.writer.started), 2)  # 56 USD, then 62 USD: the allowance of 10 from 50 is used
        self.assertEqual(self.ledger.facts(TICKET)["cost_stop"], {"spent": 62.0, "base": 50.0, "limit": 10.0})

    def test_the_default_zero_never_stops(self) -> None:
        self.priced_writer(600.0)
        self.t.review_agent.answers = [FAIL, FAIL, PASS]
        flow = self.t.flow()
        self.assertEqual(flow.limits.ticket_cost_stop_usd, 0.0)
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertNotIn("cost_stop", self.ledger.facts(TICKET))

    def test_a_candidate_left_only_to_push_is_not_stopped(self) -> None:
        self.priced_writer(50.0)
        self.t.review_agent.answers = [PASS]
        flow = self.t.flow(ticket_cost_stop_usd=10.0)  # type: ignore[arg-type]
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])  # nothing more to spend on it
