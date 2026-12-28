"""Costly model calls are remembered against their agent, which is then asked last at that stage."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path

from autopilot.gate import costs
from autopilot.kernel.ledger import EventKind, Ledger

REPO = "o/r"
DAY = 86400.0
STAGES = ("analysis",)


@dataclass(frozen=True)
class Named:
    name: str


class CostsTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now = [1_000_000.0]
        self.ledger = Ledger(Path(tmp.name) / "ledger.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)

    def call(self, number: int, agent: str, usd: object, stage: str = "analysis", repo: str = REPO) -> str:
        ticket = f"{repo}#{number}"
        self.ledger.record(EventKind.COST, ticket, {"stage": stage, "agent": agent, "usd": usd, "tokens": 5_000_000})
        return ticket

    def usual(self) -> None:
        for number in range(1, 7):
            self.call(number, "cheap", 0.2)

    def order(self, stage: str = "analysis", repo: str = REPO) -> list[str]:
        agents = [Named("dear"), Named("slow"), Named("cheap")]
        return [a.name for a in costs.last(agents, self.ledger, repo, stage, self.now[0])]

    def test_a_costly_call_puts_its_agent_last_at_that_stage_of_that_repository_only(self) -> None:
        self.usual()
        ticket = self.call(7, "dear", 8.97)
        self.call(7, "slow", 0.9)  # under the floor
        self.call(7, "cheap", 0.3)
        self.call(8, "slow", 9.0)  # another ticket's call: learnt with that ticket
        notes = costs.learn(self.ledger, ticket, self.now[0], STAGES)
        self.assertEqual(len(notes), 1)
        self.assertIn(f"dear at analysis cost 8.97 USD on {ticket}", notes[0])
        self.assertIn("median 0.20 USD", notes[0])
        self.assertEqual(self.order(), ["slow", "cheap", "dear"])
        self.assertEqual(self.order("write"), ["dear", "slow", "cheap"])
        self.assertEqual(self.order(repo="o/other"), ["dear", "slow", "cheap"])

    def test_the_agent_gets_its_place_back_after_a_while_and_a_second_call_is_counted(self) -> None:
        self.usual()
        costs.learn(self.ledger, self.call(7, "dear", 8.0), self.now[0], STAGES)
        self.now[0] += 20 * DAY
        costs.learn(self.ledger, self.call(8, "dear", 9.0), self.now[0], STAGES)
        self.assertIn("'count': 2", str(self.ledger.facts(costs.KEY + REPO)["pits"]))
        self.now[0] += 29 * DAY
        self.assertEqual(self.order(), ["slow", "cheap", "dear"])
        self.now[0] += 2 * DAY
        self.assertEqual(self.order(), ["dear", "slow", "cheap"])

    def test_a_costly_call_at_a_stage_whose_order_is_not_decided_here_is_told_and_not_remembered(self) -> None:
        for number in range(1, 7):
            self.call(number, "cheap", 0.2, stage="write")
        notes = costs.learn(self.ledger, self.call(7, "dear", 9.0, stage="write"), self.now[0], STAGES)
        self.assertEqual(len(notes), 1)
        self.assertIn("told only", notes[0])
        self.assertNotIn("pits", self.ledger.facts(costs.KEY + REPO))
        self.assertEqual(self.order("write"), ["dear", "slow", "cheap"])

    def test_nothing_is_learnt_without_enough_other_calls_or_from_calls_without_a_price(self) -> None:
        for number in range(1, 5):  # four others: too few to call anything usual
            self.call(number, "cheap", 0.2)
        self.assertEqual(costs.learn(self.ledger, self.call(7, "dear", 8.0), self.now[0], STAGES), [])
        self.usual()
        for bad in (None, True, "9", -1, 0):
            self.assertEqual(costs.learn(self.ledger, self.call(9, "odd", bad), self.now[0], STAGES), [])
        self.assertEqual(costs.learn(self.ledger, "memory:" + REPO, self.now[0], STAGES), [])
        self.assertEqual(self.order(), ["dear", "slow", "cheap"])
