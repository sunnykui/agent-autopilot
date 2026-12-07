"""What v1 learned running model CLIs: usage counted once however many turns it prints, a cost that is not known
is not zero, and a CLI never waits on standard input."""

from __future__ import annotations

import os
import stat
import tempfile
import time
import unittest
from pathlib import Path

from autopilot.gate.retro import numbers
from autopilot.kernel.interfaces import AgentResult, Budget, EndReason, Role, TaskPackage
from autopilot.kernel.ledger import EventKind, Ledger
from autopilot.plugins.agent_cli import CliAgent, spec_from_mapping
from autopilot.plugins.isolation_local import LocalIsolation

# A stand-in CLI that prints what the prompt asks for: ``cumulative`` (one usage snapshot per turn, each the running
# total), ``nocost`` (usage without a cost) and ``slurp`` (reads standard input until it ends, then answers).
FAKE = r"""#!/usr/bin/env python3
import json, sys
prompt = sys.stdin.read()
events = [{"type": "say", "text": "done"}]
if "cumulative" in prompt:
    events = [{"type": "turn", "usage": {"in": 5, "out": 1}, "cost": 0.10},
              {"type": "turn", "usage": {"in": 12, "out": 4}, "cost": 0.30},
              {"type": "say", "text": "done"}]
if "nocost" in prompt:
    events = [{"type": "turn", "usage": {"in": 5, "out": 1}}, {"type": "say", "text": "done"}]
print("\n".join(json.dumps(e) for e in events))
"""

SPEC = {
    "family": "fake",
    "write": ["lessoncli"],
    "read_only": ["lessoncli", "--ro"],
    "output": "jsonl",
    "final_text": {"path": "text", "where": {"type": "say"}},
    "usage": {"input": {"path": "usage.in", "where": {"type": "turn"}}, "output": {"path": "usage.out",
              "where": {"type": "turn"}}, "cost": {"path": "cost", "where": {"type": "turn"}}},
}  # fmt: skip


class AgentCliLessonsTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        bin_dir = Path(tmp.name) / "bin"
        bin_dir.mkdir()
        cli = bin_dir / "lessoncli"
        cli.write_text(FAKE)
        cli.chmod(cli.stat().st_mode | stat.S_IXUSR)
        old_path = os.environ["PATH"]
        os.environ["PATH"] = f"{bin_dir}:{old_path}"
        self.addCleanup(os.environ.__setitem__, "PATH", old_path)
        self.rooms = LocalIsolation()
        self.agent = CliAgent(spec_from_mapping("fake", SPEC))

    def run_task(self, words: str) -> AgentResult:
        room = self.rooms.open(Role.WORK)
        self.addCleanup(room.close)
        (room.home / "repo").mkdir()
        return self.agent.run(room, TaskPackage("t1", f"do it {words}", read_only=False), Budget(20))

    def test_running_totals_printed_every_turn_are_read_once_from_the_last_turn(self) -> None:
        result = self.run_task("cumulative")
        usage = result.usage
        self.assertEqual((usage.input_tokens, usage.output_tokens, usage.total_tokens), (12, 4, 16))  # not 17 + 5
        self.assertEqual(usage.cost_usd, 0.30)  # not 0.10 + 0.30

    def test_a_cli_that_reports_tokens_but_no_cost_has_an_unknown_cost_not_a_zero_one(self) -> None:
        usage = self.run_task("nocost").usage
        self.assertTrue(usage.known)
        self.assertEqual(usage.total_tokens, 6)
        self.assertIsNone(usage.cost_usd)

    def test_a_ticket_total_counts_the_unpriced_calls_so_it_is_never_shown_as_complete(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ledger = Ledger(Path(tmp.name) / "ledger.db")
        self.addCleanup(ledger.close)
        ledger.create_ticket("o/r#1", "o/r")
        for stage, usd in (("write", 0.5), ("review", None), ("review", 0.25)):
            ledger.record(EventKind.COST, "o/r#1", {"stage": stage, "usd": usd, "tokens": 10})
        figures = numbers(ledger, "o/r#1")
        self.assertEqual((figures.cost_usd, figures.tokens, figures.unpriced_calls), (0.75, 30, 1))

    def test_the_prompt_goes_in_on_standard_input_that_is_then_closed(self) -> None:
        # The stand-in reads standard input to its end: it only answers when the gate closes the pipe.
        started = time.monotonic()
        result = self.run_task("")
        self.assertIs(result.end_reason, EndReason.COMPLETED)
        self.assertEqual(result.final_text, "done")
        self.assertLess(time.monotonic() - started, 10)

    def test_a_room_command_with_no_input_never_waits_for_a_terminal_either(self) -> None:
        room = self.rooms.open(Role.WORK)
        self.addCleanup(room.close)
        started = time.monotonic()
        outcome = room.run(["sh", "-c", "cat; echo finished"], timeout_seconds=20)  # no stdin given
        self.assertEqual(outcome.stdout.decode().strip(), "finished")
        self.assertFalse(outcome.timed_out)
        self.assertLess(time.monotonic() - started, 10)


if __name__ == "__main__":
    unittest.main()
