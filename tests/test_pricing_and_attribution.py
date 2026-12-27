"""Tests for router empty-room staging, total-token list pricing, automated approval attribution, and resume caps."""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from autopilot.gate.analysis import Analyst
from autopilot.gate.approvals import Approvals
from autopilot.gate.flow import Limits, RepoConfig, ResumeError
from autopilot.gate.mirror import Mirror
from autopilot.gate.report import Reports
from autopilot.gate.retro import numbers
from autopilot.kernel.interfaces import Budget, Issue, Role, TaskPackage
from autopilot.kernel.ledger import EventKind, Ledger
from autopilot.kernel.states import State
from autopilot.plugins.agent_cli import CliAgent, spec_from_mapping
from tests import test_flow
from tests.fakes import FakeNotifier
from tests.isolation_local import LocalIsolation
from tests.test_approvals import keypair, sign
from tests.test_approve_remote import SCRIPT as APPROVE_SCRIPT


class RouterAndPricingTest(unittest.TestCase):
    def test_tier_of_creates_repo_workdir_for_real_cli_agent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            cli = bin_dir / "routercli"
            cli.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "_ = sys.stdin.read()\n"
                "assert os.path.basename(os.getcwd()) == 'repo'\n"
                "print(json.dumps({'response': '{\"tier\": \"simple\"}', 'usage': {'in': 120, 'out': 10}}))\n",
                encoding="utf-8",
            )
            cli.chmod(cli.stat().st_mode | stat.S_IXUSR)
            old_path = os.environ["PATH"]
            os.environ["PATH"] = f"{bin_dir}:{old_path}"
            try:
                spec = spec_from_mapping(
                    "fast-router",
                    {
                        "family": "google",
                        "write": ["routercli"],
                        "read_only": ["routercli"],
                        "output": "json",
                        "final_text": "response",
                        "usage": {"input": "usage.in", "output": "usage.out"},
                        "price": {"input": 0.5, "output": 3.0},
                    },
                )
                agent: Any = CliAgent(spec)
                ledger = Ledger(root / "ledger.db")
                self.addCleanup(ledger.close)
                ledger.create_ticket("o/r#1", "o/r")
                mirror = Mirror.init(root / "mirror.git")
                rooms = LocalIsolation()
                analyst = Analyst(mirror, ledger, rooms)
                tier = analyst.tier_of([agent], "o/r#1", "Fix typo in README", "Fix a typo")
            finally:
                os.environ["PATH"] = old_path
            self.assertEqual(tier, "simple")
            costs = ledger.events(kind=EventKind.COST, ticket_id="o/r#1")
            self.assertEqual(len(costs), 1)
            self.assertEqual(costs[0].payload["tokens"], 130)
            self.assertIsNotNone(costs[0].payload["usd"])
            self.assertGreater(float(str(costs[0].payload["usd"])), 0.0)

    def test_total_only_usage_falls_back_to_input_list_price(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            cli = bin_dir / "totalcli"
            cli.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "_ = sys.stdin.read()\n"
                "print(json.dumps({'result': 'ok', 'tokens': 2000}))\n",
                encoding="utf-8",
            )
            cli.chmod(cli.stat().st_mode | stat.S_IXUSR)
            old_path = os.environ["PATH"]
            os.environ["PATH"] = f"{bin_dir}:{old_path}"
            try:
                agent = CliAgent(
                    spec_from_mapping(
                        "total-only",
                        {
                            "family": "other",
                            "write": ["totalcli"],
                            "read_only": ["totalcli"],
                            "output": "json",
                            "final_text": "result",
                            "usage": {"total": "tokens"},
                            "price": {"input": 2.5, "output": 10.0},
                        },
                    )
                )
                rooms = LocalIsolation()
                room = rooms.open(Role.REVIEW)
                try:
                    room.run(["mkdir", "-p", "repo"], timeout_seconds=10)
                    res = agent.run(room, TaskPackage("o/r#2", "hi", read_only=True), Budget(30))
                finally:
                    room.close()
            finally:
                os.environ["PATH"] = old_path
            self.assertEqual(res.usage.total_tokens, 2000)
            self.assertEqual(res.usage.cost_source, "list_price")
            self.assertAlmostEqual(res.usage.cost_usd or 0.0, 0.005)


class AutomatedAttributionAndCapTest(unittest.TestCase):
    def test_automated_approvals_do_not_inflate_human_owner_actions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            owner = keypair(root, "owner")
            host = root / "host"
            host.mkdir(mode=0o755)
            signers = host / "owner_signers"
            signers.write_text(f"owner {Path(str(owner) + '.pub').read_text()}", encoding="utf-8")
            signers.chmod(0o644)
            now = [1_700_000_000.0]
            ledger = Ledger(root / "ledger.db", clock=lambda: now[0])
            self.addCleanup(ledger.close)
            ledger.create_ticket("o/r#1", "o/r")
            approvals = Approvals(ledger, signers, clock=lambda: now[0])

            req_auto = approvals.ask(
                "unconverged", "resume", "o/r", "-", "exhausted:abc:1", ticket="o/r#1", what="auto"
            )
            checked_auto = approvals.check(req_auto.id, sign(owner, req_auto.text()))
            approvals.spend(checked_auto, automated=True)
            self.assertTrue(approvals.is_automated(req_auto.id))

            req_human = approvals.ask("rules", "merge", "o/r", "main", "a" * 40, ticket="o/r#1", what="human")
            checked_human = approvals.check(req_human.id, sign(owner, req_human.text()))
            approvals.spend(checked_human, automated=False)
            self.assertFalse(approvals.is_automated(req_human.id))

            nums = numbers(ledger, "o/r#1")
            self.assertEqual(nums.owner_actions, 1)
            self.assertEqual(nums.automated_actions, 1)

            channel = FakeNotifier()
            stub_flow = SimpleNamespace(
                repos={"o/r": RepoConfig("o/r", assignee="me")},
                limits=Limits(max_published_open=1),
                issue_gone=lambda ticket: "",
            )
            reports = Reports(ledger, stub_flow, channel, clock=lambda: now[0])  # type: ignore[arg-type]
            daily = reports.daily()
            self.assertIn("你的操作：1 次", daily)
            self.assertIn("自动化代签：1 次", daily)

    def test_approve_remote_passes_automated_flag_when_env_set(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = keypair(root, "owner")
            bin_dir = root / "bin"
            bin_dir.mkdir()
            (bin_dir / "ssh").write_text(
                "#!/usr/bin/env bash\n"
                'while [[ "$1" == -* ]]; do [[ "$1" == "--" ]] && { shift; break; };'
                ' [[ "$1" == -o ]] && shift; shift; done\n'
                "shift\n"
                'exec bash -c "$*"\n',
                encoding="utf-8",
            )
            (bin_dir / "ssh").chmod(0o755)
            gate = root / "gate"
            gate.write_text(
                "#!/usr/bin/env bash\n"
                f'printf \'%s\\n\' "$*" >> {root}/calls\n'
                'if [[ "$2" == ask ]]; then\n'
                "  printf 'autopilot approval\\nid: 0123abcd4567\\naction: resume\\nticket: o/r#7\\nnonce: ffee\\n'\n"
                "  exit 0\n"
                "fi\n"
                "cat >/dev/null\n",
                encoding="utf-8",
            )
            gate.chmod(0o755)
            env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", AP_REMOTE=str(gate), AP_AUTOMATED="1")
            done = subprocess.run(
                ["bash", str(APPROVE_SCRIPT), "the-host", str(key), "resume", "o/r#7"],
                input="y\n",
                text=True,
                capture_output=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            calls = (root / "calls").read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                calls,
                [
                    "approve ask --config /etc/autopilot/host.toml resume o/r#7",
                    "approve give --config /etc/autopilot/host.toml --automated 0123abcd4567",
                ],
            )


class MaxResumesFlowTest(unittest.TestCase):
    def setUp(self) -> None:
        self.h = test_flow.FlowTest("test_issue_to_merge")
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)

    def test_max_resumes_blocks_unedited_exhausted_loop_until_edited_or_fresh(self) -> None:
        flow = self.h.flow(max_rounds=1, max_writer_runs=1, rounds_on_resume=1, max_resumes=1)
        self.h.forge.open_issues["o/r"] = [Issue(1, "Fix add", "body v1", frozenset(), frozenset({"me"}))]
        ticket = flow.intake(flow.repos["o/r"])
        assert ticket == "o/r#1"
        self.h.ledger.move_ticket(ticket, State.RUNNING, reason="start")
        self.h.ledger.move_ticket(ticket, State.EXHAUSTED, reason="used up")

        # 1st unedited resume is allowed (max_resumes=1)
        self.assertIs(flow.resume(ticket, automated=True), State.RUNNING)
        nums1 = numbers(self.h.ledger, ticket)
        self.assertEqual(nums1.owner_actions, 0)
        self.assertEqual(nums1.automated_actions, 1)

        # Exhaust again without editing the issue -> 2nd plain resume is blocked!
        self.h.ledger.move_ticket(ticket, State.EXHAUSTED, reason="used up again")
        with self.assertRaisesRegex(ResumeError, "without any issue edit"):
            flow.resume(ticket)

        # Editing the issue text unlocks resume even past max_resumes
        self.h.forge.open_issues["o/r"] = [Issue(1, "Fix add", "body v2 narrowed", frozenset(), frozenset({"me"}))]
        self.assertIs(flow.resume(ticket), State.RUNNING)

        # Or passing fresh=True unlocks resume without editing
        self.h.ledger.move_ticket(ticket, State.EXHAUSTED, reason="used up third time")
        self.assertIs(flow.resume(ticket, fresh=True), State.RUNNING)
