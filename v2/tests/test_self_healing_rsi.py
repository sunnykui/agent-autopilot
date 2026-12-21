"""Wiring-level and closed-loop regression tests for self-healing RSI, zombie settlement, and fault salvage."""

from __future__ import annotations

import json
import subprocess
import tempfile
import time
import unittest
from dataclasses import asdict
from pathlib import Path

from autopilot import wiring
from autopilot.gate import checklist, tuning
from autopilot.gate.flow_types import Step
from autopilot.gate.mirror import Mirror
from autopilot.gate.review import Outcome, Reviewer
from autopilot.kernel.interfaces import (
    AgentCapabilities,
    AgentResult,
    Budget,
    EndReason,
    RunOutcome,
    Sandbox,
    TaskPackage,
    Usage,
)
from autopilot.kernel.ledger import EventKind, Ledger, Verdict
from autopilot.kernel.options import BUILTIN
from autopilot.kernel.states import State
from autopilot.plugins.agent_cli import CliAgent, spec_from_mapping
from autopilot.plugins.isolation_local import LocalIsolation
from tests import test_flow


def _git(cwd: Path, *args: str) -> str:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    done = subprocess.run(["git", *who, *args], cwd=cwd, env=env, capture_output=True, check=True)
    return done.stdout.decode().strip()


class _FakeSandbox(Sandbox):
    def __init__(self, outcome: RunOutcome) -> None:
        self._outcome = outcome

    def put(self, path: str, data: bytes, *, executable: bool = False) -> None:
        pass

    def get(self, path: str, *, max_bytes: int) -> bytes:
        return b""

    def run(self, argv: list[str], *, timeout_seconds: int, stdin: bytes = b"") -> RunOutcome:
        return self._outcome

    def login(self, name: str, *, min_valid_seconds: int) -> None:
        pass

    def close(self) -> None:
        pass


class _ScriptedAgent:
    def __init__(self, name: str, family: str, replies: list[str]) -> None:
        self._name = name
        self._family = family
        self._replies = list(replies)
        self.calls = 0

    @property
    def name(self) -> str:
        return self._name

    def capabilities(self) -> AgentCapabilities:
        return AgentCapabilities(family=self._family, reports_usage=True, read_only_mode=True)

    def login_need(self, budget: Budget) -> tuple[str, int] | None:
        return None

    def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
        text = self._replies[min(self.calls, len(self._replies) - 1)]
        self.calls += 1
        return AgentResult(EndReason.COMPLETED, Usage(known=True, input_tokens=10, output_tokens=10, cost_usd=0.01), text)


class WiringAndTuningRsiTest(unittest.TestCase):
    def _write_host_toml(self, root: Path, extra_options: str = "") -> Path:
        v2 = Path(__file__).resolve().parent.parent
        host = root / "host.toml"
        host.write_text(
            "[gate]\n"
            f'ledger = "{root}/ledger.db"\n'
            f'mirrors = "{root}/mirrors"\n'
            'host_id = "vps2"\n'
            f'forge = {{ plugin = "autopilot.plugins.forge_github:GitHubForge", token_file = "{root}/t" }}\n'
            'isolation = { plugin = "autopilot.plugins.isolation_local:LocalIsolation" }\n'
            f'notifier = {{ plugin = "autopilot.plugins.notify_log:LogNotifier", path = "{root}/notices.log" }}\n'
            "[options]\n"
            '"host.max_load_per_cpu" = 100.0\n'
            f"{extra_options}"
            '[team]\nwriter = "claude"\nreviewers = ["codex"]\n'
            f'agents = "{v2 / "install" / "agents.example.toml"}"\n'
            '[repos."o/r".options]\n"intake.assignee" = "me"\n'
        )
        return host

    def test_wired_dreamer_is_not_permanently_busy_when_host_is_idle(self) -> None:
        """Regression for wiring.py:558 ``pressure.busy() is not None`` where ``busy()`` returns ``""`` when idle."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            gate = wiring.build(self._write_host_toml(root))
            self.assertIsNotNone(gate.dreamer)
            assert gate.dreamer is not None
            self.assertFalse(gate.dreamer.busy())
            self.assertIsNotNone(gate.dreamer.sync_peer)

    def test_peer_sync_before_dream_prevents_duplicate_two_host_dream_cost(self) -> None:
        """When peer host already consolidated and published MemoryBook, sync_peer imports it and skips 2nd model call."""
        from autopilot.gate.dream import Dreamer, MemoryBook, record_memory

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "w"
            work.mkdir()
            _git(work, "init", "-q", "-b", "main")
            (work / "a.py").write_text("x = 1\n")
            _git(work, "add", "-A")
            _git(work, "commit", "-q", "-m", "base")
            base_sha = _git(work, "rev-parse", "HEAD")
            mirror = Mirror.init(root / "m.git")
            _git(work, "push", "-q", str(mirror.git_dir), "main")

            ledger = Ledger(root / "l.db")
            lids: list[str] = []
            from autopilot.gate.retro import Lesson, lesson_id
            for idx in range(1, 7):
                txt = f"Keep endpoint_{idx} status 200 aligned with client schema_{idx}."
                ls = Lesson("correctness", "api", txt, f"o/r#{idx}")
                lids.append(lesson_id(ls))
                ledger.record(EventKind.FACT, None, {"lesson": {"repo": "o/r", **asdict(ls)}})

            dream_agent = _ScriptedAgent("claude-fable", "anthropic", ["{}"])
            now = [10_000.0]

            def fake_sync() -> list[str]:
                record_memory(
                    ledger,
                    MemoryBook(
                        repo="o/r", version=1, base_sha=base_sha, updated_at=now[0], host="peer-vps",
                        index_md="# Memory\n- Rule 1", covered_lessons=tuple(lids),
                    ),
                )
                return ["memory o/r: imported v1 from peer-vps"]

            dreamer = Dreamer(
                ledger=ledger, mirrors=lambda _r: mirror, rooms=LocalIsolation(), agents=(dream_agent,),
                repos=lambda: ("o/r",), base_branch=lambda _r: "main", snapshot_bytes=lambda _r: 10_000_000,
                host_id="claude-vps2", min_new_lessons=6, clock=lambda: now[0], sync_peer=fake_sync,
            )
            # First tick hits deterministic jitter window -> defers without calling model.
            if dreamer._peer_jitter_seconds("o/r") > 0:
                self.assertEqual(dreamer.run_once(), [])
                self.assertEqual(dream_agent.calls, 0)
                now[0] += 200.0
            # Once jitter elapses, sync_peer imports peer v1 -> 0 model calls!
            notes = dreamer.run_once()
            self.assertEqual(dream_agent.calls, 0)
            self.assertIn("memory o/r: imported v1 from peer-vps", notes)

    def test_tuning_layer_wires_into_build_and_rolls_back_on_weekly_patrol(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            host_path = self._write_host_toml(root)
            ledger = Ledger(root / "ledger.db")
            applied_at = time.time() - 8 * 86400
            tuning.apply(
                ledger, BUILTIN, "retro.dream_min_lessons", 3, old=6, segment="write", baseline=100.0, now=applied_at
            )
            gate = wiring.build(host_path)
            assert gate.dreamer is not None
            self.assertEqual(gate.dreamer.min_new_lessons, 3)

            # Explicit host.toml option still overrides tuning.
            host_explicit = self._write_host_toml(root, '"retro.dream_min_lessons" = 9\n')
            gate_override = wiring.build(host_explicit)
            assert gate_override.dreamer is not None
            self.assertEqual(gate_override.dreamer.min_new_lessons, 9)

            # Restore un-overridden host.toml, record 3 slower tickets in window -> weekly patrol rolls back.
            self._write_host_toml(root)
            gate2 = wiring.build(host_path)
            assert gate2.reports is not None
            for idx in range(1, 4):
                tid = f"o/r#{idx}"
                gate2.ledger.create_ticket(tid, "o/r")
                gate2.ledger.move_ticket(tid, State.CLAIMED, slot_limit=3, reason="test")
                gate2.ledger.move_ticket(tid, State.RELEASED, reason="done")
                gate2.ledger.record(EventKind.FACT, tid, {"retro": {"seconds": {"write": 120.0}}})
            gate2.reports.clock = lambda: time.time() + 60.0
            page = gate2.reports.weekly_page(record=True, period="2026-12-29")
            self.assertIsNone(tuning.current(gate2.ledger, "retro.dream_min_lessons"))
            self.assertEqual(tuning.history(gate2.ledger, "retro.dream_min_lessons")[-1].status, tuning.ROLLED_BACK)
            gate3 = wiring.build(host_path)
            assert gate3.dreamer is not None
            self.assertEqual(gate3.dreamer.min_new_lessons, 6)
            self.assertTrue(page.title)


class ZombieTicketAndTakeoverLearningTest(unittest.TestCase):
    def setUp(self) -> None:
        self.h = test_flow.FlowTest("test_issue_to_merge")
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)

    def test_closed_issue_carrying_hold_label_self_heals_from_waiting_resource(self) -> None:
        """Regression for meme-sticker#2682 stuck forever in waiting_resource when closed while carrying hold label."""
        flow = self.h.flow()
        tid = f"{test_flow.REPO}#1"
        self.h.issue(1, "t", labels=("autopilot-hold",))
        flow.ledger.create_ticket(tid, test_flow.REPO)
        flow.ledger.move_ticket(tid, State.CLAIMED, slot_limit=2, reason="claim",
                                along=[(EventKind.FACT, {"issue": 1, "title": "t", "body": "b"})])
        flow.ledger.move_ticket(tid, State.RUNNING, reason="work")
        flow.ledger.move_ticket(tid, State.WAITING_RESOURCE, reason="held", wake="at:9999999999")
        # Close the issue while the hold label is still on it.
        self.h.forge.closed_issues.add((test_flow.REPO, 1))
        flow.run_once()
        self.assertEqual(flow.ledger.ticket(tid).state, State.RELEASED)

    def test_post_merge_waiting_human_ticket_closes_when_owner_closes_issue(self) -> None:
        """Regression for videoclaw#558 stuck in waiting_human (resume_to=merged) days after owner closed issue."""
        flow = self.h.flow()
        tid = f"{test_flow.REPO}#1"
        flow.ledger.adopt_merged(
            tid, test_flow.REPO, reason="merged",
            along=[(EventKind.FACT, {"issue": 1, "title": "t", "body": "b", "fix_forwards": 1})],
        )
        flow.ledger.move_ticket(tid, State.WAITING_HUMAN, reason="failed acceptance", wake=f"owner:{tid}")
        self.h.forge.closed_issues.add((test_flow.REPO, 1))
        flow.run_once()
        self.assertEqual(flow.ledger.ticket(tid).state, State.CLOSED)

    def test_released_ticket_learns_from_human_takeover_commit_on_base(self) -> None:
        """When autopilot stalls/releases and a human lands a fix referencing #N on base, retro learns from it."""
        retro_reply = json.dumps({
            "lessons": [{
                "category": "correctness",
                "text": "When updating account summary routes, keep learning.ts and OpenAPI learning.json synchronized.",
            }]
        })
        retro_agent = _ScriptedAgent("codex", "openai", [retro_reply])
        flow = self.h.flow()
        flow.retro_agent = retro_agent
        tid = f"{test_flow.REPO}#1"
        flow.ledger.create_ticket(tid, test_flow.REPO)
        flow.ledger.move_ticket(
            tid, State.CLAIMED, slot_limit=2, reason="claim",
            along=[
                (EventKind.FACT, {"issue": 1, "title": "split summary", "body": "b", "writer_runs": 1}),
                (EventKind.COST, {"stage": "write", "agent": "codex", "usd": 1.2, "tokens": 500}),
            ],
        )
        flow.ledger.move_ticket(tid, State.RELEASED, reason="ticket cost 8.42 USD reached limit")
        # Simulate a human landing a fix commit referencing #1 on main in the forge's upstream repo.
        (self.h.origin / "apps" / "knowledge").mkdir(parents=True, exist_ok=True)
        (self.h.origin / "apps" / "knowledge" / "learning.ts").write_text("export const summary = 1;\n")
        _git(self.h.origin, "add", "-A")
        _git(self.h.origin, "commit", "-q", "-m", "fix(knowledge): split summary endpoint (#1)")
        self.h.forge.closed_issues.add((test_flow.REPO, 1))

        flow.run_once()
        self.assertEqual(retro_agent.calls, 1)
        learned = [
            e.payload["lesson"]
            for e in flow.ledger.events(kind=EventKind.FACT)
            if isinstance(e.payload.get("lesson"), dict)
        ]
        self.assertEqual(len(learned), 1)
        self.assertEqual(learned[0]["scope"], "apps/knowledge")
        self.assertIn("learning.ts", learned[0]["text"])


class ChecklistAndCliSelfHealingTest(unittest.TestCase):
    def test_unscoped_generic_checklist_entry_does_not_auto_promote_to_block(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = Ledger(Path(td) / "l.db")
            unscoped = checklist.Entry("gen1", "o/r", "correctness", "", ("Keep routes synced.",), ("o/r#1", "o/r#2"))
            scoped = checklist.Entry("scp1", "o/r", "correctness", "apps/api", ("Keep routes synced.",), ("o/r#1", "o/r#2"))
            ledger.record(EventKind.FACT, checklist.PREFIX + unscoped.id, {"entry": asdict(unscoped)})
            ledger.record(EventKind.FACT, checklist.PREFIX + scoped.id, {"entry": asdict(scoped)})
            for n in range(3, 6):
                tid = f"o/r#{n}"
                ledger.create_ticket(tid, "o/r")
                ledger.record_evidence(
                    tid, "review", "h1", Verdict.FAIL if n == 3 else Verdict.PASS, family="openai",
                    detail={"findings": [{"severity": "high", "path": "apps/api/a.ts", "message": "m", "category": "correctness"}] if n == 3 else []},
                )
                checklist.observe(ledger, tid, "o/r", ["apps/api/a.ts"], "h1")
            changes = checklist.batch(ledger, "o/r", auto_only=True)
            self.assertEqual([(c["id"], c["to"]) for c in changes], [("scp1", checklist.BLOCK)])
            # Owner-signed manual batch still surfaces both if requested by human.
            self.assertEqual(len(checklist.batch(ledger, "o/r", auto_only=False)), 2)

    def test_reviewer_salvages_missing_checklist_on_fail_and_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "w"
            work.mkdir()
            _git(work, "init", "-q", "-b", "main")
            (work / "api").mkdir()
            (work / "api" / "a.py").write_text("x = 1\n")
            _git(work, "add", "-A")
            _git(work, "commit", "-q", "-m", "base")
            base = _git(work, "rev-parse", "HEAD")
            (work / "api" / "a.py").write_text("x = 2\n")
            _git(work, "add", "-A")
            _git(work, "commit", "-q", "-m", "head")
            head = _git(work, "rev-parse", "HEAD")
            mirror = Mirror.init(root / "m.git")
            _git(work, "push", "-q", str(mirror.git_dir), "main")

            ledger = Ledger(root / "l.db")
            ledger.create_ticket("o/r#9", "o/r")
            ledger.create_ticket("o/r#10", "o/r")
            rooms = LocalIsolation()
            reviewer = Reviewer(mirror, ledger, rooms)
            entry = checklist.Entry("c1", "o/r", "correctness", "api", ("Ex.",), ("o/r#1", "o/r#2"), checklist.BLOCK, "Right?")

            # Case 1: Fail verdict omitting checklist -> salvaged in 1 call with 0 reviewer_fault.
            fail_agent = _ScriptedAgent("codex", "openai", [
                json.dumps({"verdict": "fail", "findings": [{"severity": "high", "category": "correctness", "path": "api/a.py:1", "message": "broken"}]})
            ])
            res_fail = reviewer.review(fail_agent, "o/r#9", base, head, "t", "body", checklist=[entry])
            self.assertEqual(res_fail.outcome, Outcome.DEFECTS)
            self.assertEqual(fail_agent.calls, 1)

            # Case 2: Pass verdict omitting checklist -> salvaged via lightweight 2nd call with 0 reviewer_fault.
            pass_agent = _ScriptedAgent("claude", "anthropic", [
                json.dumps({"verdict": "pass", "findings": []}),
                json.dumps({"checklist": {"c1": {"problem": False, "note": "checked ok"}}, "extra_findings": []}),
            ])
            res_pass = reviewer.review(pass_agent, "o/r#10", base, head, "t", "body", checklist=[entry])
            self.assertEqual(res_pass.outcome, Outcome.PASSED)
            self.assertEqual(pass_agent.calls, 2)

    def test_cli_strips_dbus_noise_and_classifies_short_result_quota_banner(self) -> None:
        spec = spec_from_mapping("claude", {
            "family": "anthropic",
            "write": ["claude", "-p"],
            "read_only": ["claude", "-p"],
            "output": "json",
            "final_text": "result",
            "failed": "is_error",
            "errors": [{"pattern": r"(?i)hit your ([\w-]+ ){0,3}limit|usage limit", "reason": "quota"}],
        })
        agent = CliAgent(spec)
        # Non-zero exit where is_error is True, quota banner is in result, and stderr has dbus noise.
        stdout = json.dumps({"result": "You've hit your 5-hour limit · resets 10:10am (America/Los_Angeles)", "is_error": True}).encode()
        stderr = (
            b"dbus-daemon[2]: [session uid=994 pid=2 pidfd=5] Activating service name='org.freedesktop.secrets'\n"
            b"dbus-daemon[2]: [session uid=994 pid=2 pidfd=5] Successfully activated service 'org.freedesktop.secrets'\n"
        )
        res = agent.run(_FakeSandbox(RunOutcome(1, False, stdout, stderr)), TaskPackage("o/r#1", "hi", read_only=True), Budget(60))
        self.assertEqual(res.end_reason, EndReason.QUOTA)
        self.assertIn("5-hour limit", res.detail)
        self.assertNotIn("dbus-daemon", res.detail)

        # Real crash with dbus noise shows real crash line instead of dbus-daemon header.
        crash_err = stderr + b"Error: print timeout after 4m0s\n"
        res_crash = agent.run(_FakeSandbox(RunOutcome(1, False, b"", crash_err)), TaskPackage("o/r#1", "hi", read_only=True), Budget(60))
        self.assertEqual(res_crash.end_reason, EndReason.CRASHED)
        self.assertEqual(res_crash.detail, "Error: print timeout after 4m0s")


if __name__ == "__main__":
    unittest.main()
