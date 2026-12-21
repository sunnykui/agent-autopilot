"""Principal-Engineer adversarial audit suite:
1. Top 8 silent production miscalculations;
2. Step-1 fail-fast CLI & configuration validation + code-hygiene AST guards;
3. Concurrency, extreme inputs (surrogates, NULs, NaN, truncated JSONL), and network jitter / partial writes.
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import datetime
import io
import json
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from autopilot.__main__ import main as cli_main
from autopilot.gate import checklist, quota, ramp, retro
from autopilot.gate.approvals import Approvals
from autopilot.gate.autonomy import AutonomyShadow
from autopilot.gate.brake import Brake, Rules
from autopilot.gate.broker import Broker, OutcomeUnknown
from autopilot.gate.claims import CLAIMED, WAITING, Claim, ClaimBook
from autopilot.gate.executor import PatchRules, WriteExecutor
from autopilot.gate.flow import Limits, RepoConfig, ResumeError, Step, TicketFlow
from autopilot.gate.mirror import Identity, Mirror
from autopilot.gate.ramp import WORKER_CRASH
from autopilot.gate.review import Reviewer
from autopilot.gate.testcheck import TestChecker, TestRules
from autopilot.gate.workers import Workers
from autopilot.kernel.interfaces import (
    Budget,
    ClaimRef,
    EndReason,
    ForgeTemporaryError,
    Notice,
    PullRequest,
    Role,
    TaskPackage,
)
from autopilot.kernel.ledger import EventKind, IntentStatus, Ledger, Verdict
from autopilot.kernel.states import State
from autopilot.plugins.agent_cli import CliAgent, spec_from_mapping
from autopilot.plugins.forge_github import GitHubForge, Response
from autopilot.plugins.notify_log import LogNotifier
from autopilot.plugins.owner_run import OwnerRunner
from tests.fakes import FakeAgent, FakeForge, FakeNotifier
from tests.isolation_local import LocalIsolation
from tests.test_approvals import keypair, sign
from tools import check_code_hygiene


def _git(cwd: Path, *args: str) -> str:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    done = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        check=True,
    )
    return done.stdout.decode().strip()


class SilentMiscalculationsTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.now = [1_797_850_000.0]
        self.ledger = Ledger(self.root / "ledger.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)

    def test_corner1_checklist_credits_pre_merge_catches_and_order_independent_overturns(self) -> None:
        repo = "o/r"
        lessons = [
            {"category": "correctness", "scope": "api", "text": "Return 404 from api/users.py.", "source": "o/r#1"},
            {"category": "correctness", "scope": "api", "text": "Validate id in api/orders.py.", "source": "o/r#2"},
        ]
        (entry,) = checklist.propose(self.ledger, repo, lessons)
        for n in (3, 4, 5):
            tid = f"o/r#{n}"
            self.ledger.create_ticket(tid, repo)
            if n == 3:
                # Real defect caught on h1, fixed by writer on h2 (merged head h2 has 0 findings!).
                self.ledger.record_evidence(
                    tid,
                    "review",
                    "h1",
                    Verdict.FAIL,
                    family="openai",
                    detail={
                        "findings": [
                            {"severity": "high", "category": "correctness", "path": "api/u.py", "message": "bug"}
                        ]
                    },
                )
            self.ledger.record_evidence(tid, "review", "h2", Verdict.PASS, family="openai", detail={"findings": []})
            checklist.observe(self.ledger, tid, repo, ["api/u.py"], "h2")

        st = checklist.stats(self.ledger, entry)
        self.assertEqual((st.hits, st.relevant), (3, 1))
        changes = checklist.batch(self.ledger, repo)
        self.assertEqual(changes[0]["to"], checklist.BLOCK)
        checklist.apply_batch(self.ledger, repo, checklist.subject(changes), "ap-1")

        # Parallel review where passing family finishes BEFORE blocking family on the same head.
        tid = "o/r#20"
        self.ledger.create_ticket(tid, repo)
        self.ledger.record_evidence(
            tid,
            "review",
            "headA",
            Verdict.PASS,
            family="google",
            detail={"findings": [], "checklist": {entry.id: {"problem": False, "note": "clean"}}},
        )
        self.ledger.record_evidence(
            tid,
            "review",
            "headA",
            Verdict.FAIL,
            family="openai",
            detail={
                "findings": [{"severity": "high", "category": "correctness", "path": "api/u.py", "message": "fp"}],
                "checklist": {entry.id: {"problem": True, "note": "flagged"}},
            },
        )
        promoted = checklist.entries(self.ledger, repo)[0]
        st2 = checklist.stats(self.ledger, promoted)
        self.assertEqual((st2.blocks, st2.overturned), (1, 1))

    def test_corner2_retro_js_test_timing_patch_gate_rework_and_owner_action_dedup(self) -> None:
        tid = "o/r#7"
        self.ledger.create_ticket(tid, "o/r")
        self.ledger.move_ticket(tid, State.CLAIMED, reason="c", slot_limit=2)
        self.ledger.move_ticket(tid, State.RUNNING, reason="r")
        self.now[0] += 20.0
        self.ledger.record(EventKind.COST, tid, {"stage": "write", "agent": "claude", "usd": 0.4, "tokens": 100})

        # Patch gate rejection (secret / bad patch) must count in rework["patch_gate"] and failed_ci_and_gate_checks.
        self.ledger.record(
            EventKind.GATE_DECISION,
            tid,
            {"gate": "patch_gate", "decision": "rejected", "reason": "secret", "detail": "looks like: github"},
        )
        self.now[0] += 15.0
        self.ledger.record(EventKind.COST, tid, {"stage": "write", "agent": "claude", "usd": 0.3, "tokens": 80})

        # JS/TS test run: run_record takes 42s, followed 2ms later by test_validity.
        self.now[0] += 42.0
        self.ledger.record_evidence(tid, "run_record", "h1", Verdict.PASS)
        self.now[0] += 0.002
        self.ledger.record_evidence(tid, "test_validity", "h1", Verdict.PASS)

        # Interleaved FACT mid-review must not chop review duration.
        self.now[0] += 12.0
        self.ledger.record(EventKind.FACT, tid, {"heartbeat": 1})
        self.now[0] += 18.0
        self.ledger.record(EventKind.COST, tid, {"stage": "review", "agent": "codex", "usd": 0.2, "tokens": 50})

        # One human signed resume approval emits spend(approval) + move(by_owner=True) + HUMAN_ACTION(resume):
        # must count as 1 human action, not 3!
        self.ledger.move_ticket(tid, State.WAITING_HUMAN, reason="ask", wake=f"owner:{tid}")
        self.now[0] += 100.0  # 100s human wait must go to waiting, not write!
        key_path = keypair(self.root, "owner")
        pub_file = self.root / "signers"
        pub_file.write_text(f"owner {Path(f'{key_path}.pub').read_text(encoding='utf-8')}", encoding="utf-8")
        approvals = Approvals(self.ledger, pub_file, clock=lambda: self.now[0])
        req = approvals.ask("unconverged", "resume", "o/r", "-", "waiting_human:h1:1", ticket=tid, what="resume")
        approvals.check(req.id, sign(key_path, req.text()))
        approvals.spend(req, automated=False)
        self.ledger.move_ticket(
            tid,
            State.RUNNING,
            reason="owner resumed",
            by_owner=True,
            slot_limit=2,
            along=[(EventKind.HUMAN_ACTION, {"action": "resume", "approval": req.id})],
        )

        # Automated proxy approval must count in automated_actions, 0 in owner_actions.
        self.ledger.move_ticket(tid, State.WAITING_HUMAN, reason="ask2", wake=f"owner:{tid}")
        req_auto = approvals.ask("unconverged", "resume", "o/r", "-", "waiting_human:h1:2", ticket=tid, what="auto")
        approvals.check(req_auto.id, sign(key_path, req_auto.text()))
        approvals.spend(req_auto, automated=True)
        self.ledger.move_ticket(
            tid,
            State.RUNNING,
            reason="auto resumed",
            by_owner=True,
            slot_limit=2,
            along=[(EventKind.HUMAN_ACTION, {"action": "resume", "approval": req_auto.id, "automated": True})],
        )

        nums = retro.numbers(self.ledger, tid)
        self.assertEqual(nums.seconds["tests"], 42.0)
        self.assertEqual(nums.seconds["review"], 30.0)
        self.assertEqual(nums.seconds["write"], 35.0)
        self.assertEqual(nums.rework.get("patch_gate"), 1)
        self.assertEqual(nums.owner_actions, 1)
        self.assertEqual(nums.automated_actions, 1)
        self.assertTrue(any("patch gate (secret)" in s for s in retro.failed_ci_and_gate_checks(self.ledger, tid)))

    def test_corner3_subscription_zero_cost_fallback_cache_tokens_coherent_jsonl_and_nan_immunity(self) -> None:
        spec = spec_from_mapping(
            "claude",
            {
                "family": "anthropic",
                "write": ["claude"],
                "read_only": ["claude"],
                "output": "json",
                "final_text": "result",
                "usage": {
                    "input": "usage.input_tokens",
                    "output": "usage.output_tokens",
                    "cost": "total_cost_usd",
                    "cache_read": "usage.cache_read_input_tokens",
                    "cache_write": "usage.cache_creation_input_tokens",
                },
                "price": {"input": 3.0, "output": 15.0, "cache_read": 0.3, "cache_write": 3.75},
            },
        )
        agent = CliAgent(spec)
        # Subscription CLI reporting total_cost_usd: 0 with 10M cache_read tokens must not record $0 / 500 tokens!
        u = agent._usage(
            [
                {
                    "usage": {
                        "input_tokens": 1_000,
                        "output_tokens": 2_000,
                        "cache_read_input_tokens": 10_000_000,
                        "cache_creation_input_tokens": 0,
                    },
                    "total_cost_usd": 0.0,
                }
            ]
        )
        self.assertEqual(u.total_tokens, 10_003_000)
        self.assertEqual(u.cost_source, "list_price")
        self.assertGreater(u.cost_usd or 0.0, 3.0)

        # NaN and negative costs must be rejected and replaced by list_price (and ignored by Ledger.spent).
        for bad_cost in (float("nan"), float("inf"), -12.5):
            u_bad = agent._usage(
                [{"usage": {"input_tokens": 1_000_000, "output_tokens": 0}, "total_cost_usd": bad_cost}]
            )
            self.assertEqual(u_bad.cost_usd, 3.0)
        self.ledger.create_ticket("o/r#99", "o/r")
        self.ledger.record(EventKind.COST, "o/r#99", {"usd": 2.5, "tokens": 10})
        self.ledger.record(EventKind.COST, "o/r#99", {"usd": float("nan"), "tokens": 10})
        self.ledger.record(EventKind.COST, "o/r#99", {"usd": -9.0, "tokens": 10})
        self.assertEqual(self.ledger.spent("o/r#99"), 2.5)

        # Coherent multi-turn JSONL: turn 2 omitting cached_input_tokens must NOT borrow turn 1's cached_input_tokens!
        codex = CliAgent(
            spec_from_mapping(
                "codex",
                {
                    "family": "openai",
                    "write": ["codex"],
                    "read_only": ["codex"],
                    "output": "jsonl",
                    "final_text": "text",
                    "input_includes_cache": True,
                    "usage": {
                        "input": "usage.input_tokens",
                        "output": "usage.output_tokens",
                        "cache_read": "usage.cached_input_tokens",
                    },
                    "price": {"input": 2.0, "output": 10.0, "cache_read": 0.2},
                },
            )
        )
        u_multi = codex._usage(
            [
                {"usage": {"input_tokens": 1_000_000, "cached_input_tokens": 900_000, "output_tokens": 100}},
                {"usage": {"input_tokens": 100_000, "output_tokens": 50_000}},
            ]
        )
        self.assertEqual((u_multi.input_tokens, u_multi.cache_read_tokens, u_multi.output_tokens), (100_000, 0, 50_000))

    def test_corner4_quota_reset_skips_log_prefix_iso_and_parses_bare_timezones(self) -> None:
        now = datetime.datetime(2026, 12, 21, 10, 5, 0, tzinfo=datetime.UTC).timestamp()
        log_line = "2026-12-21T10:03:50Z ERROR codex: rate limit exceeded, resets at 2026-12-21T14:00:00Z"
        expected_14 = datetime.datetime(2026, 12, 21, 14, 0, 0, tzinfo=datetime.UTC).timestamp() + quota.CUSHION_SECONDS
        self.assertEqual(quota.reset_time(log_line, now), expected_14)

        bare_utc = "Usage limit reached; resets at 14:30 UTC"
        expected_1430 = (
            datetime.datetime(2026, 12, 21, 14, 30, 0, tzinfo=datetime.UTC).timestamp() + quota.CUSHION_SECONDS
        )
        # Host local passed as UTC+8 to prove bare 'UTC' overrides host timezone!
        tz_plus8 = datetime.timezone(datetime.timedelta(hours=8))
        self.assertEqual(quota.reset_time(bare_utc, now, local=tz_plus8), expected_1430)

    def test_corner5_brake_counts_unique_crashing_claims_never_raw_crash_events(self) -> None:
        notifier = FakeNotifier()
        brake = Brake(
            self.ledger,
            lambda _r: Rules(min_runs=5, max_no_result_percent=40),
            lambda _r, _s: 0,
            notifier,
            lambda: ["o/r"],
            clock=lambda: self.now[0],
        )
        brake.evaluate("o/r")
        self.now[0] += 700.0
        for i in range(1, 6):
            tid = f"o/r#{i}"
            self.ledger.create_ticket(tid, "o/r")
            self.ledger.move_ticket(tid, State.CLAIMED, reason="c", slot_limit=10)
        # Ticket #1 crashes 3 times in a single claimed run: 1/5 = 20% (< 40%), NOT 3/5 = 60%!
        for _ in range(3):
            self.ledger.record(EventKind.FACT, "o/r#1", {WORKER_CRASH: "segfault"})
        self.assertEqual(brake.evaluate("o/r", force=True), "")
        self.assertEqual(brake.stopped("o/r"), "")

    def test_corner6_7_8_cost_stop_rework_external_pr_close_autonomy_high_risk_and_ramp_acceptance(self) -> None:
        work_repo = self.root / "remote.git"
        src = self.root / "src"
        src.mkdir()
        _git(src, "init", "-q", "-b", "main")
        (src / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
        (src / ".github" / "workflows").mkdir(parents=True)
        (src / ".github" / "workflows" / "ci.yml").write_text("name: ci\n", encoding="utf-8")
        _git(src, "add", "-A")
        _git(src, "commit", "-q", "-m", "init")
        _git(src, "clone", "--bare", "-q", str(src), str(work_repo))

        mirror = Mirror.init(self.root / "mirror.git")
        forge = FakeForge(sources={"o/r": work_repo})
        notifier = FakeNotifier()
        rooms = LocalIsolation()
        broker = Broker(forge, self.ledger)
        cfg = RepoConfig(
            "o/r",
            assignee="me",
            limits=Limits(slots=2, review_families=1, review_families_high_risk=2, ticket_cost_stop_usd=5.0),
        )
        flow = TicketFlow(
            ledger=self.ledger,
            forge=forge,
            broker=broker,
            rooms=rooms,
            mirrors=lambda _r: mirror,
            executors=lambda _r: WriteExecutor(
                mirror,
                self.ledger,
                PatchRules(cfg.protected),
                Identity("ap", "ap@example.invalid"),
                clock=lambda: self.now[0],
            ),
            checkers=lambda _r: TestChecker(mirror, self.ledger, rooms, TestRules(required=False, python=False)),
            reviewers=lambda _r: Reviewer(
                mirror, self.ledger, rooms, timeout_seconds=30, max_diff_bytes=100_000, snapshot_bytes=1_000_000
            ),
            writer=FakeAgent(name="w", family="anthropic"),
            review_agents=(FakeAgent(name="r1", family="openai"), FakeAgent(name="r2", family="google")),
            repos={"o/r": cfg},
            notifier=notifier,
            clock=lambda: self.now[0],
            claims=ClaimBook(forge, "vps1", lambda: self.now[0]),
        )

        # Peer claim parked in WAITING with pull=None must NOT consume open-PR capacity.
        peer_claim = Claim("vps2", "o/r", 88, CLAIMED, int(self.now[0]), int(self.now[0]), pull=None, phase=WAITING)
        forge.claims[("o/r", 88)] = ClaimRef("a" * 40, peer_claim.text())
        self.assertEqual(flow._peer_claims(cfg), 0)

        # External PR closure unmarks pushed so published_open drops back to 0.
        tid = "o/r#1"
        self.ledger.create_ticket(tid, "o/r")
        self.ledger.move_ticket(tid, State.CLAIMED, reason="c", slot_limit=2)
        self.ledger.move_ticket(tid, State.RUNNING, reason="r")
        base_sha = mirror.fetch(forge, "o/r", "main")
        _git(src, "checkout", "-q", "-B", "cand")
        (src / "pyproject.toml").write_text("[project]\nname='y'\n", encoding="utf-8")
        (src / ".github" / "scripts").mkdir(parents=True)
        (src / ".github" / "scripts" / "guard.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
        patch_bytes = subprocess.check_output(["git", "diff", "HEAD"], cwd=src) + subprocess.run(
            ["git", "diff", "--no-index", "/dev/null", ".github/scripts/guard.py"], cwd=src, capture_output=True
        ).stdout.replace(b"b/.github/", b"b/.github/")
        _git(src, "add", "-A")
        patch_bytes = subprocess.check_output(["git", "diff", "--cached"], cwd=src)
        cand = flow.executors("o/r").accept_patch(
            tid, base_sha, patch_bytes, "touch protected + pyproject", allow_protected=True
        )
        self.ledger.record(
            EventKind.FACT,
            tid,
            {
                "base": base_sha,
                "head": cand.head_sha,
                "pull": 1,
                "issue": 1,
                "head_writer_family": "anthropic",
            },
        )
        # Only 1 review family passed, but pyproject.toml makes this high-risk (requires 2 families!).
        self.ledger.record_evidence(tid, "review", cand.head_sha, Verdict.PASS, family="openai")
        shadow = AutonomyShadow(flow, self.ledger, lambda: self.now[0])
        checks_dict, _, _ = shadow._machine(tid, cfg, self.ledger.facts(tid), base_sha, cand.head_sha)
        self.assertIs(checks_dict["reviews"], False)

        # External PR closure frees published_open; cost-stopped automated resume is refused.
        self.ledger.move_ticket(tid, State.PUBLISHED, reason="pub")
        self.assertEqual(self.ledger.published_open("o/r"), 1)
        forge.pulls[("o/r", 1)] = PullRequest(1, "agent/o-r-1", cand.head_sha, False, "main", closed=True)
        self.assertIs(flow.settle(tid), Step.WAITING)
        self.assertEqual(self.ledger.published_open("o/r"), 0)

        self.ledger.record(EventKind.FACT, tid, {"cost_stop": {"spent": 9.0, "base": 0.0, "limit": 5.0}})
        with self.assertRaises(ResumeError):
            flow.resume(tid, automated=True)

        # Live acceptance_failed drops throughput ramp back to 1 slot.
        self.ledger.set_slot_cap(3, {"reason": "earned"})
        self.ledger.record(EventKind.FACT, tid, {"acceptance_failed": "run99"})
        note = ramp.step(self.ledger, ceiling=4)
        self.assertIsNotNone(note)
        self.assertEqual(self.ledger.slot_cap(), 1)


class StepOneFailFastTest(unittest.TestCase):
    def run_cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def _valid_host(self, root: Path, extra: str = "") -> Path:
        host = root / "host.toml"
        host.write_text(
            f'[gate]\nledger = "{root}/ledger.db"\nmirrors = "{root}/mirrors"\n'
            f'forge = {{ plugin = "autopilot.plugins.forge_github:GitHubForge", token_file = "{root}/tok" }}\n'
            'isolation = { plugin = "tests.isolation_local:LocalIsolation" }\n'
            f'notifier = {{ plugin = "autopilot.plugins.notify_log:LogNotifier", path = "{root}/notices.log" }}\n'
            '[team]\nwriter = "claude"\nreviewers = ["codex"]\n'
            '[agents.claude]\nfamily = "anthropic"\nwrite = ["claude"]\nread_only = ["claude"]\n'
            'output = "json"\nfinal_text = "r"\n'
            '[agents.codex]\nfamily = "openai"\nwrite = ["codex"]\nread_only = ["codex"]\n'
            'output = "json"\nfinal_text = "r"\n'
            '[repos."o/r".options]\nintake.assignee = "me"\n' + extra,
            encoding="utf-8",
        )
        return host

    def test_step1_cli_and_config_reject_every_invalid_usage_without_tracebacks(self) -> None:
        # 1. Empty config check fails cleanly at step 1
        code, _, err = self.run_cli("config", "check")
        self.assertEqual(code, 1)
        self.assertIn("requires --config/--host and/or --policy", err)
        self.assertNotIn("Traceback", err)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good = self._valid_host(root)
            # --config and --host are interchangeable everywhere
            self.assertEqual(self.run_cli("config", "check", "--config", str(good))[0], 0)
            self.assertEqual(self.run_cli("config", "check", "--host", str(good))[0], 0)
            self.assertEqual(self.run_cli("ticket", "list", "--host", str(good))[0], 0)

            # approve ask accepts --config/--host either before OR after the leaf action!
            code1, _, err1 = self.run_cli("approve", "ask", "--host", str(good), "checklist", "o/r")
            code2, _, err2 = self.run_cli("approve", "ask", "checklist", "--config", str(good), "o/r")
            self.assertEqual((code1, code2), (1, 1))
            self.assertIn("no checklist change", err1)
            self.assertIn("no checklist change", err2)

            # memory dream --repo typo fails at step 1 and creates ZERO mirror dirs on disk!
            code_m, _, err_m = self.run_cli("memory", "dream", "--config", str(good), "--repo", "o/typo")
            self.assertEqual(code_m, 1)
            self.assertIn("unknown repository 'o/typo'", err_m)
            self.assertFalse((root / "mirrors").exists())

            # Every config typo / bad regex / bad owner command / same-family reviewer fails config check at step 1!
            bad_cases = [
                ('[gate.report]\nhour = 25\n', "gate.report.hour"),
                ('[overrides.risk.hihg]\n"review.max_rounds" = 3\n', "unknown risk class 'hihg'"),
                ('[repos."not_a_slug".options]\n"intake.assignee" = "me"\n', "must be 'owner/name'"),
                ('[options]\n"intake.prerequisite_patterns" = ["("]\n', "invalid regular expression"),
                ('[repos."o/r".acceptance]\ncommand = "BAD_UPPER"\n', "invalid owner command name"),
            ]
            for snippet, expected_msg in bad_cases:
                bad_file = self._valid_host(root, snippet)
                c, _, e = self.run_cli("config", "check", "--config", str(bad_file))
                self.assertEqual(c, 1, snippet)
                self.assertIn(expected_msg, e)
                self.assertNotIn("Traceback", e)

            # Same-family writer + reviewer with allow_same_family_on_quota = false fails at step 1!
            same_fam = root / "same_fam.toml"
            same_fam.write_text(good.read_text().replace('reviewers = ["codex"]', 'reviewers = ["claude"]'))
            # Restore good first, write same_fam cleanly
            good = self._valid_host(root)
            same_fam.write_text(good.read_text().replace('reviewers = ["codex"]', 'reviewers = ["claude"]'))
            c_sf, _, e_sf = self.run_cli("config", "check", "--config", str(same_fam))
            self.assertEqual(c_sf, 1)
            self.assertIn("zero independent review families", e_sf)

    def test_code_hygiene_ast_guard_catches_assert_type_ignore_and_test_imports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "autopilot"
            pkg.mkdir()
            (pkg / "bad.py").write_text(
                "from tests.fakes import FakeForge\nx = 1  # type: ignore[assignment]\nassert x == 1\n",
                encoding="utf-8",
            )
            errs = check_code_hygiene.check_tree(pkg)
            self.assertEqual(len(errs), 3)


class AdversarialStressTest(unittest.TestCase):
    def test_concurrent_sqlite_rollback_cache_readonly_facts_surrogates_and_log_notifier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ledger = Ledger(root / "ledger.db")
            self.addCleanup(ledger.close)
            ledger.create_ticket("o/r#1", "o/r")

            # Surrogateescape path must serialize without crashing SQLite UTF-8 binding.
            surrogate_path = b"src/weird_\xff_name.py".decode("utf-8", "surrogateescape")
            ledger.record(EventKind.FACT, "o/r#1", {"bad_path": surrogate_path, "n": 0})
            ro = Ledger.open_readonly(root / "ledger.db")
            self.addCleanup(ro.close)
            self.assertIn("\\udcff", str(ro.facts("o/r#1")["bad_path"]))

            # Rolled-back _tx() after reading uncommitted FACT must NOT poison _facts_cache!
            with self.assertRaises(RuntimeError), ledger._tx():
                ledger._append(EventKind.FACT, "o/r#1", {"poison": "leaked"})
                self.assertEqual(ledger.facts("o/r#1").get("poison"), "leaked")
                raise RuntimeError("abort tx")
            self.assertIsNone(ledger.facts("o/r#1").get("poison"))

            # Multi-thread stress across Ledger + LogNotifier
            notifier = LogNotifier(root / "notices.log")
            barrier = threading.Barrier(8)

            def worker(idx: int) -> None:
                barrier.wait()
                for step in range(15):
                    ledger.record(EventKind.FACT, "o/r#1", {f"k_{idx}": step})
                    _ = ledger.facts("o/r#1")
                    notifier.notify(Notice(f"shared-{step % 5}", "title", f"from-{idx}", True))

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                for fut in [pool.submit(worker, i) for i in range(8)]:
                    fut.result(timeout=20)

            final_facts = ledger.facts("o/r#1")
            for i in range(8):
                self.assertEqual(final_facts[f"k_{i}"], 14)
            lines = (root / "notices.log").read_text(encoding="utf-8").splitlines()
            keys = [json.loads(ln)["key"] for ln in lines]
            self.assertEqual(sorted(keys), [f"shared-{s}" for s in range(5)])

    def test_extreme_inputs_nul_bytes_truncated_jsonl_with_trailer_and_cli_hold_vs_reap(self) -> None:
        # 1. NUL byte in OwnerRunner raises OwnerRunError cleanly
        runner = OwnerRunner(("true",))
        from autopilot.kernel.interfaces import OwnerRunError

        with self.assertRaises(OwnerRunError):
            runner.start("cmd\x00evil", "abcd1234")

        # 2. Truncated JSONL line followed by non-JSON trailer must NOT return COMPLETED!
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli = root / "trunccli"
            cli.write_text(
                "#!/bin/sh\n"
                'printf \'%s\\n\' \'{"type":"say","text":"partial"}\'\n'
                'printf \'%s\\n\' \'{"type":"say","text":"cut_off_mid_json\'\n'
                "printf '%s\\n' 'Connection closed by remote host'\n"
                "exit 0\n",
                encoding="utf-8",
            )
            cli.chmod(0o755)
            import os

            old_path = os.environ["PATH"]
            os.environ["PATH"] = f"{root}:{old_path}"
            self.addCleanup(os.environ.__setitem__, "PATH", old_path)
            spec = spec_from_mapping(
                "t",
                {
                    "family": "openai",
                    "write": ["trunccli"],
                    "read_only": ["trunccli"],
                    "output": "jsonl",
                    "final_text": {"path": "text"},
                },
            )
            rooms = LocalIsolation()
            room = rooms.open(Role.WORK)
            self.addCleanup(room.close)
            (room.home / "repo").mkdir()
            res = CliAgent(spec).run(room, TaskPackage("t1", "go"), Budget(10))
            self.assertIs(res.end_reason, EndReason.CRASHED)
            self.assertIn("truncated JSONL", res.detail)

            # 3. CLI ticket hold sets held_by_cli so Workers.reap() after lock release records 'held', zero crashes!
            ledger = Ledger(root / "w.db")
            self.addCleanup(ledger.close)
            ledger.create_ticket("o/r#5", "o/r")
            crashes: list[str] = []
            workers = Workers(
                ledger=ledger,
                command=lambda _t: ["python3", "-c", "import time; time.sleep(30)"],
                clock=lambda: 100.0,
                deadline_seconds=3600,
                on_too_many=lambda t, w: crashes.append(f"{t}:{w}"),
                clean_rooms=lambda: None,
            )
            self.assertTrue(workers.start("o/r#5"))
            ledger.record(EventKind.FACT, "o/r#5", {"held_by_cli": True})
            proc = workers._live["o/r#5"].proc
            proc.terminate()
            proc.wait(timeout=5)
            reaped = workers.reap()
            self.assertEqual(reaped, [("o/r#5", "held")])
            self.assertEqual(crashes, [])
            self.assertIsNone(ledger.facts("o/r#5").get(WORKER_CRASH))

    def test_network_jitter_graphql_200_errors_thread_pagination_etag_invalidation_and_502_reconcile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tok = root / "token"
            tok.write_text("ghp_testtoken1234567890", encoding="utf-8")

            calls: list[tuple[str, str, dict[str, str]]] = []
            comments_state = [{"body": "c1"}]
            gql_mode = ["error"]

            def transport(method: str, url: str, headers: dict[str, str], data: bytes | None) -> Response:
                path = url.removeprefix("https://api.github.com")
                calls.append((method, path, dict(headers)))
                if path == "/graphql":
                    if gql_mode[0] == "error":
                        return Response(200, {"errors": [{"message": "upstream timeout"}]}, {})
                    req = json.loads((data or b"{}").decode())
                    after = req["variables"].get("after")
                    if after is None:
                        nodes = [
                            {
                                "id": f"T{i}",
                                "isResolved": False,
                                "path": "a.py",
                                "line": i,
                                "comments": {
                                    "nodes": [
                                        {
                                            "databaseId": i,
                                            "body": f"fix {i}",
                                            "author": {"__typename": "Bot", "login": "github-actions[bot]"},
                                        }
                                    ]
                                },
                            }
                            for i in range(50)
                        ]
                        return Response(
                            200,
                            {
                                "data": {
                                    "repository": {
                                        "pullRequest": {
                                            "reviewThreads": {
                                                "pageInfo": {"hasNextPage": True, "endCursor": "CUR1"},
                                                "nodes": nodes,
                                            }
                                        }
                                    }
                                }
                            },
                            {},
                        )
                    node51 = [
                        {
                            "id": "T50",
                            "isResolved": False,
                            "path": "b.py",
                            "line": 50,
                            "comments": {
                                "nodes": [
                                    {
                                        "databaseId": 50,
                                        "body": "fix 50",
                                        "author": {"__typename": "Bot", "login": "github-actions[bot]"},
                                    }
                                ]
                            },
                        }
                    ]
                    return Response(
                        200,
                        {
                            "data": {
                                "repository": {
                                    "pullRequest": {
                                        "reviewThreads": {
                                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                                            "nodes": node51,
                                        }
                                    }
                                }
                            }
                        },
                        {},
                    )
                if method == "GET" and path.startswith("/repos/o/r/issues/1/comments"):
                    if headers.get("If-None-Match") == '"v1"':
                        return Response(304, None, {"ETag": '"v1"'})
                    return Response(200, list(comments_state), {"ETag": '"v1"'})
                if method == "POST" and path == "/repos/o/r/issues/1/comments":
                    body = json.loads((data or b"{}").decode())["body"]
                    comments_state.append({"body": body})
                    return Response(201, {"id": 2, "body": body}, {})
                return Response(404, {"message": "not found"}, {})

            forge = GitHubForge(tok, lambda _r: root / "m.git", transport=transport)  # type: ignore[arg-type]
            # 1. GraphQL HTTP 200 with {"errors": ...} MUST raise ForgeTemporaryError, never return []!
            with self.assertRaises(ForgeTemporaryError):
                forge.unresolved_review_threads("o/r", 1)

            # 2. GraphQL pagination returns all 51 unresolved threads across pages!
            gql_mode[0] = "paged"
            threads = forge.unresolved_review_threads("o/r", 1)
            self.assertEqual(len(threads), 51)
            self.assertEqual(threads[-1]["id"], "T50")

            # 3. ETag cache serves 304 deep-copied, and POST write invalidates repo ETag cache so new comment is read!
            self.assertEqual(forge.comments("o/r", 1), ("c1",))
            self.assertEqual(forge.comments("o/r", 1), ("c1",))  # hits 304
            forge.comment("o/r", 1, "c2")
            self.assertEqual(forge.comments("o/r", 1), ("c1", "c2"))

            # 4. Partial-write 502 drop during Broker.comment reconciles without duplicating comment!
            ledger = Ledger(root / "b.db")
            self.addCleanup(ledger.close)
            ledger.create_ticket("o/r#1", "o/r")
            fake_forge = FakeForge()
            broker = Broker(fake_forge, ledger)
            fake_forge.fail_next(after_effect=True)
            with self.assertRaises(OutcomeUnknown):
                broker.comment("o/r", 1, "hello world", ticket_id="o/r#1", generation=1)
            self.assertEqual(len(fake_forge.notes[("o/r", 1)]), 1)
            settled = broker.reconcile()
            self.assertEqual(list(settled.values()), [IntentStatus.DONE])
            self.assertEqual(len(fake_forge.notes[("o/r", 1)]), 1)


if __name__ == "__main__":
    unittest.main()
