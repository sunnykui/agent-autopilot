"""Regression tests for the 4-batch Codex gpt-6.3-astra adversarial review fixes."""

from __future__ import annotations

import dataclasses
import json
import os
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

from autopilot.gate import checklist, quota
from autopilot.gate.broker import Refused
from autopilot.gate.claims import CLAIMED, Claim, decode
from autopilot.gate.executor import PATCH_GATE, Candidate
from autopilot.gate.flow import PREREQUISITE_RECHECK_SECONDS, RepoConfig, Step
from autopilot.gate.flow_review import _disputed_finding_numbers
from autopilot.gate.mirror import Mirror
from autopilot.gate.retro import (
    GIVEN,
    LESSON,
    LESSON_DAYS,
    RETRO,
    Lesson,
    LessonSync,
    lesson_id,
    lessons_for,
    lessons_for_writer,
)
from autopilot.gate.review import Finding, Prior
from autopilot.kernel.config import ConfigError
from autopilot.kernel.interfaces import (
    AgentCapabilities,
    AgentResult,
    Budget,
    CheckState,
    ClaimRef,
    EndReason,
    ForgeTemporaryError,
    IssueView,
    Role,
    Sandbox,
    TaskPackage,
    Usage,
)
from autopilot.kernel.ledger import EventKind, Ledger, Verdict
from autopilot.kernel.options import PREREQUISITE_PATTERNS
from autopilot.kernel.states import State
from autopilot.plugins.agent_cli import CliAgent, spec_from_mapping
from autopilot.plugins.forge_github import GitHubForge, Response
from autopilot.plugins.isolation_local import LocalIsolation
from autopilot.wiring import _delivery_config
from tests import test_flow, test_gate
from tests.test_distributed_claims import TwoHosts
from tests.test_gate import POLICY
from tests.test_gate import REPO as GATE_REPO

REPO = "o/r"
TICKET = "o/r#1"
SHA = "a" * 40
SHA2 = "b" * 40


class DummyReviewer:
    def __init__(self, name: str, family: str) -> None:
        self.name = name
        self._family = family

    def capabilities(self) -> AgentCapabilities:
        return AgentCapabilities(family=self._family, read_only_mode=True)

    def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
        del sandbox, task, budget
        return AgentResult(EndReason.COMPLETED, Usage(known=False), "")


class BatchOneSafetyTest(unittest.TestCase):
    def test_dispute_cannot_withdraw_undisputed_or_security_finding(self) -> None:
        priors = [
            Prior("openai", Finding("medium", "src/a.py", "wrong return value on empty list", "correctness")),
            Prior("openai", Finding("high", "src/b.py", "SQL injection in raw query", "security")),
            Prior("openai", Finding("high", "src/c.py", "missing null check", "correctness")),
        ]
        allowed = _disputed_finding_numbers(
            priors, ["src/a.py: already handles empty list at line 12", "F2: I think raw query is fine"]
        )
        self.assertEqual(allowed, frozenset({1}))

    def test_broker_push_refuses_external_overwrite_and_unwithdrawn_fail(self) -> None:
        g = test_gate.GateCase("setUp")
        g.setUp()
        self.addCleanup(g.doCleanups)
        cand1 = g.reviewed()
        g.broker.push(GATE_REPO, "agent/t1", cand1, POLICY, generation=1)
        # External commit pushed onto agent/t1 outside the gate:
        g.forge.branches[(GATE_REPO, "agent/t1")] = SHA2
        cand2 = Candidate("t1", g.base, SHA, ("app.py",))
        g.ledger.record_evidence("t1", PATCH_GATE, SHA, Verdict.PASS)
        g.ledger.record_evidence("t1", "test_validity", SHA, Verdict.PASS)
        g.ledger.record_evidence("t1", "review", SHA, Verdict.PASS, family="fam-other")
        with self.assertRaises(Refused):
            g.broker.push(GATE_REPO, "agent/t1", cand2, POLICY, generation=1)

        # Restore branch to cand1, but add an unwithdrawn FAIL from another family on SHA:
        g.forge.branches[(GATE_REPO, "agent/t1")] = cand1.head_sha
        bad = {"severity": "high", "path": "app.py", "message": "broken", "category": "correctness"}
        g.ledger.record_evidence("t1", "review", SHA, Verdict.FAIL, family="fam-third", detail={"findings": [bad]})
        with self.assertRaises(Refused):
            g.broker.push(GATE_REPO, "agent/t1", cand2, POLICY, generation=1)

    def test_lenient_permission_unknown_does_not_poison_strict_hold_cache(self) -> None:
        calls = [0]

        def transport(method: str, url: str, headers: object, data: bytes | None) -> Response:
            del method, headers, data
            if "/collaborators/ghost/permission" in url:
                calls[0] += 1
                return Response(404, {"message": "Not Found"}, {})
            raise AssertionError(url)

        with tempfile.TemporaryDirectory() as tmp:
            tok = Path(tmp) / "tok"
            tok.write_text("tok", encoding="utf-8")
            forge = GitHubForge(tok, lambda r: Path(tmp), transport=transport, cache_ttl=300.0)
            self.assertFalse(forge._may_write(REPO, "ghost", unknown_is_no=True))
            with self.assertRaises(ForgeTemporaryError):
                forge._may_write(REPO, "ghost", unknown_is_no=False)
            self.assertEqual(calls[0], 2)

    def test_resolve_review_threads_raises_on_graphql_errors(self) -> None:
        def transport(method: str, url: str, headers: object, data: bytes | None) -> Response:
            del method, url, headers, data
            return Response(200, {"errors": [{"message": "Forbidden"}]}, {})

        with tempfile.TemporaryDirectory() as tmp:
            tok = Path(tmp) / "tok"
            tok.write_text("tok", encoding="utf-8")
            forge = GitHubForge(tok, lambda r: Path(tmp), transport=transport)
            with self.assertRaises(ForgeTemporaryError):
                forge.resolve_review_threads(REPO, ["PRRT_1"])


class DualHostWaitingResourceSplitBrainTest(TwoHosts):
    def test_foreign_claim_during_waiting_resource_halts_when_woken(self) -> None:
        self.one.ledger.create_ticket(TICKET, REPO)
        self.one.ledger.move_ticket(TICKET, State.CLAIMED, reason="claimed", slot_limit=2)
        self.one.ledger.move_ticket(TICKET, State.RUNNING, reason="started")
        self.one.ledger.record(EventKind.FACT, TICKET, {"issue": 1, "title": "t", "body": "b"})
        wake_at = f"at:{int(self.one.now[0]) + 60}"
        self.one.ledger.move_ticket(TICKET, State.WAITING_RESOURCE, reason="wait quota", wake=wake_at)
        now = int(self.one.now[0])
        other = Claim("vps2", REPO, 1, CLAIMED, now, now)
        self.forge.claims[(REPO, 1)] = ClaimRef("e" * 40, other.text())
        claim = decode(REPO, 1, self.forge.claims[(REPO, 1)])

        # Syncing while WAITING_RESOURCE notifies once, without pre-authorizing claimed_elsewhere!
        self.flow1._sync_claims()
        self.assertIsNone(self.one.ledger.facts(TICKET).get("claimed_elsewhere"))
        self.assertEqual(self.one.ledger.facts(TICKET).get("notified_foreign_claim"), claim.oid)

        # Timer expires and wakes TICKET -> _halt immediately stops it into WAITING_HUMAN before any write!
        self.one.now[0] += 120
        self.flow1._wake_due()
        self.assertIs(self.one.ledger.ticket(TICKET).state, State.RUNNING)
        self.assertEqual(self.flow1._halt(TICKET, self.flow1.repos[REPO]), Step.WAITING)
        self.assertIs(self.one.ledger.ticket(TICKET).state, State.WAITING_HUMAN)

    def test_contradictory_passed_and_failed_acceptance_summary_does_not_close_ticket(self) -> None:
        self.assertEqual(self.flow1.run_once(), [(TICKET, Step.PUBLISHED)])
        self.forge.checks[(REPO, self.one.head_of(TICKET))] = CheckState.PASSED
        self.flow1.run_once()
        self.assertIs(self.one.ledger.ticket(TICKET).state, State.MERGED)
        acceptance, owner = self.acceptance()
        notes = self.accept_round(acceptance, owner, passedIssues=[1], failedIssues={"1": "regression"})
        self.assertNotIn("accepted", notes)
        self.assertIsNot(self.one.ledger.ticket(TICKET).state, State.CLOSED)


class BatchTwoCliAndQuotaTest(unittest.TestCase):
    def test_dict_error_matches_quota_and_truncated_jsonl_is_not_completed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            agy_cli = bin_dir / "fakeagy"
            agy_cli.write_text(
                "#!/usr/bin/env python3\nimport json, sys\n"
                "sys.stderr.write('dbus-daemon[2]: [session uid=994]\\n')\n"
                "print(json.dumps({'error': {'code': 429, 'status': 'RESOURCE_EXHAUSTED'}}))\n"
                "sys.exit(1)\n",
                encoding="utf-8",
            )
            agy_cli.chmod(0o755)
            trunc_cli = bin_dir / "faketrunc"
            trunc_cli.write_text(
                "#!/usr/bin/env python3\nimport json, sys\n"
                "print(json.dumps({'type': 'turn.started'}))\n"
                'sys.stdout.write(\'{"type": "item.completed", "item": \')\n'
                "sys.exit(0)\n",
                encoding="utf-8",
            )
            trunc_cli.chmod(0o755)
            old_path = os.environ["PATH"]
            os.environ["PATH"] = f"{bin_dir}:{old_path}"
            self.addCleanup(os.environ.__setitem__, "PATH", old_path)

            rooms = LocalIsolation(logins={"l": (".l/a.json", b"{}")})
            room = rooms.open(Role.REVIEW)
            self.addCleanup(room.close)
            (room.home / "repo").mkdir()

            agy_spec = spec_from_mapping(
                "agy",
                {
                    "family": "google",
                    "login": "l",
                    "write": ["fakeagy"],
                    "read_only": ["fakeagy"],
                    "output": "json",
                    "final_text": "response",
                    "failed": "error",
                    "errors": [{"pattern": "(?i)RESOURCE_EXHAUSTED|quota", "reason": "quota"}],
                },
            )
            res = CliAgent(agy_spec).run(room, TaskPackage("t1", "hi", read_only=True), Budget(10))
            self.assertIs(res.end_reason, EndReason.QUOTA)

            trunc_spec = spec_from_mapping(
                "codex",
                {
                    "family": "openai",
                    "login": "l",
                    "write": ["faketrunc"],
                    "read_only": ["faketrunc"],
                    "output": "jsonl",
                    "final_text": {"path": "item.text", "where": {"type": "item.completed"}},
                    "errors": [],
                },
            )
            res2 = CliAgent(trunc_spec).run(room, TaskPackage("t1", "hi", read_only=True), Budget(10))
            self.assertIs(res2.end_reason, EndReason.CRASHED)
            self.assertIn("truncated JSONL", res2.detail)

    def test_quota_clock_just_past_reset_minute_does_not_sleep_24_hours(self) -> None:
        now = datetime(2026, 12, 13, 10, 10, 5, tzinfo=UTC).timestamp()
        reset = quota.reset_time("You've hit your 5-hour limit · resets 10:10am (UTC)", now)
        self.assertEqual(reset, now + quota.CUSHION_SECONDS)

    def test_bench_after_faults_one_triggers_across_two_tickets(self) -> None:
        t = test_flow.FlowTest("test_issue_to_merge")
        t.setUp()
        self.addCleanup(t.doCleanups)
        flow = t.flow(bench_after_faults=1)
        self.assertEqual(flow._agent_fault("o/r#1", t.review_agent.name, "review", "no verdict"), 0.0)
        until = flow._agent_fault("o/r#2", t.review_agent.name, "review", "no verdict")
        self.assertGreater(until, t.now[0])


class BatchThreeAndFourTest(unittest.TestCase):
    def test_prerequisite_wait_bumps_wake_without_state_transition_churn(self) -> None:
        t = test_flow.FlowTest("test_issue_to_merge")
        t.setUp()
        self.addCleanup(t.doCleanups)
        t.forge.threads[(REPO, 2)] = IssueView(2, "parent", "do first", "open")
        flow = t.flow()
        cast("dict[str, RepoConfig]", flow.repos)[REPO] = dataclasses.replace(
            flow.repos[REPO], prerequisite_patterns=PREREQUISITE_PATTERNS
        )
        t.ledger.create_ticket(TICKET, REPO)
        t.ledger.move_ticket(TICKET, State.CLAIMED, reason="claimed", slot_limit=2)
        t.ledger.record(EventKind.FACT, TICKET, {"issue": 1, "title": "child", "body": "Depends on #2"})
        flow.work(TICKET)
        self.assertIs(t.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)
        before_events = len(t.ledger.events(kind=EventKind.TICKET, ticket_id=TICKET))

        t.now[0] += PREREQUISITE_RECHECK_SECONDS + 10
        flow._wake_due()
        self.assertIs(t.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)
        self.assertEqual(len(t.ledger.events(kind=EventKind.TICKET, ticket_id=TICKET)), before_events)

    def test_pick_reviewers_deduplicates_co_writer_families(self) -> None:
        t = test_flow.FlowTest("test_issue_to_merge")
        t.setUp()
        self.addCleanup(t.doCleanups)
        flow = t.flow()
        flow.review_agents = [
            DummyReviewer("a1", "fam-a"),
            DummyReviewer("a2", "fam-a"),
            DummyReviewer("b1", "fam-b"),
            DummyReviewer("c1", "fam-c"),
        ]
        picked = flow._pick_reviewers(3, "fam-a", frozenset({"fam-b"}))
        self.assertEqual({a.capabilities().family for a in picked}, {"fam-a", "fam-b", "fam-c"})

    def test_peer_lesson_sync_keeps_age_and_ineffective_lessons_retire(self) -> None:
        clock_now = 10_000_000.0
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "l.db", clock=lambda: clock_now)
            self.addCleanup(ledger.close)

            class PeerForge:
                def lesson_refs(self, repo: str) -> dict[str, ClaimRef]:
                    old_obs = clock_now - (LESSON_DAYS + 5) * 86400
                    doc = {
                        "v": 1,
                        "host": "peer1",
                        "repo": repo,
                        "lessons": [
                            {
                                "category": "correctness",
                                "scope": "apps/legacy",
                                "text": "Expired peer lesson on old API.",
                                "source": "o/r#9",
                                "observed_at": old_obs,
                            }
                        ],
                    }
                    return {"peer1": ClaimRef("1" * 40, json.dumps(doc))}

                def put_lesson_ref(self, repo: str, host: str, text: str, *, expected: str | None = None) -> None:
                    pass

            sync = LessonSync(ledger, PeerForge(), "host2", lambda: [REPO], lambda: clock_now)
            sync.run_once(force=True)
            self.assertEqual(lessons_for(ledger, REPO, now=clock_now), [])

            bad = Lesson("correctness", "apps/web", "Bad noisy advice on web.", "o/r#10")
            deep = Lesson("correctness", "apps/web/billing", "Check cent rounding in billing.", "o/r#11")
            for item in (bad, deep):
                entry = {
                    "repo": REPO,
                    "category": item.category,
                    "scope": item.scope,
                    "text": item.text,
                    "source": item.source,
                }
                ledger.record(EventKind.FACT, None, {LESSON: entry})
            bad_id = lesson_id(bad)
            picked1 = lessons_for_writer(ledger, REPO, ["apps/web/billing/card.tsx"], limit=5, now=clock_now + 10.0)
            self.assertEqual([x.scope for x in picked1], ["apps/web/billing", "apps/web"])
            for idx, failed_same in enumerate((1, 1, 1, 0), 20):
                tid = f"o/r#{idx}"
                ledger.record(EventKind.FACT, tid, {GIVEN: [bad_id]})
                retro_doc = {"outcome": "closed", "defect_categories": {"correctness": failed_same}}
                ledger.record(EventKind.FACT, tid, {RETRO: retro_doc})
            picked2 = lessons_for_writer(ledger, REPO, ["apps/web/billing/card.tsx"], limit=5, now=clock_now + 10.0)
            self.assertEqual([x.scope for x in picked2], ["apps/web/billing"])

    def test_checklist_observe_ignores_withdrawn_findings_and_wiring_rejects_duplicate_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "c.db")
            self.addCleanup(ledger.close)
            ledger.record(
                EventKind.FACT,
                "checklist:e1",
                {
                    "entry": {
                        "id": "e1",
                        "repo": REPO,
                        "category": "correctness",
                        "scope": "src",
                        "status": "report",
                        "question": "Check null?",
                        "pattern": "",
                        "examples": ["ex"],
                        "sources": ["o/r#99"],
                    }
                },
            )
            ledger.create_ticket(TICKET, REPO)
            false_alarm = {"severity": "high", "path": "src/x.py", "message": "false alarm", "category": "correctness"}
            ledger.record_evidence(
                TICKET, "review", SHA, Verdict.FAIL, family="openai", detail={"findings": [false_alarm]}
            )
            ledger.record_evidence(TICKET, "review", SHA, Verdict.PASS, family="openai", detail={"findings": []})
            checklist.observe(ledger, TICKET, REPO, ["src/x.py"], SHA)
            hits = [
                h
                for e in ledger.events(kind=EventKind.FACT, ticket_id="checklist:e1")
                if isinstance(h := e.payload.get("hit"), dict)
            ]
            self.assertEqual(len(hits), 1)
            self.assertFalse(hits[0]["relevant"])

        with tempfile.TemporaryDirectory() as tmp_d, self.assertRaises(ConfigError):
            _delivery_config(
                REPO,
                "main",
                {
                    "builder": {
                        "plugin": "autopilot.plugins.build_archive:GitArchiveBuilder",
                        "store": f"{tmp_d}/store",
                    },
                    "driver": {
                        "plugin": "autopilot.plugins.deliver_gitops:GitOpsFileDriver",
                        "repo": f"{tmp_d}/deploy.git",
                        "targets": {"live": {"file": "live.json"}},
                    },
                    "targets": [
                        {"name": "live", "kind": "dev", "url": "https://dev.example.com"},
                        {"name": "live", "kind": "prod", "url": "https://example.com", "version_header": "x-ver"},
                    ],
                },
                lambda r: Mirror(Path(r)),
            )


if __name__ == "__main__":
    unittest.main()
