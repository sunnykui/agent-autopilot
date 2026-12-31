"""End-to-end safety checks with isolated side effects."""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import Any
from unittest.mock import Mock

from autopilot.coordinator.isolation import Gateway, LaunchDenied, ModelSettings
from autopilot.coordinator.service import Engine, RunPolicy
from autopilot.coordinator.sources import Reader, Source
from autopilot.kernel.interfaces import Usage
from tests.test_coordinator_sources import ISSUE, PROJECT, REPO, X, issue_reader
from tests.test_coordinator_store import StoreCase
from tests.test_coordinator_verify import QUOTE, TEXT, draft, issue_draft


class Workflow(StoreCase):
    def setUp(self) -> None:
        super().setUp()
        self.p = RunPolicy(Gateway((X, ISSUE), (PROJECT,), ("x.com",), True), ModelSettings("example", 4, 60))
        self.fetch = Mock(return_value=[Source(X, "full", TEXT)])
        self.generate = Mock(return_value=(draft(), Usage(True, total_tokens=16)))
        self.engine = Engine(self.store, self.p, self.fetch, self.generate)

    def test_real_ingest_to_status_fulltext_and_redacted_usage(self) -> None:
        t = self.create("阅读器 " + X)
        self.assertTrue(self.engine.run_once())
        self.assertFalse(self.engine.run_once())
        result = self.store.get(t.task)
        self.assertEqual(result.state, "complete")
        self.assertIn(QUOTE, str(result.result))
        seen = self.drain()
        self.assertEqual(len(seen), 3)
        self.assertIn("预检", seen[1])
        self.assertLessEqual(len(seen[2].splitlines()), 5)
        self.create(t.task + " 全文")
        self.assertIn(QUOTE, str(self.drain()))
        self.assertEqual(self.store.stats()["tokens"], 16)
        self.assertEqual(self.generate.call_count, 1)

    def test_all_unreadable_then_supplement_under_original_id(self) -> None:
        self.fetch.return_value = [Source(X, "restricted")]
        t = self.create(X)
        self.engine.run_once()
        self.assertEqual(self.store.get(t.task).state, "needs_input")
        self.assertFalse(self.generate.called)
        self.generate.return_value = (
            draft(evidence=[{"item": 2, "quote": QUOTE, "interpretation": "依据本人补文给出建议。"}]),
            Usage(False),
        )
        r = self.create(f"{t.task} 补充 {TEXT}")
        self.assertEqual(t.task, r.task)
        self.engine.run_once()
        result = self.store.get(t.task)
        self.assertEqual(result.state, "partial")
        self.assertIn("本人补文", str(result.result))
        self.assertIn("受限", str(result.result))

    def test_old_result_is_not_delivered_after_new_request_and_restart(self) -> None:
        t = self.create(X)
        self.engine.run_once()
        self.create("改成只回三条风险，别动工单")
        self.store = self.open()
        self.store.recover()
        risks = ["已经在途的回复无法保证撤回。", "回执丢失时重试可能会重复。", "刚断电时可能尚未保存成功。"]
        self.generate.return_value = (draft(risks=risks), Usage(True))
        Engine(self.store, self.p, self.fetch, self.generate).run_once()
        out = self.drain()
        self.assertFalse(any(" v1" in s for s in out))
        self.assertIn("3. " + risks[2], out[-1])
        self.assertEqual(self.store.get(t.task).rev, 2)

    def test_issue_read_only_cancellation_and_checked_output(self) -> None:
        self.fetch.return_value = Reader(issue_reader, ()).issue(ISSUE, REPO)
        self.generate.return_value = (issue_draft(), Usage(True))
        t = self.create(ISSUE)
        self.engine.run_once()
        self.assertIn("#L4", str(self.store.get(t.task).result))
        self.create("取消 " + t.task)
        self.assertIn("独立工程任务不受影响", str(self.drain()))
        self.assertEqual(self.store.get(t.task).state, "cancelled")
        self.assertEqual(self.fetch.call_count, 1)
        self.assertEqual(self.generate.call_count, 1)
        self.assertNotIn("change", self.fetch.call_args.args[0])

    def test_change_during_fetch_prevents_model_release(self) -> None:
        t = self.create(X)

        def change(*args: object) -> list[Source]:
            self.create(t.task + " 暂停")
            return [Source(X, "full", TEXT)]

        self.fetch.side_effect = change
        self.engine.run_once()
        self.assertFalse(self.generate.called)
        self.assertEqual(self.store.get(t.task).state, "paused")

    def test_zero_model_or_budget_no_account_switch(self) -> None:
        t = self.create(X)
        Engine(self.store, RunPolicy(self.p.gateway, None), self.fetch, self.generate).run_once()
        self.assertFalse(self.generate.called)
        self.assertEqual(self.store.get(t.task).state, "resource")
        self.create("继续 " + t.task)
        self.engine.run_once()
        for _ in range(4):
            self.create(X)
            self.engine.run_once()
        self.assertEqual(self.generate.call_count, 4)
        self.assertEqual(self.store.stats()["calls"], 4)

    def test_two_unverified_proposals_then_stop_without_echoing_them(self) -> None:
        self.generate.return_value = (draft(claim="已部署并发布"), Usage(False))
        t = self.create(X)
        self.engine.run_once()
        self.assertEqual(self.generate.call_count, 2)
        self.assertEqual(self.store.get(t.task).state, "failed")
        self.assertNotIn("已部署", str(self.drain()))

    def test_untrusted_private_class_has_no_cloud_or_transport_output(self) -> None:
        t = self.create(X)
        self.fetch.return_value = [Source(X, "full", "NEVER_EXPORT_PRIVATE", kind="private")]
        self.engine.run_once()
        self.assertFalse(self.generate.called)
        self.assertNotIn("NEVER_EXPORT_PRIVATE", str(self.drain()))
        self.assertNotIn("NEVER_EXPORT_PRIVATE", json.dumps(self.store.stats()))
        self.assertNotEqual(self.store.get(t.task).state, "complete")

    def test_authorized_project_does_not_enter_fetch_payload(self) -> None:
        self.create("阅读器 " + X)
        self.engine.run_once()
        payload = self.fetch.call_args.args[0]
        self.assertNotIn(PROJECT.goal, str(payload))
        self.assertNotIn(PROJECT.principle, str(payload))
        self.assertNotIn(self.store.address.owner, str(payload))

    def test_transport_failure_is_bounded_and_safe(self) -> None:
        self.fetch.side_effect = LaunchDenied("private-sample")
        t = self.create(X)
        self.engine.run_once()
        self.engine.run_once()
        self.assertEqual(self.store.get(t.task).state, "resource")
        self.assertNotIn("private-sample", str(self.drain()))
        self.assertFalse(self.generate.called)
        self.assertLessEqual(self.fetch.call_count, 2)

    def test_invalid_ambiguous_scope_asks_once_no_external_calls(self) -> None:
        t = self.create("无法判断 " + ISSUE + " " + X)
        self.engine.run_once()
        self.assertEqual(self.store.get(t.task).state, "needs_input")
        self.assertFalse(self.generate.called or self.fetch.called)
        self.assertEqual(str(self.drain()).count("？"), 1)

    def test_policy_round_trip_and_reject_unknown_authority(self) -> None:
        value = json.loads(json.dumps(asdict(self.p)))
        self.assertEqual(RunPolicy.load(value), self.p)
        bad: dict[str, Any] = value | {"token": "not-a-token"}
        with self.assertRaises(ValueError):
            RunPolicy.load(bad)
        self.assertNotEqual(self.p.fingerprint(), RunPolicy(self.p.gateway, None).fingerprint())
