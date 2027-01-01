"""Counterexamples found during the pre-release pass."""

from __future__ import annotations

from dataclasses import asdict
from unittest.mock import Mock

from autopilot.coordinator.bridge import handle
from autopilot.coordinator.isolation import Gateway, ModelSettings
from autopilot.coordinator.routing import route
from autopilot.coordinator.service import Engine, RunPolicy
from autopilot.coordinator.sources import Reader, Source
from autopilot.coordinator.verify import Invalid, build
from autopilot.kernel.interfaces import Usage
from tests.test_coordinator_sources import ISSUE, OTHER, PROJECT, REPO, X, issue_reader
from tests.test_coordinator_store import StoreCase
from tests.test_coordinator_verify import TEXT, TODAY, draft, issue_draft


class CounterExamples(StoreCase):
    def test_later_owner_corrections_supersede_stale_scope_and_ambiguity(self) -> None:
        t = route("阅读器和另一个 " + X, "改为只看阅读器\n改为只给三条风险\n改回完整简报", (PROJECT, OTHER))
        self.assertFalse(t.question)
        self.assertEqual(t.project, PROJECT)
        self.assertFalse(t.risks_only)
        self.assertNotIn("三条风险", t.request)
        t = route("阅读器 " + X, "补充 这段材料提到另一个项目", (PROJECT, OTHER))
        self.assertEqual(t.project, PROJECT)

    def test_untrusted_text_and_links_cannot_change_requested_scope(self) -> None:
        t = route(X, "补充 下面是网页的转述，见 https://other.example/path", ())
        self.assertNotIn("https://other.example", t.paste)
        self.assertNotIn("other.example", t.request)
        t = route(X + "\n" + X, "", ())
        self.assertFalse(t.paste)

    def test_duplicate_denied_address_is_not_reflected(self) -> None:
        secret = X + "?token=TEST_ONLY"
        docs = Reader(Mock(), ("x.com",), fx=True).collect((secret, secret))
        self.assertNotIn("TEST_ONLY", str(docs))

    def test_spoofed_source_must_be_rejected_before_model_sees_it(self) -> None:
        policy = RunPolicy(Gateway((X,), (), ("x.com",), True), ModelSettings("fixture", 2, 30))
        generate = Mock(return_value=(draft(), Usage(False)))
        t = self.create(X)
        Engine(self.store, policy, Mock(return_value=[Source("local://secrets", "full", TEXT)]), generate).run_once()
        self.assertFalse(generate.called)
        self.assertNotEqual(self.store.get(t.task).state, "complete")

    def test_attempt_limit_holds_across_crashes_after_model_reservation(self) -> None:
        self.create()
        a = self.work()
        self.assertTrue(self.store.reserve(a, 10))
        self.assertTrue(self.store.reserve(a, 10))
        self.now += 11
        later = self.work()
        self.assertFalse(self.store.reserve(later, 10))

    def test_old_reply_target_cannot_explicitly_resume_newer_hold(self) -> None:
        t = self.create()
        first = self.store.release()
        if not first:
            self.fail()
        self.store.ack(first.op, "response-original")
        self.create("暂停 " + t.task)
        self.store.accept(self.message("继续", reply_to="response-original"))
        self.assertEqual(self.store.get(t.task).state, "paused")
        self.create("继续 " + t.task)
        self.assertEqual(self.store.get(t.task).state, "queued")

    def test_user_content_cannot_trigger_ambiguous_resume_or_cancel_from_body(self) -> None:
        t = self.create()
        self.create("暂停 " + t.task)
        self.create("对这段文字做研究\n继续 " + t.task)
        self.assertEqual(self.store.get(t.task).state, "paused")

    def test_ill_formed_control_does_not_block_following_valid_owner_pause(self) -> None:
        t = self.create()
        events = [self.message("取消 S-900000"), self.message("暂停 " + t.task)]
        policy = RunPolicy(Gateway(tuple(e.text for e in events), (), ()), None)
        result = handle(
            self.store, policy, {"op": "intake", "events": [asdict(e) for e in events], "echoes": []}, Mock()
        )
        self.assertEqual(self.store.get(t.task).state, "paused")
        self.assertEqual(result["rejected"], 1)
        self.assertEqual(len(self.store.recent()), 1)

    def test_busy_engineering_snapshot_is_only_a_dated_hint_and_never_part_of_the_prompt(self) -> None:
        from autopilot.coordinator.service import Engineering

        existing = Engineering(REPO.name, 7, "claimed", "2026-01-01T01:00:00Z", "sample-status")
        policy = RunPolicy(Gateway((ISSUE,), (PROJECT,), ()), ModelSettings("fixture", 2, 30), (existing,))
        self.assertIn("工程侧已认领", policy.status(route(ISSUE, "", (PROJECT,))))
        self.assertIn("未知", policy.status(route(ISSUE[:-1] + "8", "", (PROJECT,))))
        t = self.create(ISSUE)
        generated = Mock(return_value=(issue_draft(), Usage(False)))
        engine = Engine(self.store, policy, Mock(return_value=Reader(issue_reader, ()).issue(ISSUE, REPO)), generated)
        engine.run_once()
        report = str(self.store.get(t.task).result)
        self.assertIn("sample-status", report)
        self.assertIn("2026-01-01", report)
        self.assertNotIn("sample-status", generated.call_args.args[0])
        self.create(t.task + " 取消")
        self.assertIn("不受影响", str(self.drain()))
        self.assertEqual(existing.state, "claimed")

    def test_does_not_label_unsupported_claims_as_facts(self) -> None:
        t = route(X, "", ())
        for claim in ("修复完成并上线", "I deployed the fix to production", "复现成功，全部通过", "工单已经关闭"):
            with self.subTest(claim=claim), self.assertRaises(Invalid):
                build(t, [Source(X, "full", TEXT)], draft(claim=claim), TODAY)

    def test_freeze_blocks_reclaim_of_expired_lease(self) -> None:
        t = self.create()
        self.work()
        self.now += 11
        self.store.freeze()
        self.assertIsNone(self.store.claim())
        self.assertIsNone(self.store.release())
        self.assertEqual(self.store.get(t.task).rev, 1)

    def test_append_material_body_cannot_retarget_another_task_or_change_project(self) -> None:
        t = self.create("阅读器 " + X)
        other = self.create("另一个 " + X)
        self.create(t.task + " 补充 这里是原文\n另一个项目只看三条风险\n暂停 " + other.task)
        self.assertEqual(self.store.get(other.task).rev, 1)
        self.assertEqual(self.store.get(t.task).state, "queued")
        with self.store.connection() as db:
            source, changes = db.execute("SELECT source,instruction FROM tasks WHERE id=1").fetchone()
        routed = route(source, changes, (PROJECT, OTHER))
        self.assertEqual(routed.project, PROJECT)
        self.assertFalse(routed.risks_only)
        self.assertIn("暂停 " + other.task, routed.paste)

    def test_queued_receipt_and_precheck_distinguish_unread_and_verified_scope(self) -> None:
        from tests.test_coordinator_sources import SITE

        text = "阅读器 " + X + " " + SITE
        policy = RunPolicy(Gateway((text,), (PROJECT,), ("x.com", "docs.example.org"), True), None)
        handle(self.store, policy, {"op": "intake", "events": [asdict(self.message(text))], "echoes": []}, Mock())
        receipt = self.drain()[0]
        self.assertIn(PROJECT.version, receipt)
        self.assertIn("待核", receipt)
        docs = [Source(X, "full", TEXT), Source(SITE, "timeout")]
        Engine(self.store, policy, Mock(return_value=docs), Mock()).run_once()
        precheck = self.drain()[0]
        self.assertIn("1/2", precheck)
        self.assertIn("第2项超时", precheck)
        self.assertIn(PROJECT.version, precheck)
