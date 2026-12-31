"""Crash recovery, stop and deduplication at real SQLite boundaries."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Any

from autopilot.coordinator.store import Address, Envelope, Receipt, Store, Work

OWNER = Address("tenant", "application", "person", "conversation")


class StoreCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.now = 100.0
        self.counter = 0
        self.store = self.open()

    def open(self) -> Store:
        return Store(self.home, OWNER, clock=lambda: self.now)

    def message(self, text: str, **values: Any) -> Envelope:
        self.counter += 1
        return replace(Envelope(OWNER, f"message{self.counter}", self.counter * 1000, text), **values)

    def create(self, text: str = "请查一查为什么暂停会修改标签") -> Receipt:
        return self.store.accept(self.message(text))

    def work(self) -> Work:
        job = self.store.claim(lease_seconds=10)
        if job is None:
            self.fail("expected a claim")
        return job

    def drain(self) -> list[str]:
        delivered: list[str] = []
        while item := self.store.release():
            delivered.append(item.body)
            self.store.ack(item.op, "remote-" + item.op)
        return delivered


class StoreSafety(StoreCase):
    def test_rollback_before_receipt_and_resubmission(self) -> None:
        evt = self.message("first")
        with sqlite3.connect(self.store.path) as conn:
            conn.execute("CREATE TRIGGER fail BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT,'disk full'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.accept(evt)
        self.assertEqual(self.store.recent(), [])
        with sqlite3.connect(self.store.path) as conn:
            conn.execute("DROP TRIGGER fail")
        receipt = self.open().accept(evt)
        self.assertFalse(receipt.duplicate)
        self.assertEqual(len(self.store.recent()), 1)
        self.assertIn(receipt.task, self.drain()[0])
        self.assertEqual(self.store.path.stat().st_mode & 0o077, 0)

    def test_dedup_concurrent_independent_connections_and_same_text(self) -> None:
        evt = self.message("two sources")
        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(lambda _: self.open().accept(evt), range(8)))
        self.assertEqual(len({r.task for r in results}), 1)
        self.assertEqual(sum(not r.duplicate for r in results), 1)
        self.assertEqual(len(self.drain()), 1)
        self.assertNotEqual(self.create(evt.text).task, results[0].task)

    def test_other_identities_never_get_a_receipt(self) -> None:
        for field in ("tenant", "app", "owner", "chat"):
            bad = replace(OWNER, **{field: "other"})
            with self.assertRaises(PermissionError):
                self.store.accept(self.message("hello", address=bad))
            with self.assertRaises(PermissionError):
                Store(self.home, bad)
        for opts in ({"kind": "group"}, {"sender_type": "app"}):
            with self.assertRaises(PermissionError):
                self.store.accept(self.message("hello", **opts))
        self.assertEqual(self.store.recent(), [])
        self.assertIsNone(self.store.release())

    def test_revise_between_finish_and_send_then_restart(self) -> None:
        receipt = self.create()
        self.drain()
        old = self.work()
        self.assertTrue(self.store.finish(old, "first draft"))
        change = self.message(f"{receipt.task} 改成只给三条风险，别动工单")
        revised = self.store.accept(change)
        self.assertEqual(revised.rev, 2)
        self.store = self.open()
        self.assertTrue(self.store.accept(change).duplicate)
        self.assertFalse(self.store.finish(old, "late old draft"))
        new = self.work()
        self.assertIn("三条风险", new.instruction)
        self.assertEqual(old.task, new.task)
        self.assertTrue(self.store.finish(new, "second draft"))
        self.assertEqual(self.store.get(new.task).result, "second draft")
        results = self.drain()
        self.assertFalse(any("first draft" in r for r in results))
        self.assertEqual(sum("second draft" in r for r in results), 1)

    def test_cancel_resists_delayed_resume_and_stale_result(self) -> None:
        ticket = self.create()
        worker = self.work()
        pause = self.message(f"暂停 {ticket.task}")
        resume = self.message(f"继续 {ticket.task}")
        cancel = self.message(f"取消 {ticket.task}")
        self.store.accept(pause)
        self.store.accept(cancel)
        self.store.accept(resume)
        self.create(f"继续 {ticket.task}")
        self.assertEqual(self.store.get(ticket.task).state, "cancelled")
        self.assertFalse(self.store.finish(worker, "should not surface"))
        self.assertIsNone(self.store.claim())
        self.assertIsNone(self.open().get(ticket.task).result)

    def test_one_valid_lease_and_fencing_after_expiry(self) -> None:
        self.create()
        with ThreadPoolExecutor(3) as pool:
            claims = [w for w in pool.map(lambda _: self.open().claim(lease_seconds=8), range(3)) if w]
        self.assertEqual(len(claims), 1)
        first = claims[0]
        self.now += 9
        self.assertFalse(self.store.active(first))
        newer = self.work()
        self.assertFalse(self.store.finish(first, "stale"))
        self.assertTrue(self.store.finish(newer, "verified"))
        self.assertEqual(self.store.get(first.task).result, "verified")

    def test_waiting_frees_slot_ambiguous_stop_freezes_candidates(self) -> None:
        one = self.create()
        first = self.work()
        self.store.wait(first, "材料未读")
        two, three = self.create(), self.create()
        second = self.work()
        self.assertEqual(second.task, two.task)
        self.create("停")
        for task in (two.task, three.task):
            self.assertEqual(self.store.get(task).state, "paused")
        self.assertIsNone(self.store.claim())
        self.assertFalse(self.store.finish(second, "old"))
        self.create(f"继续 {three.task}")
        self.assertEqual(self.work().task, three.task)
        self.assertEqual(self.store.get(one.task).state, "needs_input")

    def test_lost_receipt_no_blind_resend_after_restart(self) -> None:
        self.create()
        self.drain()
        job = self.work()
        self.store.finish(job, "durable")
        out = self.store.release()
        if not out:
            self.fail("expected an outgoing result")
        reopened = self.open()
        reopened.recover()
        self.assertIsNone(reopened.release())
        self.assertEqual(reopened.delivery(out.op), "unknown")
        self.assertEqual(reopened.get(job.task).result, "durable")
        reopened.ack(out.op, "found-original")
        self.assertEqual(reopened.delivery(out.op), "sent")
        self.assertIsNone(reopened.release())

    def test_definite_failure_retries_same_op_only_once(self) -> None:
        self.create()
        out = self.store.release()
        if not out:
            self.fail()
        self.store.failed(out.op, uncertain=False)
        retry = self.store.release()
        self.assertEqual(out, retry)
        self.store.failed(out.op, uncertain=False)
        self.assertIsNone(self.store.release())
        self.assertEqual(self.store.delivery(out.op), "failed")

    def test_cross_revision_worker_cannot_charge_budget_or_publish(self) -> None:
        t = self.create()
        old = self.work()
        self.create(f"{t.task} 改为保留建议")
        self.assertFalse(self.store.reserve(old, 5))
        new = self.work()
        self.assertTrue(self.store.reserve(new, 1))
        self.assertFalse(self.store.reserve(new, 1))
        self.assertFalse(self.store.progress(old, "wrong"))
        self.assertTrue(self.store.progress(new, "precheck"))
        self.assertEqual(sum("precheck" in s for s in self.drain()), 1)


class StoreControls(StoreCase):
    def test_implicit_change_after_finish_suppresses_the_unsent_result(self) -> None:
        t = self.create()
        self.drain()
        self.store.finish(self.work(), "do not release")
        revised = self.create("改成只给三条风险，别动工单")
        self.assertEqual(revised.task, t.task)
        self.assertEqual(revised.rev, 2)
        self.assertNotIn("do not release", str(self.drain()))

    def test_ambiguous_pause_includes_completed_but_pending(self) -> None:
        t = self.create()
        self.drain()
        self.store.finish(self.work(), "earlier")
        other = self.create("新任务")
        self.create("停")
        self.assertEqual(self.store.get(t.task).state, "paused")
        self.assertEqual(self.store.get(other.task).state, "paused")
        self.assertNotIn("earlier", str(self.drain()))

    def test_late_ambiguous_resume_cannot_unpause_or_stop_newer_work(self) -> None:
        first = self.create()
        old = self.message("继续")
        second = self.create()
        self.store.accept(old)
        self.assertEqual(self.store.get(second.task).state, "queued")
        self.assertNotEqual(self.store.get(first.task).state, "running")

    def test_only_owner_commands_at_boundary_change_a_task(self) -> None:
        t = self.create()
        m = self.create("https://example.org/" + t.task + "/暂停")
        self.assertNotEqual(m.task, t.task)
        n = self.create("这篇文章里说 S-000001 能暂停。请分析")
        self.assertNotEqual(n.task, t.task)
        self.assertEqual(self.store.get(t.task).rev, 1)

    def test_frozen_db_accepts_no_new_input_and_cannot_claim(self) -> None:
        self.create()
        self.store.freeze()
        with self.assertRaises(PermissionError):
            self.create("should not be saved")
        self.assertIsNone(self.store.claim())
        self.assertIsNone(self.store.release())

    def test_content_digest_and_approved_parent_checked_before_sending(self) -> None:
        self.create()
        self.drain()
        self.store.finish(self.work(), "verified")
        with self.store.write() as db:
            db.execute("UPDATE tasks SET result='corruption'")
        self.assertIsNone(self.store.release())
        self.assertTrue(self.store.frozen())

    def test_reply_to_receipt_and_multi_part_read_never_recompute(self) -> None:
        task = self.create()
        item = self.store.release()
        if not item:
            self.fail()
        self.store.ack(item.op, "bot-message")
        self.store.accept(self.message("补充第二个要求", reply_to="bot-message"))
        work = self.work()
        self.assertEqual(work.rev, 2)
        self.store.finish(work, "你" * 5200)
        self.drain()
        self.create(task.task + " 全文")
        chunks = self.drain()
        self.assertEqual(len(chunks), 3)
        self.assertIn("1/3", chunks[0])
        self.assertEqual(sum(s.count("你") for s in chunks), 5200)
        self.assertIsNone(self.store.claim())

    def test_unknown_target_never_changes_task_and_policy_change_requires_intervention(self) -> None:
        t = self.create()
        with self.assertRaises(ValueError):
            self.store.accept(self.message("暂停", reply_to="whatever"))
        work = self.store.claim(profile="a", lease_seconds=3)
        self.assertIsNotNone(work)
        self.now += 5
        self.assertIsNone(self.store.claim(profile="b"))
        self.assertEqual(self.store.get(t.task).state, "paused")
        self.create(t.task + " 继续")
        later = self.store.claim(profile="b")
        self.assertIsNotNone(later)

    def test_crash_after_two_attempts_leaves_visible_reason(self) -> None:
        t = self.create()
        self.drain()
        self.work()
        self.now += 11
        self.work()
        self.now += 11
        self.assertIsNone(self.store.claim())
        self.assertEqual(self.store.get(t.task).state, "failed")
        self.assertIn("两次", str(self.drain()))

    def test_recent_query_with_multiple_tasks_lists_statuses(self) -> None:
        t = self.create()
        s = self.create()
        self.drain()
        self.create("最近任务")
        report = self.drain()[0]
        self.assertIn(t.task, report)
        self.assertIn(s.task, report)
        self.assertEqual(len(self.store.recent()), 2)

    def test_recovered_running_ticket_is_claimable_by_cold_scheduler(self) -> None:
        self.create()
        old = self.work()
        self.store.startup("")
        self.assertEqual(self.store.stats()["waiting"], 1)
        self.assertEqual(self.store.stats()["running"], 0)
        self.assertFalse(self.store.active(old))
        self.assertEqual(self.work().generation, old.generation + 1)
