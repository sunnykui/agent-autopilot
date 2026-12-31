"""Operations use a separate, owner-only ledger and restore disabled."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import replace

from autopilot.coordinator.operations import health, restore, score, trial_export, write_minutes
from autopilot.coordinator.runtime import heartbeat
from autopilot.coordinator.store import Store
from tests.test_coordinator_store import OWNER, StoreCase


class Operations(StoreCase):
    def test_backup_integrity_and_quiet_restore(self) -> None:
        task = self.create()
        w = self.work()
        self.store.finish(w, "original source proved", summary="proof")
        before = self.store.get(task.task)
        backup = self.home / "archive.db"
        self.store.backup(backup)
        self.assertEqual(backup.stat().st_mode & 0o077, 0)
        with self.assertRaises(FileExistsError):
            self.store.backup(backup)
        restored = restore(backup, self.home / "restored", OWNER)
        self.assertTrue(restored.frozen())
        self.assertIsNone(restored.release())
        self.assertIsNone(restored.claim())
        self.assertEqual(restored.get(task.task).digest, before.digest)
        self.assertFalse(self.store.frozen())
        self.assertEqual(self.store.stats()["pending"], 2)
        with self.assertRaises(FileExistsError):
            restore(backup, self.home / "restored", OWNER)
        with self.assertRaises(PermissionError):
            restore(backup, self.home / "wrong", replace(OWNER, owner="different"))

    def test_unsafe_home_symlink_and_corrupt_restore(self) -> None:
        unsafe = self.home / "unsafe"
        unsafe.mkdir()
        unsafe.chmod(0o755)
        with self.assertRaises(PermissionError):
            Store(unsafe, OWNER)
        with self.assertRaises(PermissionError):
            self.store.backup(unsafe / "archive")
        bad = self.home / "broken.db"
        bad.write_text("not a database")
        bad.chmod(0o600)
        with self.assertRaises((ValueError, sqlite3.DatabaseError)):
            restore(bad, self.home / "bad", OWNER)
        self.assertFalse((self.home / "bad/inbox.db").exists())
        link = self.home / "shortcut"
        link.symlink_to(self.store.path)
        with self.assertRaises(PermissionError):
            restore(link, self.home / "alias", OWNER)

    def test_retention_removes_raw_text_then_artifact_without_replay(self) -> None:
        evt = self.message("SYNTHETIC_PRIVATE_INPUT")
        ticket = self.store.accept(evt)
        self.store.finish(self.work(), "SYNTHETIC_PRIVATE_ARTIFACT")
        self.drain()
        self.now += 86401
        self.store.prune()
        self.assertNotIn(b"SYNTHETIC_PRIVATE_INPUT", self.store.path.read_bytes())
        self.assertEqual(self.store.get(ticket.task).result, "SYNTHETIC_PRIVATE_ARTIFACT")
        self.now += 30 * 86400
        self.store.prune()
        self.assertIsNone(self.store.get(ticket.task).result)
        self.assertNotIn(b"SYNTHETIC_PRIVATE_ARTIFACT", self.store.path.read_bytes())
        self.assertTrue(self.store.accept(evt).duplicate)
        self.assertEqual(self.store.get(ticket.task).state, "expired")
        self.assertIsNone(self.store.release())
        self.create(ticket.task + " 全文")
        self.assertIn("已清理", str(self.drain()))
        self.assertIsNone(self.store.claim())

    def test_stale_heartbeat_and_queue_alarm(self) -> None:
        self.assertIn("missing", health(self.home)["alarms"])
        heartbeat(self.home, {"oldest_pending": 601, "transport": "unknown", "unknown": 1})
        checks = health(self.home)
        self.assertIn("outbox", checks["alarms"])
        self.assertIn("transport", checks["alarms"])
        self.assertIn("delivery", checks["alarms"])
        self.assertIn("stale", health(self.home, now=checks["at"] + 181)["alarms"])
        heartbeat(self.home, {"transport": "ok", "oldest_waiting": 0, "oldest_pending": 0})
        self.assertEqual(health(self.home)["alarms"], [])

    def test_trial_anonymity_first_rating_and_missing_times(self) -> None:
        t = self.create("PRIVATE EXAMPLE")
        w = self.work()
        self.store.begin(w, "research", "secret-project", 900)
        self.store.finish(w, "PRIVATE_BODY")
        self.drain()
        self.create(t.task + " 直接可用")
        self.create(t.task + " 修改后用")
        self.create("unresolved")
        records = trial_export(self.store)
        self.assertEqual(len(records), 2)
        text = json.dumps(records, ensure_ascii=False)
        self.assertIn("直接可用", text)
        self.assertNotIn("修改后用", text)
        for marker in ["PRIVATE", "secret-project", self.store.address.owner, t.task, "message1"]:
            self.assertNotIn(marker, text)
        self.assertIsNone(records[0]["baseline"])
        write_minutes(self.store, t.task, baseline=40, brief=5, review=3, rework=2)
        self.assertEqual(trial_export(self.store)[0]["review"], 3)
        with self.assertRaises(ValueError):
            write_minutes(self.store, t.task, baseline=30, brief=-1, review=3, rework=2)
        self.assertFalse(score(trial_export(self.store), maintenance=0)["eligible"])

    def test_net_saving_counts_spent_time_on_incomplete_work(self) -> None:
        good = {
            "category": "research",
            "rating": "直接可用",
            "baseline": 40,
            "brief": 1,
            "review": 3,
            "rework": 1,
            "state": "complete",
        }
        issue = good | {"category": "issue"}
        bad = issue | {"state": "failed", "rating": "未完成", "baseline": 60, "rework": 20}
        rows = [good, good, issue, issue, bad]
        result = score(rows, maintenance=10)
        self.assertEqual(result["saved"], 106)
        self.assertEqual(result["direct"], 0.8)
        self.assertTrue(result["eligible"])
        self.assertFalse(score(rows, maintenance=30)["eligible"])
        self.assertFalse(score([good] * 8, maintenance=0)["eligible"])
        self.assertFalse(score(rows + [bad], maintenance=0)["eligible"])
        self.assertFalse(score(rows + [bad | {"review": None}], maintenance=0)["eligible"])
