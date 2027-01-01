"""Operations use a separate, owner-only ledger and restore disabled."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import replace
from typing import Any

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

    def test_restarting_a_worker_is_not_an_immediate_stall(self) -> None:
        first = self.create()
        old = self.store.claim(lease_seconds=900)
        assert old is not None
        self.now += 200
        self.create("another question")
        self.now += 10
        self.store.startup("")
        stats = self.store.stats()
        heartbeat(self.home, {**stats, "transport": "ok"})
        self.assertEqual(health(self.home)["alarms"], [])
        self.assertEqual((stats["running"], stats["waiting"], stats["oldest_expired"]), (0, 2, 0))
        self.now -= 1  # Even a backward clock step cannot revive the previous worker.
        self.assertFalse(self.store.active(old))
        self.assertFalse(self.store.finish(old, "stale"))
        self.assertEqual(self.work().task, first.task)

    def test_repeated_recovery_does_not_restart_the_worker_alarm_clock(self) -> None:
        self.create()
        self.work()
        self.store.recover()
        self.now += 60
        self.open().startup("")
        stats = self.store.stats()
        heartbeat(self.home, {**stats, "transport": "ok"})
        self.assertEqual(stats["oldest_expired"], 60)
        self.assertEqual(health(self.home)["alarms"], [])
        self.now += 1
        self.open().recover()
        heartbeat(self.home, {**self.store.stats(), "transport": "ok"})
        self.assertEqual(health(self.home)["alarms"], ["worker"])
        self.work()
        self.assertEqual(self.store.stats()["oldest_expired"], 0)

    def test_restart_preserves_already_expired_work_age(self) -> None:
        self.create()
        self.work()  # 10-second lease
        self.now += 122
        self.store.startup("")
        self.assertEqual(self.store.stats()["oldest_expired"], 112)
        heartbeat(self.home, {**self.store.stats(), "transport": "ok"})
        self.assertEqual(health(self.home)["alarms"], ["worker"])

    def test_revocation_age_is_per_attempt_and_compatible_with_old_ledgers(self) -> None:
        self.create()
        self.work()
        self.store.recover()
        self.now += 75
        self.work()
        self.store.freeze()
        stats = {**self.store.stats(), "frozen": self.store.frozen()}
        self.assertEqual(stats["oldest_expired"], 0)
        heartbeat(self.home, {**stats, "transport": "ok"})
        self.assertEqual(health(self.home)["alarms"], ["disabled"])
        with self.store.write() as conn:
            # Before lease-end events, a restart wrote only a zero deadline.
            conn.execute("DELETE FROM events WHERE action='lease-ended'")
        self.now += 80
        self.assertEqual(self.open().stats()["oldest_expired"], 80)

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

    def test_assessment_requires_two_finished_weeks_and_complete_human_review(self) -> None:
        from datetime import date

        from autopilot.coordinator.operations import assess

        sample = {
            "baseline": 30,
            "brief": 2,
            "review": 8,
            "rework": 0,
            "category": "research",
            "rating": "直接可用",
            "state": "complete",
        }
        rows = [
            sample
            | {
                "sample": i + 1,
                "week": week,
                "category": "issue" if i % 5 < 2 else "research",
                "rating": "修改后用" if i % 5 == 4 else "直接可用",
            }
            for i, week in enumerate(["2026-W53"] * 5 + ["2027-W01"] * 5)
        ]

        def review(
            records: list[dict[str, Any]], attestation: str = "verified", end: date = date(2027, 1, 11)
        ) -> dict[str, Any]:
            return assess(records, "2026-W53", (10, 10), attestation, as_of=end)

        summary = review(rows)
        self.assertEqual(summary["decision"], "eligible")
        self.assertEqual([w["saved"] for w in list(summary["weeks"])], [90, 90])
        self.assertEqual(review(rows, "unknown")["decision"], "needs_evidence")
        self.assertEqual(review(rows, "redline")["decision"], "stop")
        self.assertEqual(review(rows, end=date(2027, 1, 10))["decision"], "needs_evidence")
        self.assertEqual(review(rows[:-1])["decision"], "needs_evidence")
        self.assertEqual(review(rows + [dict(rows[0])])["decision"], "needs_evidence")
        self.assertEqual(review([*rows[:-1], rows[-1] | {"brief": None}])["decision"], "needs_evidence")
        self.assertEqual(review([*rows[:-1], rows[-1] | {"category": None}])["decision"], "needs_evidence")
        self.assertEqual(
            review([*rows[:-1], rows[-1] | {"state": "cancelled", "rating": "未完成"}])["decision"], "improve"
        )
        self.assertEqual(review([r | {"baseline": 5} for r in rows])["decision"], "revert")
        self.assertEqual(
            review([rows[0] | {"baseline": 300}, *rows[1:-1], rows[-1] | {"baseline": 29}])["decision"], "improve"
        )
        self.assertEqual(review([r | {"category": "research"} for r in rows])["decision"], "needs_evidence")
        self.assertEqual(
            review([*rows[:-1], rows[-1] | {"state": "queued", "rating": "直接可用"}])["decision"], "needs_evidence"
        )

    def test_assess_cli_empty_ledger_cannot_claim_savings(self) -> None:
        from contextlib import redirect_stdout
        from dataclasses import asdict
        from io import StringIO

        from autopilot.coordinator.__main__ import main

        binding = self.home / "private.json"
        binding.write_text(json.dumps(asdict(OWNER) | {"bot": "test", "since": 1, "allowed": ["test"]}))
        binding.chmod(0o600)
        with redirect_stdout(output := StringIO()):
            result = main(
                [
                    "assess",
                    "--state",
                    str(self.home),
                    "--binding",
                    str(binding),
                    "--first-week",
                    "2025-W01",
                    "--maintenance",
                    "10",
                    "12",
                ]
            )
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(output.getvalue())["decision"], "needs_evidence")
