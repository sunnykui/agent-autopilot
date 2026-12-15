"""Four-layer memory and offline Dreaming consolidation tests."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from autopilot.gate.analysis import Analyst
from autopilot.gate.dream import (
    Dreamer,
    MemoryBook,
    audit_lesson_anchors,
    current_memory,
    dream_repository,
    record_memory,
    unconsolidated_lessons,
)
from autopilot.gate.executor import BUILT_IN_PROTECTED, is_protected
from autopilot.gate.mirror import Mirror
from autopilot.gate.retro import (
    GIVEN,
    LESSON,
    RETRO,
    Lesson,
    LessonSync,
    lesson_id,
    lessons_for_writer,
    scopes_of,
)
from autopilot.gate.rooms import collect_patch, stage_memory_files, stage_workspace
from autopilot.kernel.interfaces import CheckState
from autopilot.kernel.ledger import EventKind, Ledger, Verdict
from autopilot.plugins.fakes import FakeAgent, FakeForge
from autopilot.plugins.isolation_local import LocalIsolation
from tests import test_flow

REPO = "o/r"


def _git(cwd: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        cwd=str(cwd),
        text=True,
    ).strip()


class DreamMemoryTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.now = [2_000_000.0]
        self.ledger = Ledger(self.root / "ledger.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)

        work = self.root / "work"
        work.mkdir()
        _git(work, "init", "-q", "-b", "main")
        (work / "AGENTS.md").write_text("# Rules\nRun tsc before commit.\n", encoding="utf-8")
        (work / "apps/web/src").mkdir(parents=True)
        (work / "apps/web/src/SheetDialog.tsx").write_text(
            "export function SheetDialog() { return null; }\n", encoding="utf-8"
        )
        _git(work, "add", "-A")
        _git(work, "commit", "-q", "-m", "init")
        self.base_sha = _git(work, "rev-parse", "HEAD")

        self.mirror = Mirror.init(self.root / "mirror.git")
        _git(work, "push", "-q", str(self.mirror.git_dir), "main:refs/heads/main")

    def _add_lesson(
        self,
        source: str,
        text: str,
        *,
        category: str = "correctness",
        scope: str = "apps/web",
        scopes: tuple[str, ...] = (),
    ) -> str:
        payload: dict[str, object] = {
            "repo": REPO,
            "category": category,
            "scope": scope,
            "text": text,
            "source": source,
        }
        if scopes:
            payload["scopes"] = list(scopes)
        self.ledger.record(EventKind.FACT, None, {LESSON: payload})
        return lesson_id(Lesson(category, scope, text, source, scopes))

    def test_scopes_of_preserves_distinct_monorepo_modules_without_breaking_matching(self) -> None:
        got = scopes_of([
            "apps/web/src/components/Button.tsx",
            "packages/contracts/src/user.ts",
            "docs/guide.md",
        ])
        self.assertEqual(got, ("apps/web/src", "packages/contracts/src"))

        lid = self._add_lesson(
            f"{REPO}#1",
            "Keep user schema and web form fields aligned on max 24 chars.",
            scope="",
            scopes=got,
        )
        picked = lessons_for_writer(
            self.ledger, REPO, ["packages/contracts/src/auth.ts"], limit=3, now=self.now[0] + 5
        )
        self.assertEqual([lesson_id(x) for x in picked], [lid])

    def test_audit_lesson_anchors_flags_deleted_files_and_symbols_but_skips_negative_bans(self) -> None:
        dead_id = self._add_lesson(
            f"{REPO}#2",
            "In LegacyPopupDialog.tsx, call useLegacyPopupSync before closing.",
        )
        live_id = self._add_lesson(
            f"{REPO}#3",
            "In SheetDialog.tsx, keep closing sheets inert until unmount.",
        )
        ban_id = self._add_lesson(
            f"{REPO}#4",
            "The backend AGENTS.md forbids adding test files such as scripts/extra.test.mjs.",
            category="scope",
        )
        from autopilot.gate.retro import lessons_in

        missing = audit_lesson_anchors(self.mirror, self.base_sha, lessons_in(self.ledger, REPO))
        self.assertIn(dead_id, missing)
        self.assertTrue(any("LegacyPopupDialog.tsx" in m for m in missing[dead_id]))
        self.assertTrue(any("useLegacyPopupSync" in m for m in missing[dead_id]))
        self.assertNotIn(live_id, missing)
        self.assertNotIn(ban_id, missing)

    def test_dream_consolidates_topics_retires_stale_notes_and_filters_writer_sticky_notes(self) -> None:
        stale_id = self._add_lesson(
            f"{REPO}#2", "In OldWidget.tsx, reset useOldWidgetStore on unmount."
        )
        valid_id = self._add_lesson(
            f"{REPO}#3", "In SheetDialog.tsx, keep closing layers inert until exit completes."
        )
        answer = json.dumps({
            "index_md": (
                "# Repository Memory\n- Keep closing SheetDialog layers inert.\n\n"
                "## Topic Guides\n- `ui-sheets.md`: Sheet lifecycle invariants."
            ),
            "topics": {
                "ui-sheets": "# UI Sheets\n- Keep `SheetDialog` closing layers inert until exit animation completes."
            },
            "retired_lessons": [stale_id],
        })
        agent = FakeAgent(final_text=answer)
        book = dream_repository(
            REPO,
            self.base_sha,
            [agent],
            self.mirror,
            LocalIsolation(),
            self.ledger,
            snapshot_bytes=10_000_000,
            timeout_seconds=60,
            host_id="host-a",
            clock=lambda: self.now[0],
        )
        assert book is not None
        self.assertEqual(book.version, 1)
        self.assertEqual(book.retired_lessons, (stale_id,))
        self.assertEqual(book.covered_lessons, (valid_id,))
        self.assertIn("MISSING_IN_BASE", agent.started[0].instructions)

        # Consolidated & retired lessons no longer clutter raw sticky notes; a fresh lesson still reaches the writer.
        self.assertEqual(
            lessons_for_writer(self.ledger, REPO, ["apps/web/a.tsx"], limit=5, now=self.now[0] + 1),
            [],
        )
        fresh_id = self._add_lesson(
            f"{REPO}#9", "In SheetDialog.tsx, clear gestureDismissed dataset on cancel."
        )
        self.assertEqual(len(unconsolidated_lessons(self.ledger, REPO)), 1)
        picked = lessons_for_writer(self.ledger, REPO, ["apps/web/a.tsx"], limit=5, now=self.now[0] + 2)
        self.assertEqual([lesson_id(x) for x in picked], [fresh_id])

    def test_staged_memory_files_never_leak_into_collected_patches_and_path_is_protected(self) -> None:
        self.assertTrue(is_protected(".autopilot-memory/index.md", BUILT_IN_PROTECTED))
        rooms = LocalIsolation()
        room = rooms.open(
            __import__("autopilot.kernel.interfaces", fromlist=["Role"]).Role.WORK
        )
        try:
            snap = self.mirror.snapshot(self.mirror.tree_of(self.base_sha), max_bytes=10_000_000)
            baseline = stage_workspace(room, snap)
            stage_memory_files(
                room,
                {
                    "index.md": b"# Index\nCore rule.\n",
                    "backend-locks.md": b"# Locks\nLock rows in ID order.\n",
                },
            )
            room.run(["sh", "-c", "echo '// edit' >> repo/apps/web/src/SheetDialog.tsx"], timeout_seconds=10)
            patch = collect_patch(room, baseline).decode("utf-8")
            self.assertIn("apps/web/src/SheetDialog.tsx", patch)
            self.assertNotIn(".autopilot-memory", patch)
        finally:
            room.close()

    def test_analyst_and_writer_both_receive_consolidated_memory_and_peer_hosts_sync_book(self) -> None:
        book = MemoryBook(
            repo=REPO,
            version=2,
            base_sha=self.base_sha,
            updated_at=self.now[0],
            host="host-a",
            index_md="# Core Invariants\n- Lock user rows in ascending ID order.",
            topics=(("db-locks", "# DB Locks\nAlways lock ascending."),),
            covered_lessons=("a" * 12,),
            retired_lessons=("b" * 12,),
        )
        record_memory(self.ledger, book)

        # 1. Analyst receives Layer-4 formula card in hints and sees .autopilot-memory/ files in room.
        analyst_agent = FakeAgent(
            final_text=json.dumps({
                "verdict": "ready",
                "plan": "Update SheetDialog.",
                "files": ["apps/web/src/SheetDialog.tsx"],
                "cases": [{"case": "Sheet closes cleanly.", "check": "review"}],
                "invariants": ["Lock user rows ascending."],
            })
        )
        analyst = Analyst(self.mirror, self.ledger, LocalIsolation(), timeout_seconds=30, snapshot_bytes=10_000_000)
        res = analyst.analyse([analyst_agent], f"{REPO}#10", self.base_sha, "Fix sheet", "Please fix sheet.")
        assert res is not None
        self.assertTrue(any(".autopilot-memory/index.md" in h for h in analyst_agent.started[0].hints))
        self.assertTrue(any(".autopilot-memory/db-locks.md" in h for h in analyst_agent.started[0].hints))

        # 2. Peer host imports MemoryBook via LessonSync automatically.
        forge = FakeForge()
        ledger_b = Ledger(self.root / "peer.db", clock=lambda: self.now[0])
        self.addCleanup(ledger_b.close)
        sync_a = LessonSync(self.ledger, forge, "host-a", lambda: [REPO], lambda: self.now[0])
        sync_b = LessonSync(ledger_b, forge, "host-b", lambda: [REPO], lambda: self.now[0])
        notes_a = sync_a.run_once(force=True)
        self.assertTrue(any("memory o/r: published v2" in n for n in notes_a))
        notes_b = sync_b.run_once(force=True)
        self.assertTrue(any("memory o/r: imported v2" in n for n in notes_b))
        imported = current_memory(ledger_b, REPO)
        assert imported is not None
        self.assertEqual(imported.version, 2)
        self.assertEqual(imported.topic_map(), {"db-locks": "# DB Locks\nAlways lock ascending."})

        # 3. Writer in TicketFlow receives consolidated memory in hints.
        h = test_flow.FlowTest("test_issue_to_merge")
        h.setUp()
        self.addCleanup(h.doCleanups)
        record_memory(h.ledger, book)
        flow = h.flow()
        flow.run_once()
        h.forge.checks[(REPO, h.head_of(f"{REPO}#1"))] = CheckState.PASSED
        self.assertTrue(any(".autopilot-memory/index.md" in x for x in h.writer.started[0].hints))

    def test_cross_module_correctness_defect_does_not_retire_unrelated_scoped_lesson(self) -> None:
        lid = self._add_lesson(
            f"{REPO}#5",
            "In billing/webhook.ts, advance cursor only after every batch item runs.",
            scope="apps/api/billing",
        )
        for idx in range(4):
            tid = f"{REPO}#3{idx}"
            self.ledger.create_ticket(tid, REPO)
            self.ledger.record(EventKind.FACT, tid, {GIVEN: [lid]})
            # Review had a correctness defect, but in apps/web/ui.tsx (unrelated to apps/api/billing)!
            self.ledger.record_evidence(
                tid,
                "review",
                f"h{idx}",
                Verdict.FAIL,
                family="fam-a",
                detail={
                    "findings": [
                        {"severity": "high", "category": "correctness", "path": "apps/web/ui.tsx", "message": "typo"}
                    ]
                },
            )
            self.ledger.record(
                EventKind.FACT, tid, {RETRO: {"outcome": "closed", "defect_categories": {"correctness": 1}}}
            )
        picked = lessons_for_writer(
            self.ledger, REPO, ["apps/api/billing/webhook.ts"], limit=3, now=self.now[0] + 10
        )
        self.assertEqual([lesson_id(x) for x in picked], [lid])

    def test_dreamer_skips_when_busy_or_below_threshold_and_runs_once_threshold_met(self) -> None:
        for i in range(3):
            self._add_lesson(f"{REPO}#4{i}", f"In SheetDialog.tsx, invariant number {i + 1}.")
        agent = FakeAgent(
            final_text=json.dumps({
                "index_md": "# Memory\n- Consolidated 3 invariants.",
                "topics": {"sheets": "# Sheets\n3 invariants."},
                "retired_lessons": [],
            })
        )
        busy_flag = [True]
        dreamer = Dreamer(
            ledger=self.ledger,
            mirrors=lambda _r: self.mirror,
            rooms=LocalIsolation(),
            agents=[agent],
            repos=lambda: [REPO],
            base_branch=lambda _r: "main",
            snapshot_bytes=lambda _r: 10_000_000,
            busy=lambda: busy_flag[0],
            min_new_lessons=3,
            clock=lambda: self.now[0],
        )
        self.assertEqual(dreamer.run_once(), [])  # host busy -> skipped
        busy_flag[0] = False
        notes = dreamer.run_once()
        self.assertEqual(len(notes), 1)
        self.assertIn("memory v1", notes[0])
        self.assertEqual(dreamer.run_once(), [])  # cooldown + 0 pending -> idle


if __name__ == "__main__":
    unittest.main()
