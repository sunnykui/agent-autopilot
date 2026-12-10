"""Cross-host lesson synchronization via git refs (refs/autopilot/lessons/<host_id>)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from autopilot.gate.retro import LESSON, LessonSync, lessons_in
from autopilot.kernel.interfaces import ClaimRef
from autopilot.kernel.ledger import EventKind, Ledger
from autopilot.plugins.fakes import FakeForge

REPO = "o/r"


class LessonSyncTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.now = [1_000_000.0]
        self.forge = FakeForge()
        self.ledger_a = Ledger(root / "a.db", clock=lambda: self.now[0])
        self.ledger_b = Ledger(root / "b.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger_a.close)
        self.addCleanup(self.ledger_b.close)
        self.sync_a = LessonSync(self.ledger_a, self.forge, "host-a", lambda: [REPO], lambda: self.now[0])
        self.sync_b = LessonSync(self.ledger_b, self.forge, "host-b", lambda: [REPO], lambda: self.now[0])

    def _add_lesson(self, ledger: Ledger, source: str, text: str, scope: str = "apps/web") -> None:
        ledger.record(
            EventKind.FACT,
            None,
            {LESSON: {"repo": REPO, "category": "correctness", "scope": scope, "text": text, "source": source}},
        )

    def test_two_hosts_exchange_lessons_idempotently_with_zero_extra_pushes(self) -> None:
        self._add_lesson(
            self.ledger_a, f"{REPO}#10", "NestJS POST handlers return 201 so assert res.ok instead of 200."
        )
        self._add_lesson(self.ledger_b, f"{REPO}#11", "Prisma generate must run before jest unit tests in apps/api.")

        notes_a1 = self.sync_a.run_once()
        self.assertTrue(any("published 1" in n for n in notes_a1))

        notes_b1 = self.sync_b.run_once()
        self.assertTrue(any("imported 1" in n for n in notes_b1))
        self.assertTrue(any("published 2" in n for n in notes_b1))
        self.assertEqual({x["source"] for x in lessons_in(self.ledger_b, REPO)}, {f"{REPO}#10", f"{REPO}#11"})

        self.now[0] += 2000.0
        notes_a2 = self.sync_a.run_once()
        self.assertTrue(any("imported 1" in n for n in notes_a2))
        self.assertEqual({x["source"] for x in lessons_in(self.ledger_a, REPO)}, {f"{REPO}#10", f"{REPO}#11"})

        # Subsequent syncs with no new lessons do zero writes and zero duplicates.
        writes_before = len(self.forge.writes)
        self.now[0] += 2000.0
        self.assertEqual(self.sync_a.run_once(), [])
        self.assertEqual(self.sync_b.run_once(), [])
        self.assertEqual(len(self.forge.writes), writes_before)
        self.assertEqual(len(lessons_in(self.ledger_a, REPO)), 2)
        self.assertEqual(len(lessons_in(self.ledger_b, REPO)), 2)

    def test_invalid_platitude_or_traversal_peer_lessons_are_ignored(self) -> None:
        bad_payload = json.dumps({
            "v": 1,
            "host": "host-b",
            "repo": REPO,
            "lessons": [
                {"category": "correctness", "scope": "../etc", "text": "Traversal scope.", "source": f"{REPO}#1"},
                {"category": "unknown", "scope": "web", "text": "Unknown category.", "source": f"{REPO}#2"},
                {
                    "category": "tests",
                    "scope": "web",
                    "text": "Run the relevant tests before requesting review.",
                    "source": f"{REPO}#3",
                },
                {"category": "correctness", "scope": "web", "text": "Wrong repo source.", "source": "o/other#4"},
                {
                    "category": "correctness",
                    "scope": "apps/web",
                    "text": "Select UI elements by data-testid instead of visible text.",
                    "source": f"{REPO}#5",
                },
            ],
        })
        self.forge.lesson_refs_store[(REPO, "host-b")] = ClaimRef("a" * 40, bad_payload)
        notes = self.sync_a.run_once()
        self.assertTrue(any("imported 1" in n for n in notes))
        kept = lessons_in(self.ledger_a, REPO)
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0]["source"], f"{REPO}#5")


if __name__ == "__main__":
    unittest.main()
