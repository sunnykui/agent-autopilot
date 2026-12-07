"""Contract for ``v1_lessons.toml``: every lesson learned in v1 maps to a v2 test or to a stated reason.

The owner's worry is that v2 silently dropped hard-won v1 lessons. ``v1_lessons.toml`` is the table; this test
keeps it honest:

* ids are unique, statuses are one of four, and each status carries the fields it needs;
* every ``tests`` entry ("tests/test_x.py::test_name") names a test function that exists in that file
  (parsed with ``ast``, never imported), so a renamed or deleted test breaks the table;
* a row marked ``covered`` must name at least one test, a ``dropped`` or ``owner_decision`` row a reason, a
  ``planned`` row the change set that will build it (or "needs a test").

Planned rows are allowed while v2 is being finished; set ``AP2_STRICT_LESSONS=1`` to fail while any are left.
"""

from __future__ import annotations

import ast
import os
import tomllib
import unittest
from collections import Counter
from pathlib import Path
from typing import Any

V2 = Path(__file__).resolve().parent.parent
TABLE = Path(__file__).resolve().parent / "v1_lessons.toml"
STATUSES = ("covered", "planned", "dropped", "owner_decision")
REQUIRED = ("id", "source", "lesson", "status")
ALLOWED = {*REQUIRED, "tests", "planned_in", "reason"}


def _load() -> list[dict[str, Any]]:
    with TABLE.open("rb") as handle:
        rows = tomllib.load(handle).get("lesson", [])
    assert isinstance(rows, list)
    return rows


def _tests_of(row: dict[str, object]) -> list[str]:
    raw = row.get("tests")
    return [str(x) for x in raw] if isinstance(raw, list) else []


def _test_names(path: Path) -> set[str]:
    """Names of the test functions in a file: module functions and methods of any class."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    return {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test")
    }


def _refs(row: dict[str, object]) -> list[object]:
    """The ``tests`` entries of a row (none when the row has no such list)."""
    tests = row.get("tests")
    return list(tests) if isinstance(tests, list) else []


class LessonTable(unittest.TestCase):
    rows: list[dict[str, Any]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = _load()

    def label(self, row: dict[str, Any]) -> str:
        return f"lesson {row.get('id', '<no id>')!r}"

    def test_the_table_is_not_empty_and_ids_are_unique(self) -> None:
        self.assertGreaterEqual(len(self.rows), 100, "the table should list every distinct v1 lesson")
        counts = Counter(str(row.get("id", "")) for row in self.rows)
        self.assertEqual([i for i, n in counts.items() if n > 1 or not i], [], "ids must be present and unique")
        for row in self.rows:
            ident = str(row["id"])
            self.assertRegex(ident, r"^[a-z0-9]+(-[a-z0-9]+)*$", f"{ident!r} is not a short kebab slug")

    def test_every_row_has_its_fields_and_only_known_ones(self) -> None:
        for row in self.rows:
            with self.subTest(self.label(row)):
                for key in REQUIRED:
                    value = row.get(key)
                    self.assertTrue(isinstance(value, str) and value.strip(), f"{key} is missing or empty")
                self.assertEqual(set(row) - ALLOWED, set(), "unknown fields")
                self.assertIn(row["status"], STATUSES)
                self.assertTrue(str(row["lesson"]).rstrip().endswith("."), "the lesson is one plain sentence")

    def test_each_status_carries_what_it_needs(self) -> None:
        for row in self.rows:
            with self.subTest(self.label(row)):
                status = row["status"]
                tests = row.get("tests")
                if status == "covered":
                    self.assertTrue(isinstance(tests, list) and tests, "covered needs at least one test")
                    self.assertNotIn("reason", row)
                    self.assertNotIn("planned_in", row)
                else:
                    self.assertIsNone(tests, f"{status} must not list tests; move it to covered when one exists")
                if status == "planned":
                    self.assertTrue(str(row.get("planned_in", "")).strip(), "planned needs planned_in")
                    self.assertNotIn("reason", row)
                if status in ("dropped", "owner_decision"):
                    self.assertTrue(str(row.get("reason", "")).strip(), f"{status} needs a reason")
                    self.assertNotIn("planned_in", row)

    def test_every_named_test_exists(self) -> None:
        cache: dict[Path, set[str]] = {}
        for row in self.rows:
            for ref in row.get("tests", []) or []:
                with self.subTest(f"{row['id']}: {ref}"):
                    self.assertIsInstance(ref, str)
                    path_text, sep, name = str(ref).partition("::")
                    self.assertTrue(sep and name, "use tests/test_file.py::test_name")
                    self.assertRegex(path_text, r"^tests/test_[a-z0-9_]+\.py$")
                    path = V2 / path_text
                    self.assertTrue(path.is_file(), f"{path_text} does not exist")
                    if path not in cache:
                        cache[path] = _test_names(path)
                    self.assertIn(name, cache[path], f"{path_text} has no test named {name}")
            tests = row.get("tests") or []
            self.assertEqual(len(tests), len(set(tests)), f"{row['id']}: a test is listed twice")

    def test_this_file_does_not_cite_itself(self) -> None:
        for row in self.rows:
            for ref in row.get("tests", []) or []:
                self.assertNotIn("test_v1_lessons", str(ref), f"{row['id']} cites the table's own test")

    def test_report_how_many_lessons_are_still_planned(self) -> None:
        counts = Counter(str(row["status"]) for row in self.rows)
        planned = sorted(str(row["id"]) for row in self.rows if row["status"] == "planned")
        print(
            f"\nv1 lessons: {len(self.rows)} rows, " + ", ".join(f"{s}={counts.get(s, 0)}" for s in STATUSES)
            + (f"; still planned: {', '.join(planned)}" if planned else ""),
        )

    @unittest.skipUnless(os.environ.get("AP2_STRICT_LESSONS") == "1", "set AP2_STRICT_LESSONS=1 to need none planned")
    def test_nothing_left_planned(self) -> None:
        planned = [str(row["id"]) for row in self.rows if row["status"] == "planned"]
        self.assertEqual(planned, [], "every v1 lesson needs a v2 test or an explicit reason before cutover")


if __name__ == "__main__":
    unittest.main()
