"""Retrospective pieces: lesson parsing and the gate-derived scope."""

from __future__ import annotations

import unittest

from autopilot.gate.retro import LESSON_CHARS, parse_lessons, scope_of


class LessonTest(unittest.TestCase):
    def test_lessons_from_the_final_object(self) -> None:
        text = 'Thinking.\n{"lessons": [{"category": "tests", "text": "Assert the value."}, {"text": 3}]}'
        lessons = parse_lessons(text, "app", "o/r#1")
        self.assertEqual([(x.category, x.scope, x.text) for x in lessons], [("tests", "app", "Assert the value.")])

    def test_limits_and_unknown_categories(self) -> None:
        many = ",".join('{"category": "wishes", "text": "' + "x" * 500 + '"}' for _ in range(5))
        lessons = parse_lessons('{"lessons": [' + many + "]}", "", "o/r#1")
        self.assertEqual(len(lessons), 3)
        self.assertTrue(all(x.category == "other" and len(x.text) == LESSON_CHARS for x in lessons))

    def test_text_after_the_object_or_no_object_gives_nothing(self) -> None:
        self.assertEqual(parse_lessons('{"lessons": [{"text": "a"}]} and more', "", "t"), [])
        self.assertEqual(parse_lessons("no lessons", "", "t"), [])

    def test_scope_is_the_common_directory(self) -> None:
        self.assertEqual(scope_of(["app/billing/a.py", "app/billing/b.py"]), "app/billing")
        self.assertEqual(scope_of(["app/a.py", "lib/b.py"]), "")
        self.assertEqual(scope_of(["a.py"]), "")
        self.assertEqual(scope_of([]), "")


if __name__ == "__main__":
    unittest.main()
