from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tools.check_docs import check_file


class CheckDocsTests(unittest.TestCase):
    def test_valid_and_skipped_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "docs" / "real.md"
            target.parent.mkdir(parents=True)
            target.write_text("# Real\n", encoding="utf-8")
            doc = root / "README.md"
            doc.write_text(
                "\n".join(
                    [
                        "[ok](docs/real.md)",
                        "[anchor](docs/real.md#section)",
                        "[self](#top)",
                        "[web](https://example.com/missing.md)",
                        "[mail](mailto:test@example.com)",
                        "inline `[fake](missing.md)` and `/Users/alice/x`",
                        "```markdown",
                        "[fenced](missing.md)",
                        "/home/bob/project",
                        "```",
                    ]
                ),
                encoding="utf-8",
            )
            self.assertEqual(check_file(doc, root), [])

    def test_detects_broken_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = root / "README.md"
            doc.write_text("See [gone](docs/nope.md) for details.\n", encoding="utf-8")
            problems = check_file(doc, root)
            self.assertEqual(len(problems), 1)
            self.assertIn("broken relative link -> docs/nope.md", problems[0])

    def test_detects_local_home_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = root / "README.md"
            doc.write_text("Stored at /Users/alice/secret/notes.md\n", encoding="utf-8")
            problems = check_file(doc, root)
            self.assertEqual(len(problems), 1)
            self.assertIn("hardcoded local home path", problems[0])


if __name__ == "__main__":
    unittest.main()
