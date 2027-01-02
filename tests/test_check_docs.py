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

    def _problems(self, text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            (root / "docs").mkdir(parents=True)
            (root / "real.md").write_text("# Real\n", encoding="utf-8")
            (root.parent / "outside.md").write_text("# Outside\n", encoding="utf-8")
            doc = root / "docs" / "doc.md"
            doc.write_text(text, encoding="utf-8")
            return check_file(doc, root)

    def test_reference_links_and_html_attributes_are_checked(self) -> None:
        self.assertEqual(len(self._problems("[a][r]\n\n[r]: missing.md\n")), 1)
        self.assertEqual(len(self._problems("[a][r]\n\n[r]: <missing file.md> 'title'\n")), 1)
        self.assertEqual(self._problems("[a][r]\n\n[r]: ../real.md\n[w]: https://example.com/x.md\n"), [])
        self.assertEqual(len(self._problems('<a href="missing.md">x</a> <img src="missing.png">\n')), 2)
        self.assertEqual(self._problems('<a href="../real.md#top">x</a> <a href="https://example.com/">y</a>\n'), [])
        self.assertEqual(len(self._problems("![shot](missing.png)\n")), 1)

    def test_fences_follow_length_and_character(self) -> None:
        # A shorter or different fence inside a longer one is content, so what follows the block is still checked.
        nested = "````md\n```\n[inside](missing.md)\n```\n````\n"
        self.assertEqual(self._problems(nested), [])
        self.assertEqual(len(self._problems(nested + "[after](missing.md)\n")), 1)
        self.assertEqual(len(self._problems("````md\n```\n````\nStored at /Users/carol/x\n")), 1)
        self.assertEqual(self._problems("~~~\n```\n[inside](missing.md)\n~~~\n"), [])
        self.assertEqual(self._problems("> ```\n> [inside](missing.md)\n> ```\n"), [])

    def test_unclosed_fence_is_reported(self) -> None:
        problems = self._problems("```\ncode\n\n[hidden](missing.md)\n")
        self.assertEqual(len(problems), 1)
        self.assertIn("unclosed code fence", problems[0])

    def test_real_home_paths_in_code_are_reported_but_placeholders_pass(self) -> None:
        self.assertEqual(len(self._problems("run `/home/carol/project/tool`\n")), 1)
        self.assertEqual(len(self._problems("```bash\ncd /Users/carol/work\n```\n")), 1)
        self.assertEqual(len(self._problems("open `C:\\Users\\carol\\notes`\n")), 1)
        self.assertEqual(len(self._problems("``a ` /home/carol/x b``\n")), 1)
        ok = "run `/home/alice/x`, `/Users/USER/x`, `/home/$USER/x` and `/home/{name}/x`\n```\n/home/bob/x\n```\n"
        self.assertEqual(self._problems(ok), [])

    def test_urls_and_comments_are_not_mistaken(self) -> None:
        text = "See https://example.com/home/index.html and <https://example.com/Users/guide>.\n"
        self.assertEqual(self._problems(text), [])
        self.assertEqual(self._problems("`curl https://example.com/home/carol`\n"), [])
        self.assertEqual(self._problems("<!-- [old](missing.md) -->\n"), [])
        self.assertEqual(self._problems("``a ` [x](missing.md) b``\n"), [])

    def test_root_relative_and_escaping_links(self) -> None:
        self.assertEqual(self._problems("[root](/real.md)\n"), [])
        self.assertEqual(len(self._problems("[root](/missing.md)\n")), 1)
        problems = self._problems("[out](../../outside.md)\n")
        self.assertEqual(len(problems), 1)
        self.assertIn("leaves the repository", problems[0])


if __name__ == "__main__":
    unittest.main()
