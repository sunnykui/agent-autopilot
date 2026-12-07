"""The repository's own checks catch what they are for (a check that never fires protects nothing)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tools import check_install, check_private

INSTALL = Path(__file__).resolve().parent.parent / "install"
REAL = "acme"  # a made-up owner that is not a placeholder; spliced in so this file passes its own check


class InstallCheckTest(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp())

    def script(self, text: str) -> Path:
        path = self.dir / "x.sh"
        path.write_text(text)
        return path

    def test_a_here_document_cut_short_is_caught(self) -> None:
        # Seen while editing: an inner EOF ended the outer text and the rest ran as shell.
        broken = self.script("#!/bin/bash\nset -euo pipefail\npython3 - <<'PY'\nprint('a'\nPY\n")
        self.assertTrue(any("Python here-document" in p for p in check_install.problems(broken)))

    def test_a_script_that_goes_on_after_an_error_is_caught(self) -> None:
        loose = self.script("#!/bin/bash\nset -uo pipefail\ntrue\n")
        self.assertTrue(any("set -euo pipefail" in p for p in check_install.problems(loose)))
        reasoned = self.script("#!/bin/bash\nset -uo pipefail  # no -e: each attempt is reported\ntrue\n")
        self.assertEqual(check_install.problems(reasoned), [])

    def test_shell_syntax_is_checked(self) -> None:
        self.assertTrue(check_install.problems(self.script("#!/bin/bash\nset -euo pipefail\nif then\n")))

    def test_every_python_here_document_of_the_real_scripts_is_seen(self) -> None:
        for script in INSTALL.glob("*.sh"):
            text = script.read_text()
            self.assertEqual(len(check_install.HEREDOC.findall(text)), text.count("<<'PY'"), script.name)
            self.assertEqual(check_install.problems(script), [], script.name)


class PrivateCheckTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())

    def file(self, name: str, text: str) -> Path:
        path = self.root / name
        path.write_text(text)
        return path

    def test_a_real_repository_in_code_is_caught(self) -> None:
        files = [
            self.file("a.py", f'ticket = "{REAL}/shop#3"\n'),
            self.file("b.py", f'url = "https://github.com/{REAL}/shop"\n'),
            self.file("c.py", f'path = "repos/{REAL}/shop/pulls"\n'),
        ]
        self.assertEqual(len(check_private.findings(files, self.root, [])), 3)

    def test_placeholders_and_prose_pass(self) -> None:
        files = [
            self.file("a.py", 'x = ["o/r#1", "o/app#2", "repos/o/r", "owner/name#12", "a/b#1", "x.py/y#1"]\n'),
            self.file("notes.md", f"see {REAL}/shop#3\n"),
        ]
        self.assertEqual(check_private.findings(files, self.root, []), [])

    def test_a_private_word_is_caught_anywhere(self) -> None:
        files = [self.file("notes.md", "line\nWorked on AcmeCorp today\n")]
        found = check_private.findings(files, self.root, check_private.private_words(str(self.word_file())))
        self.assertEqual(len(found), 1)
        self.assertIn("line 2", found[0])
        self.assertNotIn("acmecorp", found[0].lower())  # the finding does not repeat the private word

    def word_file(self) -> Path:
        return self.file("words.txt", "# private\nacmecorp\n")


if __name__ == "__main__":
    unittest.main()
