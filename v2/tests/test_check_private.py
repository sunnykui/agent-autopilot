"""The private-name check that keeps the open repository free of real names and personal mail addresses."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

_path = Path(__file__).parent.parent / "tools" / "check_private.py"
_spec = importlib.util.spec_from_file_location("check_private", _path)
assert _spec is not None and _spec.loader is not None
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)

PERSONAL = "someone@" + "gmail" + ".com"  # spelled apart so this file passes the check itself


class CheckPrivateTest(unittest.TestCase):
    def scan(self, name: str, text: str, words: list[str] | None = None) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / name).write_text(text, encoding="utf-8")
            found: list[str] = check.findings([root / name], root, words or [])
            return found

    def test_a_personal_mail_address_is_found_in_prose_too(self) -> None:
        self.assertTrue(self.scan("STATUS.md", f"the admin is {PERSONAL}\n"))
        self.assertTrue(self.scan("a.py", f"# mail {PERSONAL}\n"))

    def test_an_address_at_a_private_domain_is_found(self) -> None:
        self.assertTrue(self.scan("a.md", "write to ops@" + "acme" + "corp.com\n", ["acme"]))

    def test_example_addresses_pass(self) -> None:
        text = "t@example.com g@example.invalid autopilot@users.noreply.github.com git@github.com\n"
        self.assertEqual(self.scan("a.md", text), [])


if __name__ == "__main__":
    unittest.main()
