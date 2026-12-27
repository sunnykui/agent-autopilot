"""The launcher's ``login`` and ``login-check``: the check answers like ``login`` without placing anything.

The launcher runs as root in production; here its seed reading is replaced by a pipe and the role lookup by a stub.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import time
import unittest
from pathlib import Path
from unittest import mock

_path = Path(__file__).parent.parent / "install" / "launch.py"
_spec = importlib.util.spec_from_file_location("launch", _path)
assert _spec is not None and _spec.loader is not None
launch = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(launch)

SECRET = "sk-secret-token-value"
CFG = {"logins": {"claude": {"roles": ["work"], "dest": "/x/auth.json"}}, "max_timeout": 3600}


def seed_fd(seed: object) -> int:
    read, write = os.pipe()
    os.write(write, json.dumps(seed).encode())
    os.close(write)
    return read


class LoginCheckTest(unittest.TestCase):
    def check(self, args: list[str], seed: object | None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        fd = None if seed is None else seed_fd(seed)
        with (
            mock.patch.object(launch, "role_user", return_value=object()),
            mock.patch.object(launch, "open_seed", return_value=fd),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = launch.cmd_login_check(CFG, args)
        return code, out.getvalue(), err.getvalue()

    def test_a_login_that_lasts_passes_and_nothing_is_printed(self) -> None:
        seed = {"expires_at": time.time() + 5000, "login": {"token": SECRET}}
        self.assertEqual(self.check(["work", "claude", "--min-valid", "600"], seed), (0, "", ""))

    def test_a_login_too_near_its_end_is_a_temporary_failure_with_the_same_words_as_login(self) -> None:
        seed = {"expires_at": time.time() + 100, "login": {"token": SECRET}}
        code, out, err = self.check(["work", "claude", "--min-valid", "600"], seed)
        self.assertEqual((code, out), (launch.EX_TEMPFAIL, ""))
        self.assertRegex(err, r"login 'claude' stays valid for \d+s, 600s needed")
        self.assertNotIn(SECRET, err)

    def test_a_missing_seed_is_a_temporary_failure(self) -> None:
        code, _, err = self.check(["work", "claude", "--min-valid", "60"], None)
        self.assertEqual(code, launch.EX_TEMPFAIL)
        self.assertIn("has no seed", err)

    def test_refusals_match_login(self) -> None:
        seed = {"expires_at": time.time() + 5000, "login": {}}
        for args in (["review", "claude", "--min-valid", "60"],  # not meant for the role
                     ["work", "other", "--min-valid", "60"],
                     ["work", "claude", "--min-valid", "-1"],
                     ["work", "claude", "--min-valid", "999999"],
                     ["work", "claude"]):  # fmt: skip
            with self.subTest(args=args), self.assertRaises(launch.Refused):
                self.check(args, seed)

    def test_an_unreadable_expiry_is_a_failure_never_a_pass(self) -> None:
        for expires in (float("nan"), "soon", True, None):
            with self.subTest(expires=expires), self.assertRaises(RuntimeError):
                self.check(["work", "claude", "--min-valid", "60"], {"expires_at": expires, "login": {}})

    def test_the_command_is_registered(self) -> None:
        with mock.patch.object(launch.os, "geteuid", return_value=0), mock.patch.object(
            launch, "load_config", return_value=CFG
        ), mock.patch.object(launch, "cmd_login_check", return_value=0) as called, mock.patch.object(
            launch.resource, "setrlimit"
        ), mock.patch.object(launch.signal, "signal"):
            self.assertEqual(launch.main(["launch", "login-check", "work", "claude", "--min-valid", "60"]), 0)
        called.assert_called_once()


if __name__ == "__main__":
    unittest.main()
