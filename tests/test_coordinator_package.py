"""A clean, installable release with an explicit source allowlist."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

from tools.build_steward import build


class Packaging(unittest.TestCase):
    def test_repeatable_isolated_install_and_opt_in_only(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t)
            first = tmp / "first.tgz"
            second = tmp / "second.tgz"
            root = Path(__file__).resolve().parents[1]
            build(root, first, "c" * 40)
            build(root, second, "c" * 40)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with self.assertRaises(FileExistsError):
                build(root, first, "d" * 40)
            release = tmp / "release"
            with tarfile.open(first) as package:
                paths = package.getnames()
                self.assertNotIn("autopilot/gate/flow.py", paths)
                self.assertNotIn("autopilot/kernel/ledger.py", paths)
                self.assertIn("autopilot/gate/pagefetch.py", paths)
                self.assertIn("autopilot/coordinator/phone.html", paths)
                self.assertIn("examples/private.json", paths)
                self.assertFalse(any("inbox.db" in s for s in paths))
                package.extractall(release, filter="data")
            manifest = json.loads((release / "RELEASE.json").read_text())
            self.assertEqual(manifest["revision"], "c" * 40)
            for name, digest in manifest["files"].items():
                self.assertEqual(hashlib.sha256((release / name).read_bytes()).hexdigest(), digest)
            entry = [sys.executable, "-Bs", "-m", "autopilot.coordinator"]
            env = {"PATH": os.environ["PATH"], "HOME": str(tmp)}

            def run(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [*entry, *args],
                    env=env,
                    cwd=release,
                    text=True,
                    input=json.dumps({"message": "sample", "sent_ms": 77, "text": "private test input"}),
                    capture_output=True,
                    timeout=10,
                )

            self.assertNotEqual(run().returncode, 0)
            self.assertNotEqual(run("serve").returncode, 0)
            trial = [
                "private",
                "--state",
                str(tmp / "new"),
                "--binding",
                str(release / "examples/private.json"),
                "--policy",
                str(release / "examples/policy.json"),
                "--seconds",
                "1",
            ]
            self.assertIn("--enable-private-page", run(*trial).stderr)
            self.assertNotEqual(run(*trial, "--enable-private-page").returncode, 0)
            self.assertFalse((tmp / "new").exists())
            self.assertEqual(run("--help").returncode, 0)
            args = ["replay", "--state", str(tmp / "state")]
            self.assertFalse(json.loads(run(*args).stdout)["duplicate"])
            self.assertTrue(json.loads(run(*args).stdout)["duplicate"])
            self.assertFalse((release / "inbox.db").exists())
            self.assertEqual(json.loads((release / "examples/policy.json").read_text())["model"], None)
