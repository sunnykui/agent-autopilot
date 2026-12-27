"""install/app_drift.py: an install refuses to throw away changes made in place on the host."""

from __future__ import annotations

import contextlib
import io
import json
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

INSTALL = Path(__file__).resolve().parent.parent / "install"
sys.path.insert(0, str(INSTALL))
import app_drift  # noqa: E402


def tree(root: Path, **files: str) -> Path:
    for name, text in files.items():
        path = root / "autopilot" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


class DriftTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top = Path(tmp.name)
        self.live, self.source = self.top / "live", self.top / "source"
        tree(self.source, **{"a.py": "1", "gate/b.py": "2"})
        tree(self.live, **{"a.py": "1", "gate/b.py": "2"})

    def check(self) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            return app_drift.check(self.live, self.source), out.getvalue()

    def test_nothing_installed_yet_is_fine(self) -> None:
        self.live = self.top / "none"
        self.assertEqual(self.check()[0], 0)

    def test_an_untouched_copy_with_its_record_passes_even_when_the_source_moved_on(self) -> None:
        app_drift.write(self.live)
        tree(self.source, **{"a.py": "newer"})
        self.assertEqual(self.check()[0], 0)

    def test_a_hot_patched_file_is_named_and_refused(self) -> None:
        app_drift.write(self.live)
        (self.live / "autopilot/gate/b.py").write_text("patched on the host")
        (self.live / "autopilot/extra.py").write_text("new")
        (self.live / "autopilot/a.py").unlink()
        tree(self.source, **{"c.py": "3"})
        status, out = self.check()
        self.assertEqual(status, app_drift.DRIFT)
        for line in ("changed: autopilot/gate/b.py", "only in the second: autopilot/extra.py",
                     "only in the first: autopilot/a.py"):  # fmt: skip
            self.assertIn(line, out)
        self.assertIn("Differences to the tree being installed", out)

    def test_python_caches_are_not_code(self) -> None:
        app_drift.write(self.live)
        cache = self.live / "autopilot/__pycache__"
        cache.mkdir()
        (cache / "a.cpython-314.pyc").write_bytes(b"x")
        (self.live / "autopilot/stray.pyc").write_bytes(b"x")
        self.assertEqual(self.check()[0], 0)

    def test_a_copy_without_a_record_passes_only_when_it_equals_the_source(self) -> None:
        self.assertEqual(self.check()[0], 0)
        (self.live / "autopilot/a.py").write_text("hot patch")
        status, out = self.check()
        self.assertEqual(status, app_drift.DRIFT)
        self.assertIn("no install record", out)
        self.assertIn("changed: autopilot/a.py", out)

    def test_a_damaged_record_counts_as_no_record(self) -> None:
        (self.live / app_drift.RECORD).write_text("{not json")
        (self.live / "autopilot/a.py").write_text("hot patch")
        self.assertEqual(self.check()[0], app_drift.DRIFT)

    def test_the_command_line(self) -> None:
        script = str(INSTALL / "app_drift.py")

        def run(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run([sys.executable, "-I", script, *args], capture_output=True, text=True)

        self.assertEqual(run("write", str(self.live)).returncode, 0)
        self.assertTrue((self.live / app_drift.RECORD).is_file())
        self.assertEqual(run("check", str(self.live), str(self.source)).returncode, 0)
        (self.live / "autopilot/a.py").write_text("hot patch")
        done = run("check", str(self.live), str(self.source))
        self.assertEqual(done.returncode, 4)
        self.assertIn("autopilot/a.py", done.stdout)
        self.assertEqual(run("nonsense").returncode, 2)

    def test_the_installer_uses_it_before_the_wait_and_before_the_swap(self) -> None:
        text = (INSTALL / "app.sh").read_text()
        calls = [m.start() for m in re.finditer(r"^check_drift(?:\s|$)", text, re.M)]
        self.assertEqual(len(calls), 2)  # before the wait for idle rooms, and again before the swap
        self.assertIn("FORCE_DRIFT", text)
        self.assertLess(calls[0], text.index("launcher=/usr/local"))
        self.assertLess(calls[1], text.index('tmp="$(mktemp'))
        self.assertLess(text.index("app_drift.py\" write"), text.index('mv "$tmp" "$dest"'))


class IdleCheckTest(unittest.TestCase):
    """app.sh's idle check, run as bash with a stub launcher: failing to list a role is never "idle"."""

    def run_busy(self, listings: dict[str, tuple[int, str]]) -> subprocess.CompletedProcess[str]:
        text = (INSTALL / "app.sh").read_text()
        start = text.index("busy_rooms() {")
        func = text[start : text.index("\n}\n", start) + 3]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "launcher.json").write_text(json.dumps({"roles": [*listings, "custodian"]}))
            stub = root / "launch"
            cases = "\n".join(
                f"  {r}) printf '%s' {shlex.quote(out)}; exit {code};;" for r, (code, out) in listings.items()
            )
            stub.write_text(f'#!/bin/bash\ncase "$2" in\n{cases}\nesac\n')
            stub.chmod(0o755)
            live = re.sub(r"/etc/\S+?launcher\.json", str(root / "launcher.json"), func)
            script = f"set -euo pipefail\nlauncher={stub}\n" + live
            script += '\nif busy="$(busy_rooms)"; then echo "OK:$busy"; else echo "FAILED:$busy"; fi\n'
            return subprocess.run(["bash", "-c", script], capture_output=True, text=True)

    def test_a_role_that_cannot_be_listed_is_not_idle(self) -> None:
        done = self.run_busy({"writer": (0, "abc123 running"), "verify-prod": (1, "")})
        self.assertTrue(done.stdout.startswith("FAILED:"), done.stdout + done.stderr)

    def test_idle_and_busy_are_told_apart(self) -> None:
        self.assertEqual(self.run_busy({"writer": (0, ""), "test": (0, "")}).stdout.strip(), "OK:")
        self.assertIn("OK:test r1 live", self.run_busy({"writer": (0, ""), "test": (0, "r1 live")}).stdout)

    def test_the_swap_is_guarded_by_a_second_look_and_a_stop(self) -> None:
        text = (INSTALL / "app.sh").read_text()
        swap = text.index('mv "$dest" "$dest.old"')
        stop = text.rindex("systemctl stop autopilot-gate.service", 0, swap)
        self.assertGreater(stop, text.index('tmp="$(mktemp'))
        self.assertGreater(text.rindex('busy="$(busy_now)"', 0, swap), text.index('tmp="$(mktemp'))

    def test_a_ticket_worker_between_rooms_is_busy_too(self) -> None:
        text = (INSTALL / "app.sh").read_text()
        start = text.index("busy_workers() {")
        func = text[start : text.index("\n}\n", start) + 3]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cg" / "system.slice").mkdir(parents=True)
            (root / "cg" / "system.slice" / "cgroup.procs").write_text("11\n12\n")
            commands = {11: b"python3\0-m\0autopilot\0run\0", 12: b"python3\0-m\0autopilot\0work-ticket\0one\0"}
            for pid, cmd in commands.items():
                (root / "proc" / str(pid)).mkdir(parents=True)
                (root / "proc" / str(pid) / "cmdline").write_bytes(cmd)
            script = (f"set -euo pipefail\nexport AP_CGROUP_ROOT={root}/cg AP_PROC_ROOT={root}/proc\n"
                      "systemctl() { echo /system.slice; }\n" + func + "\nbusy_workers\n")
            done = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
            self.assertEqual(done.stdout.strip(), "worker 12", done.stdout + done.stderr)
            failing = script.replace("echo /system.slice", "return 1")
            self.assertNotEqual(subprocess.run(["bash", "-c", failing], capture_output=True, text=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()
