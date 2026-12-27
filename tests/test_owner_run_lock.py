"""Commands that log in with the same shared test account take turns on the host (install/owner_run.py).

Two browsers logging in with one account rotate each other's session and both fail for no product reason (a
merged change was once marked failed because of it). The helper wraps such a command in a lock named after the
account; here the wrapper's shell text is run by hand, twice at once.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

_path = Path(__file__).parent.parent / "install" / "owner_run.py"
_spec = importlib.util.spec_from_file_location("owner_run", _path)
assert _spec is not None and _spec.loader is not None
owner_run = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(owner_run)

HOLD = "echo start >>$LOG; sleep 0.6; echo end >>$LOG"


class AccountLockTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.log = self.root / "log"
        self.lock = str(self.root / "shared-account")
        self.runs = 0

    def start(self, run: str, lock: str | None, wait: int = 20) -> tuple[subprocess.Popen[bytes], Path]:
        self.runs += 1
        run_dir = self.root / f"run{self.runs}"
        run_dir.mkdir()
        env = {**os.environ, "AP_RUN_DIR": str(run_dir), "AP_CWD": str(self.root), "LOG": str(self.log)}
        script = owner_run.build_script(run, lock, wait)
        process = subprocess.Popen(["bash", "-c", script], env=env, start_new_session=True)
        self.addCleanup(process.wait)
        return process, run_dir

    def lines(self) -> list[str]:
        return self.log.read_text().split()

    def test_two_runs_with_the_same_account_never_overlap(self) -> None:
        first, _ = self.start(HOLD, self.lock)
        second, _ = self.start(HOLD, self.lock)
        self.assertEqual((first.wait(30), second.wait(30)), (0, 0))  # the second waited its turn, it did not fail
        self.assertEqual(self.lines(), ["start", "end", "start", "end"])

    def test_without_an_account_they_run_together(self) -> None:
        # The control: the overlap above is prevented by the lock and by nothing else.
        first, _ = self.start(HOLD, None)
        second, _ = self.start(HOLD, None)
        first.wait(30)
        second.wait(30)
        self.assertEqual(self.lines(), ["start", "start", "end", "end"])

    def test_a_different_account_does_not_wait(self) -> None:
        first, _ = self.start(HOLD, self.lock)
        second, _ = self.start(HOLD, str(self.root / "other-account"))
        first.wait(30)
        second.wait(30)
        self.assertEqual(self.lines(), ["start", "start", "end", "end"])

    def test_a_wait_that_runs_out_is_try_later_not_a_failure_of_the_check(self) -> None:
        first, _ = self.start("echo start >>$LOG; sleep 3; echo end >>$LOG", self.lock)
        time.sleep(0.5)
        second, run_dir = self.start(HOLD, self.lock, wait=1)
        self.assertEqual(second.wait(30), owner_run.EX_TEMPFAIL)
        self.assertEqual((run_dir / "exit").read_text().strip(), "75")  # recorded, so the gate reads it as done
        first.wait(30)
        self.assertEqual(self.lines(), ["start", "end"])  # the second never ran

    def test_a_crashed_holder_does_not_keep_the_lock(self) -> None:
        first, _ = self.start("exec sleep 30", self.lock)
        time.sleep(0.5)
        os.killpg(first.pid, 9)  # the unit is killed by control group: the whole run goes
        first.wait()
        second, _ = self.start(HOLD, self.lock, wait=5)
        self.assertEqual(second.wait(30), 0)

    def test_a_lock_that_cannot_be_opened_never_runs_the_command_unlocked(self) -> None:
        os.mkdir(self.lock)  # opening a directory for writing fails
        proc, run_dir = self.start(HOLD, self.lock)
        self.assertEqual(proc.wait(30), owner_run.EX_LOCK_UNUSABLE)
        self.assertFalse(self.log.exists())
        self.assertEqual((run_dir / "exit").read_text().strip(), str(owner_run.EX_LOCK_UNUSABLE))

    def test_the_time_limit_counts_from_holding_the_lock_and_frees_it_after_the_group_ends(self) -> None:
        script = owner_run.build_script("echo start >>$LOG; sleep 30", self.lock, 20, 1)
        run_dir = self.root / "limit"
        run_dir.mkdir()
        env = {**os.environ, "AP_RUN_DIR": str(run_dir), "AP_CWD": str(self.root), "LOG": str(self.log)}
        began = time.monotonic()
        proc = subprocess.Popen(["bash", "-c", script], env=env, start_new_session=True)
        self.addCleanup(proc.wait)
        self.assertEqual(proc.wait(20), 124)  # ended by its own limit, not by the unit's backstop
        self.assertLess(time.monotonic() - began, 15)
        second, _ = self.start(HOLD, self.lock, wait=5)
        self.assertEqual(second.wait(30), 0)

    def test_a_run_ended_by_a_signal_never_reads_as_success(self) -> None:
        # systemd ends a run at its backstop or on "stop" with TERM; the exit trap must not record the stale 0
        # of an earlier command (a timed-out probe would read as "work found").
        for lock, limit in ((None, None), (self.lock, 600)):
            with self.subTest(lock=lock):
                proc, run_dir = self.start("sleep 30", lock, wait=5)
                if limit:
                    proc.kill()
                    proc.wait()
                    proc, run_dir = self.start_with_limit("sleep 30", lock, limit)
                time.sleep(1)
                # the whole control group gets TERM, as systemd does it
                subprocess.run(["pkill", "-TERM", "-s", str(proc.pid)], check=False)
                proc.wait(20)
                exit_file = run_dir / "exit"
                recorded = exit_file.read_text().strip() if exit_file.exists() else None
                self.assertNotEqual(recorded, "0")

    def start_with_limit(self, run: str, lock: str | None, limit: int) -> tuple[subprocess.Popen[bytes], Path]:
        self.runs += 1
        run_dir = self.root / f"run{self.runs}"
        run_dir.mkdir()
        env = {**os.environ, "AP_RUN_DIR": str(run_dir), "AP_CWD": str(self.root), "LOG": str(self.log)}
        script = owner_run.build_script(run, lock, 5, limit)
        process = subprocess.Popen(["bash", "-c", script], env=env, start_new_session=True)
        self.addCleanup(process.wait)
        return process, run_dir

    def test_the_account_name_is_a_plain_name(self) -> None:
        cfg = {"owner": "root", "log_dir": str(self.root)}
        for bad in ("../x", "A", "a b", "x/y"):
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                owner_run.lock_file(cfg, {"account_lock": bad})
        self.assertIsNone(owner_run.lock_file(cfg, {}))


if __name__ == "__main__":
    unittest.main()
