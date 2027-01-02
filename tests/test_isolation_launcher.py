"""The launcher backend against a stand-in launcher (no root needed).

Nothing in this repository exercises the real launcher under real system users any more (its host probe was removed).
"""

from __future__ import annotations

import stat
import sys
import tempfile
import unittest
from pathlib import Path

from autopilot.kernel import interfaces as api
from autopilot.plugins.isolation_launcher import LauncherIsolation

STAND_IN = r"""
import os, subprocess, sys
state = os.environ["STAND_IN_STATE"]
cmd, args = sys.argv[1], sys.argv[2:]
if cmd == "create":
    if args[0].startswith("exec") and os.path.exists(state + "/" + args[0]):
        sys.exit(75)
    if args[0] == "review":
        print("not-a-run-id"); sys.exit(0)
    open(state + "/" + args[0], "w").close()
    print("0123456789abcdef")
elif cmd == "run":
    argv = args[args.index("--") + 1:]
    if argv[0] == "refuse-me":
        print("refused: nope", file=sys.stderr); sys.exit(64)
    if argv[0] == "time-out":
        sys.exit(124)
    env = {a.split("=", 1)[0]: a.split("=", 1)[1] for f, a in zip(args, args[1:]) if f == "--env"}
    sys.exit(subprocess.run(argv, env={**os.environ, **env}).returncode)
elif cmd == "list":
    if args[0] not in ("work", "exec", "exec2", "review"):
        print("refused: role not allowed", file=sys.stderr); sys.exit(64)  # as the real launcher answers
    print("\n".join(["0123456789abcdef"] if os.path.exists(state + "/" + args[0]) else []))
elif cmd == "destroy":
    os.remove(state + "/" + args[0])
elif cmd == "login-check":
    open(state + "/checked", "a").write(" ".join(args) + "\n")
    if args[1] == "short":
        print("login 'short' stays valid for 5s, 9s needed", file=sys.stderr); sys.exit(75)
    if args[1] == "nope":
        print("refused: login 'nope' is not available", file=sys.stderr); sys.exit(64)
    if args[1] == "broken":
        print("launcher failure", file=sys.stderr); sys.exit(70)
elif cmd == "keep":
    if args[2] == "bad":
        print("refused: bad key", file=sys.stderr); sys.exit(64)
    open(state + "/kept", "a").write(" ".join(args) + "\n")
"""


class LauncherBackendTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        script = self.state / "launch.py"
        script.write_text(STAND_IN, encoding="utf-8")
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        self.backend = LauncherIsolation(("env", f"STAND_IN_STATE={self.state}", sys.executable, "-I", str(script)))

    def test_keep_hands_the_prepared_tree_to_the_launcher(self) -> None:
        sandbox = self.backend.open(api.Role.EXEC)
        sandbox.keep("ab" * 32)
        self.assertEqual((self.state / "kept").read_text(), f"exec 0123456789abcdef {'ab' * 32}\n")
        with self.assertRaisesRegex(api.IsolationError, "bad key"):
            sandbox.keep("bad")
        sandbox.close()

    def test_login_check_asks_before_any_room_exists(self) -> None:
        self.backend.check_login(api.Role.WORK, "good", min_valid_seconds=60)
        self.assertEqual((self.state / "checked").read_text(), "work good --min-valid 60\n")
        self.assertFalse((self.state / "work").exists())  # no run was created
        with self.assertRaisesRegex(api.LoginUnavailable, "stays valid for 5s"):
            self.backend.check_login(api.Role.REVIEW, "short", min_valid_seconds=9)
        with self.assertRaises(api.LoginUnavailable):
            self.backend.check_login(api.Role.WORK, "nope", min_valid_seconds=9)
        with self.assertRaises(api.IsolationError):
            self.backend.check_login(api.Role.WORK, "broken", min_valid_seconds=9)

    def test_backend_conforms(self) -> None:
        self.assertIsInstance(self.backend, api.IsolationBackend)

    def test_streams_exit_code_and_env(self) -> None:
        sandbox = self.backend.open(api.Role.WORK)
        outcome = sandbox.run(
            ["sh", "-c", 'cat; printf "%s" "$MARK" >&2; exit 3'],
            timeout_seconds=10,
            env={"MARK": "m"},
            stdin=b"payload",
        )
        self.assertEqual((outcome.exit_code, outcome.timed_out), (3, False))
        self.assertEqual((outcome.stdout, outcome.stderr), (b"payload", b"m"))
        sandbox.close()
        self.assertFalse((self.state / "work").exists())
        with self.assertRaises(api.IsolationError):
            sandbox.run(["true"], timeout_seconds=1)

    def test_timeout_is_reported(self) -> None:
        sandbox = self.backend.open(api.Role.WORK)
        self.assertTrue(sandbox.run(["time-out"], timeout_seconds=1).timed_out)

    def test_launcher_refusal_is_an_error_not_a_verdict(self) -> None:
        sandbox = self.backend.open(api.Role.WORK)
        with self.assertRaises(api.IsolationError):
            sandbox.run(["refuse-me"], timeout_seconds=1)

    def test_exclusive_role_is_busy(self) -> None:
        first = self.backend.open(api.Role.EXEC)
        with self.assertRaises(api.SandboxBusy):
            self.backend.open(api.Role.EXEC)
        first.close()
        self.backend.open(api.Role.EXEC).close()

    def test_test_rooms_run_side_by_side_one_per_lane(self) -> None:
        backend = LauncherIsolation(self.backend.command, exec_lanes=("exec", "exec2"))
        self.assertEqual(backend.capacity(api.Role.EXEC), 2)
        one, two = backend.open(api.Role.EXEC), backend.open(api.Role.EXEC)
        self.assertEqual({one.role_name, two.role_name}, {"exec", "exec2"})  # never two runs under one user
        with self.assertRaises(api.SandboxBusy):
            backend.open(api.Role.EXEC)
        self.assertEqual(len(backend.stale_runs(api.Role.EXEC)), 2)
        backend.adopt(api.Role.EXEC, "0123456789abcdef").close()  # found in its lane and destroyed
        self.assertEqual(len(backend.stale_runs(api.Role.EXEC)), 1)
        auto = LauncherIsolation(self.backend.command, exec_lanes="auto")  # what the launcher has, no list kept here
        self.assertEqual(auto.exec_lanes, ("exec", "exec2"))
        for bad in ((), ("exec2",), ("exec", "exec"), "exec"):
            with self.subTest(bad=bad), self.assertRaises(api.IsolationError):
                LauncherIsolation(self.backend.command, exec_lanes=bad)

    def test_runaway_output_is_cut_off(self) -> None:
        backend = LauncherIsolation(self.backend.command, max_output_bytes=100_000)
        sandbox = backend.open(api.Role.WORK)
        with self.assertRaises(api.IsolationError):
            sandbox.run(["sh", "-c", "yes"], timeout_seconds=30)
        with self.assertRaises(api.IsolationError):
            sandbox.run(["sh", "-c", "yes >&2"], timeout_seconds=30)
        self.assertEqual(len(sandbox.run(["sh", "-c", "head -c 90000 /dev/zero"], timeout_seconds=30).stdout), 90000)

    def test_runs_left_by_a_crashed_gate_can_be_found_and_destroyed(self) -> None:
        self.backend.open(api.Role.WORK)  # handle lost, as after a crash
        self.assertEqual(self.backend.stale_runs(api.Role.WORK), ["0123456789abcdef"])
        self.backend.adopt(api.Role.WORK, "0123456789abcdef").close()
        self.assertEqual(self.backend.stale_runs(api.Role.WORK), [])

    def test_garbage_from_create_is_rejected(self) -> None:
        with self.assertRaises(api.IsolationError):
            self.backend.open(api.Role.REVIEW)

    def test_interrupting_run_destroys_the_room_at_once(self) -> None:
        import os
        import signal
        import threading

        def raise_interrupted(signum: int, frame: object) -> None:
            raise api.Interrupted(f"signal {signum}")

        sandbox = self.backend.open(api.Role.WORK)
        self.assertTrue((self.state / "work").exists())
        prev = signal.signal(signal.SIGUSR1, raise_interrupted)
        self.addCleanup(signal.signal, signal.SIGUSR1, prev)
        timer = threading.Timer(0.15, os.kill, args=(os.getpid(), signal.SIGUSR1))
        timer.start()
        try:
            with self.assertRaises(api.Interrupted):
                sandbox.run(["sh", "-c", "sleep 10"], timeout_seconds=20)
        finally:
            timer.cancel()
        self.assertTrue(sandbox.closed)
        self.assertFalse((self.state / "work").exists())


if __name__ == "__main__":
    unittest.main()
