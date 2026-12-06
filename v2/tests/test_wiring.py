"""The scheduler reads each repository's policy from its base branch (SPEC §4.3)."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from autopilot.gate.mirror import Mirror
from autopilot.kernel.options import BUILTIN
from autopilot.settings import Selection, host_layers
from autopilot.wiring import _policy_decision, _policy_file

HOST = {"repos": {"o/r": {"options": {"intake.assignee": "me"}}}}


def git(cwd: Path, *args: str) -> str:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    done = subprocess.run(["git", *who, *args], cwd=cwd, env=env, capture_output=True, check=True)
    return done.stdout.decode().strip()


class PolicyTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.work = self.root / "work"
        self.work.mkdir()
        git(self.work, "init", "-q", "-b", "main")
        self.mirror = Mirror.init(self.root / "mirror.git")
        self.confirmed = self.root / "confirmed"
        self.confirmed.mkdir()
        self.layers = host_layers(HOST, "o/r", Selection(), "host")

    def tip(self, policy: str | None) -> str:
        path = self.work / ".autopilot" / "policy.toml"
        if policy is None:
            (self.work / "README").write_text("x")
        else:
            path.parent.mkdir(exist_ok=True)
            path.write_text(policy)
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "c")
        git(self.work, "push", "-q", "-f", str(self.mirror.git_dir), "main")
        return git(self.work, "rev-parse", "HEAD")

    def decide(self, policy: str | None):  # type: ignore[no-untyped-def]
        return _policy_decision(self.mirror, self.tip(policy), self.layers, self.confirmed, "o/r")

    def test_no_policy_file_means_host_values(self) -> None:
        self.assertIsNone(self.decide(None))

    def test_an_unconfirmed_policy_pauses_intake(self) -> None:
        # Found in review: the scheduler never read the repository's policy at all.
        decision = self.decide('[options]\n"paths.protected_extra" = ["billing/**"]\n')
        self.assertTrue(decision.paused)

    def test_tightening_applies_at_once_and_loosening_waits(self) -> None:
        (self.confirmed / _policy_file("o/r")).write_text('[options]\n"review.families" = 1\n')
        decision = self.decide('[options]\n"review.families" = 2\n"paths.protected_extra" = ["billing/**"]\n')
        self.assertFalse(decision.paused)
        self.assertEqual(decision.effective["review.families"], 2)
        self.assertEqual(decision.effective["paths.protected_extra"], ("billing/**",))
        looser = self.decide('[options]\n"patch.max_bytes" = 10000000\n')
        default = BUILTIN.resolve(self.layers).values["patch.max_bytes"]
        self.assertEqual(looser.effective["patch.max_bytes"], default)
        self.assertIn("patch.max_bytes", looser.pending)

    def test_a_policy_that_sets_host_only_options_is_refused(self) -> None:
        from autopilot.kernel.config import ConfigError

        with self.assertRaises(ConfigError):
            self.decide('[options]\n"intake.assignee" = "someone-else"\n')


if __name__ == "__main__":
    unittest.main()
