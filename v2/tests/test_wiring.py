"""The scheduler reads each repository's policy from its base branch (SPEC §4.3)."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from autopilot import wiring
from autopilot.gate.jsprojects import TestProject
from autopilot.gate.mirror import Mirror
from autopilot.kernel.config import ConfigError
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
        self.host: dict[str, object] = dict(HOST)
        self.layers = host_layers(HOST, "o/r", Selection(), "host")

    def tip(self, policy: str | None) -> str:
        path = self.work / ".autopilot" / "policy.toml"
        if policy is None:
            self.commits = getattr(self, "commits", 0) + 1
            (self.work / "README").write_text(str(self.commits))
            path.unlink(missing_ok=True)
        else:
            path.parent.mkdir(exist_ok=True)
            path.write_text(policy)
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "c")
        git(self.work, "push", "-q", "-f", str(self.mirror.git_dir), "main")
        return git(self.work, "rev-parse", "HEAD")

    def decide(self, policy: str | None, risk: str | None = None):  # type: ignore[no-untyped-def]
        return _policy_decision(self.mirror, self.tip(policy), self.host, "o/r", risk, "host", self.confirmed)

    def test_no_policy_file_means_host_values(self) -> None:
        decision = self.decide(None)
        self.assertFalse(decision.paused or decision.pending)
        self.assertEqual(decision.effective, BUILTIN.resolve(self.layers).values)

    def test_deleting_a_confirmed_policy_keeps_what_it_tightened(self) -> None:
        # Found in review: a deleted (or replaced-by-a-link) policy file fell back to the host values.
        (self.confirmed / _policy_file("o/r")).write_text('[options]\n"review.families" = 2\n')
        decision = self.decide(None)
        self.assertEqual(decision.effective["review.families"], 2)
        self.assertIn("review.families", decision.pending)

    def test_high_risk_overrides_apply_to_high_risk_tickets(self) -> None:
        self.host = {**HOST, "overrides": {"risk": {"high": {"review.families_high_risk": 3}}}}
        self.assertEqual(self.decide(None, "high").effective["review.families_high_risk"], 3)
        self.assertEqual(self.decide(None).effective["review.families_high_risk"], 2)

    def test_priority_overrides_are_refused_until_supported(self) -> None:
        from autopilot.kernel.config import ConfigError

        self.host = {**HOST, "overrides": {"priority": {"urgent": {"review.max_rounds": 9}}}}
        with self.assertRaises(ConfigError):
            self.decide(None)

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

    def test_a_policy_cannot_widen_what_the_gate_fetches_from_the_web(self) -> None:
        # Which web hosts the gate reads is the owner's decision (intake.read_hosts), never a repository's.
        with self.assertRaises(ConfigError):
            self.decide('[options]\n"intake.read_hosts" = ["example.org"]\n')


if __name__ == "__main__":
    unittest.main()


class DeliveryWiringTest(unittest.TestCase):
    SPEC = {
        "migration_dirs": ["migrations"],
        "builder": {"plugin": "autopilot.plugins.build_archive:GitArchiveBuilder", "store": "/tmp/store"},
        "driver": {"plugin": "autopilot.plugins.deliver_gitops:GitOpsFileDriver", "repo": "/tmp/deploy.git",
                   "targets": {"dev": {"file": "dev.json"}, "prod": {"file": "prod.json"}}},
        "targets": [{"name": "dev", "kind": "dev", "url": "http://dev"},
                    {"name": "prod", "kind": "prod", "url": "http://prod", "version_header": "X-Digest"}],
    }

    def test_a_delivery_table_is_wiring_not_an_option(self) -> None:
        from autopilot.kernel.options import BUILTIN
        from autopilot.settings import validate_host

        validate_host(BUILTIN, {"repos": {"o/r": {"options": {"intake.assignee": "me"}, "delivery": self.SPEC}}}, "h")
        cfg = wiring._delivery_config("o/r", "main", self.SPEC, lambda repo: None)  # type: ignore[arg-type, return-value]
        self.assertEqual([t.name for t in cfg.targets], ["dev", "prod"])
        self.assertEqual(cfg.migration_dirs, ("migrations",))

    def test_a_tests_table_is_wiring_and_tells_the_writer_how_tests_are_written(self) -> None:
        from autopilot.kernel.options import BUILTIN
        from autopilot.settings import validate_host

        web = {"dir": "apps/web", "tool": "vitest", "command": "node_modules/.bin/vitest", "hint": "vitest, *.test.tsx"}
        validate_host(BUILTIN, {"repos": {"o/r": {"options": {"intake.assignee": "me"},
                                                  "tests": {"python": False, "projects": [web]}}}}, "h")  # fmt: skip
        self.assertEqual(wiring._test_hint(False, (TestProject("apps/web", "vitest", "v", hint="vitest, *.test.tsx"),)),
                         "under apps/web/: vitest, *.test.tsx")  # fmt: skip
        self.assertIn("Python unittest", wiring._test_hint(True, ()))
        self.assertIn("no tests", wiring._test_hint(False, ()))

    def test_production_without_a_version_header_is_refused(self) -> None:
        spec = {**self.SPEC, "targets": [self.SPEC["targets"][0], {"name": "prod", "kind": "prod", "url": "http://p"}]}  # type: ignore[index]
        with self.assertRaises(ConfigError):
            wiring._delivery_config("o/r", "main", spec, lambda repo: None)  # type: ignore[arg-type, return-value]
        with self.assertRaises(ConfigError):
            wiring._delivery_config("o/r", "main", {**self.SPEC, "deploy_now": True}, lambda repo: None)  # type: ignore[arg-type, return-value]


class SnapshotLimitTest(unittest.TestCase):
    def test_every_room_snapshot_takes_its_size_from_the_option(self) -> None:
        # Found on a real repository: the writer's room had 200 MB written in, so the option did not reach it.
        import re

        root = Path(wiring.__file__).parent
        literal = re.compile(r"\.snapshot\(.*max_bytes=\d")
        found = [f"{p.relative_to(root)}:{n}" for p in root.rglob("*.py")
                 for n, line in enumerate(p.read_text().splitlines(), 1) if literal.search(line)]  # fmt: skip
        self.assertEqual(found, [])

