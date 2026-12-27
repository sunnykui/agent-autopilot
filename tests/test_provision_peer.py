"""install/provision_peer_worker.sh and install/host.worker.example.toml: the second host's starting point is a
configuration the gate accepts, hands its acceptance off and turns the autonomy options on (SPEC §4.5)."""

from __future__ import annotations

import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from autopilot import wiring

INSTALL = Path(__file__).resolve().parent.parent / "install"


class PeerWorkerTest(unittest.TestCase):
    def test_the_script_parses(self) -> None:
        done = subprocess.run(["bash", "-n", str(INSTALL / "provision_peer_worker.sh")], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_the_example_is_a_peer_the_gate_builds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            text = (INSTALL / "host.worker.example.toml").read_text()
            # Every file the example names, by its setting, moved into the temporary folder.
            for key in ("ledger", "mirrors", "token_file", "path", "signers"):
                text = re.sub(rf'(\b{key} = )"[^"]*"', rf'\1"{root}/{key}"', text)
            text = re.sub(r'^agents = "[^"]*"', f'agents = "{INSTALL / "agents.example.toml"}"', text, flags=re.M)
            # Rooms of this machine instead of the launcher's (not installed where the tests run).
            text = re.sub(r"^isolation = .*$", 'isolation = { plugin = "autopilot.plugins.isolation_local:'
                          'LocalIsolation" }', text, flags=re.M)  # fmt: skip
            host = root / "host.toml"
            host.write_text(text)
            gate = wiring.build(host)
            self.assertEqual(gate.flow.claims.host if gate.flow.claims else None, "worker-2")
            cfg = gate.flow.repos["example/app"]
            self.assertTrue(cfg.handoff and cfg.decide_ambiguities and cfg.release_outside_repo)
            self.assertFalse(cfg.delivers)
            self.assertEqual(cfg.prerequisite_patterns[-3:], ("须在", "依赖", "前置"))  # appended to the defaults
            self.assertIn(r"\bdepends\s+on", cfg.prerequisite_patterns)
            self.assertIsNone(gate.acceptance)  # the first host accepts
            self.assertIsNone(gate.routines)


if __name__ == "__main__":
    unittest.main()
