"""install/service_check.py refuses what would let someone other than root change what the gate service runs."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "install"))
from service_check import Refused, check  # noqa: E402


class ServiceCheckTest(unittest.TestCase):
    def setUp(self) -> None:
        self.top = os.path.realpath(tempfile.mkdtemp())
        self.app = os.path.join(self.top, "app")
        os.makedirs(os.path.join(self.app, "autopilot", "gate"))
        for name in ("autopilot/__main__.py", "autopilot/gate/flow.py"):
            Path(self.app, name).write_text("")
        self.config = os.path.join(self.top, "host.toml")
        Path(self.config).write_text("")
        for folder, _, files in os.walk(self.top):
            os.chmod(folder, 0o755)
            for name in files:
                os.chmod(os.path.join(folder, name), 0o644)

    def run_check(
        self, user: str = "nobody", app: str | None = None, config: str | None = None, interval: str = "30"
    ) -> None:
        check(user, app or self.app, config or self.config, interval, owner=os.getuid(), top=self.top)

    def refused(self, why: str, **kwargs: str) -> None:
        with self.assertRaises(Refused) as caught:
            self.run_check(**kwargs)
        self.assertIn(why, str(caught.exception))

    def test_a_sound_install_passes(self) -> None:
        self.run_check()

    def test_the_service_never_runs_as_root(self) -> None:
        self.refused("not root", user="root")

    def test_a_bad_interval(self) -> None:
        self.refused("INTERVAL", interval="2")
        self.refused("INTERVAL", interval="30s")

    def test_a_symbolic_link_in_a_path(self) -> None:
        link = os.path.join(self.top, "link")
        os.symlink(self.app, link)
        self.refused("no symbolic link", app=link)
        self.refused("no symbolic link", app=self.app + "/../app")

    def test_a_writable_file_deep_in_the_code(self) -> None:
        # Found in review: only the top folders were checked, not the modules the gate imports.
        os.chmod(os.path.join(self.app, "autopilot", "gate", "flow.py"), 0o664)
        self.refused("flow.py must be owned by root")

    def test_a_writable_configuration_or_folder_above_it(self) -> None:
        os.chmod(self.config, 0o666)
        self.refused("host.toml must be owned by root")
        os.chmod(self.config, 0o644)
        os.chmod(self.app, 0o775)
        self.refused("app must be owned by root")

    def test_a_symbolic_link_inside_the_code(self) -> None:
        os.symlink("/etc/passwd", os.path.join(self.app, "autopilot", "gate", "evil.py"))
        self.refused("evil.py must be owned by root")

    def test_no_gate_installed_there(self) -> None:
        os.remove(os.path.join(self.app, "autopilot", "__main__.py"))
        self.refused("no installed gate")


if __name__ == "__main__":
    unittest.main()
