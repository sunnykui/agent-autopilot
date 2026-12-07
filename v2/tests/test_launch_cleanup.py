"""The root-side launcher's cleanup of a run home: what a hostile run leaves behind cannot stop it or escape it.

``install/launch.py`` runs as root and removes trees an unprivileged user filled. A directory the user made
unreadable, a link to somewhere else, a very deep chain and a pipe must each be removed (or at worst left in the
root-only trash for a later retry), never followed out of the tree, and never crash the launcher. The real launcher
is exercised under real users by ``install/probe_launcher.py``; here the function is run on its own.
"""

from __future__ import annotations

import importlib.util
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

_path = Path(__file__).parent.parent / "install" / "launch.py"
_spec = importlib.util.spec_from_file_location("launch", _path)
assert _spec is not None and _spec.loader is not None
launch = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(launch)


def make_deep(top: Path, depth: int) -> None:
    """A chain of ``depth`` nested directories, built with relative steps (the full path is far too long)."""
    here = os.open(top, os.O_RDONLY)
    try:
        for _ in range(depth):
            os.mkdir("d", dir_fd=here)
            nxt = os.open("d", os.O_RDONLY, dir_fd=here)
            os.close(here)
            here = nxt
        (Path(f"/proc/self/fd/{here}") / "leaf").write_text("x")
    finally:
        os.close(here)


class RemoveTreeTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.outside = self.root / "outside"
        self.outside.mkdir()
        (self.outside / "precious").write_text("keep me")
        self.home = self.root / "run.home"
        self.home.mkdir()

    def remove(self) -> bool:
        gone = bool(launch.remove_tree(str(self.home)))
        if not gone:  # make the temporary directory removable again for the test's own cleanup
            subprocess.run(["chmod", "-R", "u+rwx", str(self.home)], check=False, capture_output=True)
        return gone

    def test_an_unreadable_directory_does_not_stop_the_cleanup(self) -> None:
        for mode in (0o000, 0o500):
            with self.subTest(mode=oct(mode)):
                locked = self.home / f"locked-{mode:o}"
                (locked / "inner" / "deeper").mkdir(parents=True)
                (locked / "inner" / "file").write_text("x")
                locked.chmod(mode)
        self.assertTrue(self.remove())
        self.assertFalse(self.home.exists())

    def test_a_link_out_of_the_tree_is_removed_not_followed(self) -> None:
        (self.home / "to-file").symlink_to(self.outside / "precious")
        (self.home / "to-dir").symlink_to(self.outside)
        (self.home / "sub").mkdir()
        (self.home / "sub" / "up").symlink_to("../../outside")
        self.assertTrue(self.remove())
        self.assertTrue((self.outside / "precious").exists())
        self.assertEqual((self.outside / "precious").read_text(), "keep me")

    def test_a_locked_directory_holding_a_link_out_leaves_the_target_alone(self) -> None:
        (self.home / "lock").mkdir()
        (self.home / "lock" / "out").symlink_to(self.outside)
        (self.home / "lock").chmod(0o000)
        self.assertTrue(self.remove())
        self.assertEqual((self.outside / "precious").read_text(), "keep me")
        self.assertEqual(stat.S_IMODE(self.outside.stat().st_mode) & 0o700, 0o700)  # not chmod-ed through the link

    def test_a_very_deep_tree_is_removed(self) -> None:
        make_deep(self.home, 3000)
        self.assertTrue(self.remove())
        self.assertFalse(self.home.exists())

    def test_a_pipe_where_a_file_would_be_does_not_hang_or_survive(self) -> None:
        os.mkfifo(self.home / "pipe")
        (self.home / "dir").mkdir()
        os.mkfifo(self.home / "dir" / "pipe2")
        self.assertTrue(self.remove())
        self.assertFalse(self.home.exists())

    def test_nothing_to_remove_is_fine(self) -> None:
        self.assertTrue(launch.remove_tree(str(self.root / "never-existed")))


if __name__ == "__main__":
    unittest.main()
