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


class KeepSourceTest(unittest.TestCase):
    """cmd_keep copies as root from a directory the room's user controls: it must copy what it checked."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        (self.home / ".gate-deps" / "k").mkdir(parents=True)
        (self.home / ".gate-deps" / "k" / "f").write_text("x")
        self.secret = self.root / "secret"
        self.secret.mkdir()
        (self.secret / "token").write_text("s")

    def test_a_link_swapped_in_for_the_tree_is_refused_not_followed(self) -> None:
        (self.home / ".gate-deps" / "k" / "f").unlink()
        (self.home / ".gate-deps" / "k").rmdir()
        (self.home / ".gate-deps" / "k").symlink_to(self.secret)
        with self.assertRaises(launch.Refused):
            launch.open_run_dir(str(self.home), (".gate-deps", "k"), os.getuid())

    def test_the_descriptor_names_the_checked_directory_even_after_a_swap(self) -> None:
        fd = launch.open_run_dir(str(self.home), (".gate-deps", "k"), os.getuid())
        self.addCleanup(os.close, fd)
        moved = self.home / ".gate-deps" / "old"
        (self.home / ".gate-deps" / "k").rename(moved)
        (self.home / ".gate-deps" / "k").symlink_to(self.secret)
        self.assertEqual(os.listdir(f"/proc/self/fd/{fd}"), ["f"])

    def test_a_directory_of_someone_else_is_refused(self) -> None:
        with self.assertRaises(launch.Refused):
            launch.open_run_dir(str(self.home), (".gate-deps", "k"), os.getuid() + 1)

    def test_a_kept_tree_carries_the_time_of_keeping_not_the_room_s_time(self) -> None:
        old = self.home / ".gate-deps" / "k"
        os.utime(old, (1, 1))
        cache = self.root / "cache"
        cache.mkdir()
        deps = {"dir": str(cache), "max_bytes": 10**6, "max_entries": 5}
        fd = os.open(old, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)  # as keep calls it: by descriptor
        try:
            launch._keep_from(deps, "k", str(cache / "k"), fd)
        finally:
            os.close(fd)
        self.assertGreater((cache / "k").stat().st_mtime, 10**9)
        self.assertEqual((cache / "k" / "f").read_text(), "x")


if __name__ == "__main__":
    unittest.main()
