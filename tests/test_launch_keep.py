"""The launcher keeps a prepared dependency tree (install/launch.py ``keep``): it copies the tree through the
descriptor it checked, so the copy program must be handed that descriptor (2026-12-08: it was not, and every keep
failed with ``cp: cannot stat '/proc/self/fd/N/.'``, so no new tree reached the cache)."""

from __future__ import annotations

import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any

LAUNCH = Path(__file__).resolve().parent.parent / "install" / "launch.py"


def _launcher() -> Any:
    spec = importlib.util.spec_from_file_location("autopilot_launch_under_test", LAUNCH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class KeepCopiesThroughTheCheckedDescriptorTest(unittest.TestCase):
    def test_a_tree_opened_by_descriptor_is_copied_into_the_cache(self) -> None:
        launch = _launcher()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tree = root / "run" / "node_modules" / ".bin"
            tree.mkdir(parents=True)
            (tree / "tool").write_text("#!/bin/sh\n")
            cache = root / "cache"
            cache.mkdir()
            deps = {"dir": str(cache), "max_bytes": 10_000_000, "max_entries": 8, "max_age_days": 30}
            key = "a" * 64
            fd = os.open(root / "run", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                self.assertEqual(launch._keep_from(deps, key, str(cache / key), fd), 0)
            finally:
                os.close(fd)
            self.assertEqual((cache / key / "node_modules" / ".bin" / "tool").read_text(), "#!/bin/sh\n")


if __name__ == "__main__":
    unittest.main()
