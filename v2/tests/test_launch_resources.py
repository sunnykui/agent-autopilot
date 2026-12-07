"""Rooms run below the rest of the host (install/launch.py): v1 learned on a host with CPU steal that heavy
runs at normal priority starve the dispatcher and the machine."""

from __future__ import annotations

import unittest
from pathlib import Path

LAUNCH = Path(__file__).resolve().parent.parent / "install" / "launch.py"


class RoomResourcesTest(unittest.TestCase):
    def test_every_room_is_niced_and_weighted_below_the_host(self) -> None:
        text = LAUNCH.read_text(encoding="utf-8")
        for setting in ('"Nice=10"', '"CPUWeight=50"', '"IOWeight=50"', "MemoryMax=", "TasksMax=", '"MemorySwapMax=0"'):
            with self.subTest(setting=setting):
                self.assertIn(setting, text)


if __name__ == "__main__":
    unittest.main()
