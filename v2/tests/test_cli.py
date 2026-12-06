"""The command line: one scheduler per ledger."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from autopilot.__main__ import _hold_lock


class LockTest(unittest.TestCase):
    def test_a_second_scheduler_on_the_same_ledger_is_refused(self) -> None:
        # Found in review: a second `run` would have destroyed the rooms the first one was using.
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "ledger.db"
            first = _hold_lock(ledger)
            self.assertIsNotNone(first)
            self.assertIsNone(_hold_lock(ledger))
            assert first is not None
            first.close()
            again = _hold_lock(ledger)
            self.assertIsNotNone(again)
            assert again is not None
            again.close()


if __name__ == "__main__":
    unittest.main()
