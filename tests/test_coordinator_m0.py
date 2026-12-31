"""Public text and intake checks at the installed coordination boundary."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest


class OfflineIntake(unittest.TestCase):
    def test_fresh_process_can_find_same_durable_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            command = [sys.executable, "-m", "autopilot.coordinator", "replay", "--state", tmp]
            event = json.dumps({"message": "msg1", "text": "研究这个已知问题，给证据", "sent_ms": 17})
            first = subprocess.run(command, input=event, capture_output=True, text=True, check=False)
            self.assertEqual(first.returncode, 0, first.stderr)
            second = subprocess.run(command, input=event, capture_output=True, text=True, check=True)
            result = json.loads(first.stdout)
            self.assertRegex(result["task"], r"^S-\d{6,}$")
            self.assertFalse(result["duplicate"])
            self.assertEqual(result["state"], "queued")
            self.assertEqual(json.loads(second.stdout), dict(result, duplicate=True))

    def test_unknown_command_is_not_a_task(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            command = [sys.executable, "-m", "autopilot.coordinator", "replay", "--state", tmp]
            event = json.dumps({"message": "msg1", "text": "取消 S-900001", "sent_ms": 17})
            first = subprocess.run(command, input=event, capture_output=True, text=True, check=False)
            self.assertNotEqual(first.returncode, 0)
            self.assertIn("unknown task", first.stderr)
