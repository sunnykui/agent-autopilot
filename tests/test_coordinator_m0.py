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

    def test_independent_admin_commands_backup_health_and_disabled_restore(self) -> None:
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            target = root / "restore"
            backup = root / "snapshot.db"
            binding = root / "binding.json"
            binding.write_text(
                json.dumps(
                    {
                        "tenant": "offline",
                        "app": "test",
                        "owner": "owner",
                        "chat": "local",
                        "since": 1,
                        "bot": "bot",
                        "allowed": ["synthetic"],
                    }
                )
            )
            binding.chmod(0o600)

            def run(action: str, *extra: str, home: Path = state) -> subprocess.CompletedProcess[str]:
                args = [sys.executable, "-m", "autopilot.coordinator", action, "--state", str(home)]
                if action not in ("replay", "health"):
                    args += ["--binding", str(binding)]
                return subprocess.run(
                    args + list(extra),
                    input=json.dumps({"message": "1", "sent_ms": 1, "text": "synthetic"}),
                    text=True,
                    capture_output=True,
                    timeout=10,
                )

            self.assertEqual(run("replay").returncode, 0)
            self.assertEqual(run("health").returncode, 1)
            self.assertEqual(json.loads(run("status").stdout)["waiting"], 1)
            self.assertEqual(run("backup", "--file", str(backup)).returncode, 0)
            self.assertEqual(run("restore", "--file", str(backup), home=target).returncode, 0)
            self.assertTrue(json.loads(run("status", home=target).stdout)["frozen"])
            self.assertEqual(run("disable").returncode, 0)
            self.assertTrue(json.loads(run("status").stdout)["frozen"])
            self.assertEqual(run("serve").returncode, 2)
            self.assertNotIn("synthetic", run("export").stdout)
            self.assertNotIn("owner", run("export").stdout)
            binding.chmod(0o644)
            self.assertNotEqual(run("status").returncode, 0)
