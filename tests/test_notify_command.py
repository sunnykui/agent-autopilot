"""The owner's own notifier command: argument list, message on standard input, never a shell, never raises."""

from __future__ import annotations

import logging
import tempfile
import unittest
from pathlib import Path

from autopilot.kernel.interfaces import Notice
from autopilot.plugins.notify_command import MAX_MESSAGE_BYTES, CommandNotifier


class CommandNotifierTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name) / "out"

    def notifier(self, script: str, timeout_seconds: int = 30) -> CommandNotifier:
        return CommandNotifier(("sh", "-c", script, "x", str(self.out)), timeout_seconds)

    def test_the_message_is_the_title_then_the_body_on_standard_input(self) -> None:
        self.notifier('cat > "$1"').notify(Notice("k", "o/r#1: waiting", "why\nand how"))
        self.assertEqual(self.out.read_text(), "o/r#1: waiting\n\nwhy\nand how\n")

    def test_nothing_in_a_notice_is_run_as_a_command(self) -> None:
        evil = f"$(touch {self.out}.pwned); `touch {self.out}.pwned`; touch {self.out}.pwned"
        self.notifier('cat > "$1"').notify(Notice("k", evil, evil))
        self.assertFalse(Path(f"{self.out}.pwned").exists())
        self.assertIn(evil, self.out.read_text())

    def test_failures_are_logged_and_never_raised(self) -> None:
        cases = {
            "exit": self.notifier("echo no >&2; exit 3"),
            "hang": self.notifier("sleep 30", timeout_seconds=1),
            "missing": CommandNotifier(("/nonexistent/tell-owner",)),
        }
        for label, notifier in cases.items():
            with self.assertLogs("autopilot.notify", level=logging.WARNING) as logged:
                notifier.notify(Notice("key", "t", "b"))
            self.assertIn("key", logged.output[0], label)

    def test_a_long_message_is_cut(self) -> None:
        self.notifier('cat > "$1"').notify(Notice("k", "t", "x" * 100_000))
        self.assertEqual(len(self.out.read_bytes()), MAX_MESSAGE_BYTES)

    def test_a_cut_never_splits_a_character(self) -> None:
        self.notifier('cat > "$1"').notify(Notice("k", "t", "\u2026" * 5000))  # 3 bytes each
        data = self.out.read_bytes()
        data.decode("utf-8")  # strict: raises on half a character
        self.assertLessEqual(len(data), MAX_MESSAGE_BYTES)

    def test_the_log_never_holds_the_command_line_or_a_secret_the_tool_printed(self) -> None:
        secret = "ghp_" + "a" * 36
        timeout = CommandNotifier(("sleep", "30", "--token=hook-" + "z" * 20), timeout_seconds=1)
        with self.assertLogs("autopilot.notify", level=logging.WARNING) as logged:
            timeout.notify(Notice("key", "t", "b"))
            self.notifier(f"echo {secret} >&2; exit 3").notify(Notice("key", "t", "b"))
        text = "\n".join(logged.output)
        self.assertNotIn("hook-zzzz", text)
        self.assertNotIn(secret, text)

    def test_a_bad_command_is_refused_when_configured(self) -> None:
        for command, timeout in (((), 30), (("", "a"), 30), (("tell",), 0), (("tell",), 9999)):
            with self.assertRaises(ValueError):
                CommandNotifier(command, timeout_seconds=timeout)


if __name__ == "__main__":
    unittest.main()
