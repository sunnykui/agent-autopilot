"""Notifier that runs a command the owner configured, with the notice on its standard input."""

from __future__ import annotations

import logging
import subprocess
from dataclasses import dataclass

from autopilot.kernel.interfaces import Notice

_LOG = logging.getLogger("autopilot.notify")
MAX_MESSAGE_BYTES = 8000


@dataclass
class CommandNotifier:
    command: tuple[str, ...]
    timeout_seconds: int = 30
    name: str = "command"

    def __post_init__(self) -> None:
        if not self.command or not all(isinstance(part, str) and part for part in self.command):
            raise ValueError("notifier command: a non-empty list of arguments")
        if not 1 <= self.timeout_seconds <= 600:
            raise ValueError("notifier command: timeout_seconds between 1 and 600")

    def notify(self, notice: Notice) -> None:
        message = f"{notice.title}\n\n{notice.body}\n".encode()[:MAX_MESSAGE_BYTES].decode("utf-8", "ignore").encode()
        try:
            done = subprocess.run(
                list(self.command), input=message, capture_output=True, timeout=self.timeout_seconds, check=False
            )
        except (OSError, subprocess.SubprocessError) as error:
            _LOG.warning("notifier command %s failed for %s: %s", self.command[0], notice.dedupe_key,
                         type(error).__name__)
            return
        if done.returncode != 0:
            _LOG.warning("notifier command %s exited %d for %s (%d bytes on stderr, not logged)", self.command[0],
                         done.returncode, notice.dedupe_key, len(done.stderr))  # fmt: skip
