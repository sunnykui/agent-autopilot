"""Notifier that runs a command the owner configured, with the notice on its standard input.

For wiring a chat command-line tool later without changing the gate::

    notifier_command = { plugin = "autopilot.plugins.notify_command:CommandNotifier",
                         command = ["/usr/local/bin/say-to-owner", "--channel", "autopilot"], timeout_seconds = 30 }

The command is a list of arguments, never a shell line: nothing in a notice is ever interpreted. The first
line it reads is the title, then an empty line, then the body. A command that fails, hangs or is missing is
logged and the notice is dropped for this channel (the other channels and the ledger still have it): a broken
chat tool must not stop the gate.
"""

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
        # Cut on a character boundary: a reader that insists on valid UTF-8 must not choke on half a character.
        message = f"{notice.title}\n\n{notice.body}\n".encode()[:MAX_MESSAGE_BYTES].decode("utf-8", "ignore").encode()
        try:
            done = subprocess.run(
                list(self.command), input=message, capture_output=True, timeout=self.timeout_seconds, check=False
            )
        except (OSError, subprocess.SubprocessError) as error:
            # Not str(error): a timeout's text holds the whole command line, which may carry a token or a webhook.
            _LOG.warning("notifier command %s failed for %s: %s", self.command[0], notice.dedupe_key,
                         type(error).__name__)
            return
        if done.returncode != 0:
            # What the tool printed is not logged: it may echo the token or webhook it was given (plugins may not
            # use the kernel's redaction, so nothing of it is kept; run the command by hand to see it).
            _LOG.warning("notifier command %s exited %d for %s (%d bytes on stderr, not logged)", self.command[0],
                         done.returncode, notice.dedupe_key, len(done.stderr))  # fmt: skip
