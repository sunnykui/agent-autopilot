"""Notifier that appends notices to a file, one JSON line each, once per cause.

The simplest channel: the daily digest and other channels can be built on top of it.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path

from autopilot.kernel.interfaces import Notice


@dataclass
class LogNotifier:
    path: Path
    name: str = "log"

    def notify(self, notice: Notice) -> None:
        seen = set()
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                try:
                    seen.add(json.loads(line).get("key"))
                except json.JSONDecodeError:
                    continue
        if notice.dedupe_key in seen:
            return
        entry: dict[str, object] = {"at": int(time.time()), "key": notice.dedupe_key, "title": notice.title,
                                    "body": notice.body, "urgent": notice.urgent}  # fmt: skip
        if notice.html:  # the mailer sends it as the mail's body (install/notify_mail.py)
            entry["html"] = notice.html
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
