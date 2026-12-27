"""Notifier that appends notices to a file, one JSON line each, once per cause."""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from autopilot.kernel import locks
from autopilot.kernel.interfaces import Notice


@dataclass
class LogNotifier:
    path: Path
    name: str = "log"
    _seen: set[str] = field(default_factory=set, init=False, repr=False)
    _offset: int = field(default=0, init=False, repr=False)
    _inode: int | None = field(default=None, init=False, repr=False)
    _guard: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def _sync_locked(self) -> None:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            self._seen.clear()
            self._offset = 0
            self._inode = None
            return
        if self._inode != st.st_ino or st.st_size < self._offset:
            self._seen.clear()
            self._offset = 0
            self._inode = st.st_ino
        if st.st_size == self._offset:
            return
        with self.path.open("rb") as handle:
            handle.seek(self._offset)
            chunk = handle.read()
            self._offset = handle.tell()
        for raw_line in chunk.splitlines():
            try:
                key = json.loads(raw_line.decode("utf-8", "replace")).get("key")
            except json.JSONDecodeError:
                continue
            if isinstance(key, str):
                self._seen.add(key)

    def notify(self, notice: Notice) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock_file = self.path.parent / f".{self.path.name}.lock"
        with self._guard, locks.held(lock_file):
            self._sync_locked()
            if notice.dedupe_key in self._seen:
                return
            entry: dict[str, object] = {
                "at": int(time.time()),
                "key": notice.dedupe_key,
                "title": notice.title,
                "body": notice.body,
                "urgent": notice.urgent,
            }
            if notice.html:
                entry["html"] = notice.html
            encoded = (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8")
            with self.path.open("ab") as handle:
                handle.write(encoded)
                handle.flush()
                self._offset = handle.tell()
                self._inode = self.path.stat().st_ino
            self._seen.add(notice.dedupe_key)
