"""File locks shared by the gate's processes (the scheduler and its ticket workers)."""

from __future__ import annotations

import contextlib
import fcntl
import os
import time
from collections.abc import Iterator
from pathlib import Path


class Busy(Exception):
    """Someone else holds the lock (and the caller would not wait, or not that long)."""


@contextlib.contextmanager
def held(path: Path, *, wait: float | None = None, poll: float = 0.2) -> Iterator[None]:
    """Hold the lock at ``path`` for the ``with`` block."""
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        deadline = None if wait is None else time.monotonic() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait is None else fcntl.LOCK_NB))
                break
            except BlockingIOError:
                if deadline is None or time.monotonic() >= deadline:
                    raise Busy(str(path)) from None
                time.sleep(poll)
        yield
    finally:
        os.close(fd)  # releases the lock


def is_held(path: Path) -> bool:
    """Whether another holder has the lock right now (a snapshot: it may change at once)."""
    try:
        with held(path, wait=0):
            return False
    except Busy:
        return True
