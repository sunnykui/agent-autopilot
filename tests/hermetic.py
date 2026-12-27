"""Keeps the test suite away from the live host: no test may open or create a file under the gate's live folders.

A test that builds a ledger, a mirror or a cache without saying where would otherwise use the host's own
(v1's tripped real brake turned merge tests red). ``install`` wraps the ways Python opens files and databases;
``tests/__init__.py`` calls it, so every test run has it.
"""

from __future__ import annotations

import builtins
import io
import os
import sqlite3

LIVE_ROOTS = ("/var/lib/ap2", "/var/cache/ap2-deps", "/etc/autopilot")
_installed = False


def is_live(path: object) -> bool:
    """Whether ``path`` is one of the live folders or inside one (files given as numbers are never live)."""
    if isinstance(path, int):
        return False
    try:
        text = os.path.normpath(os.path.abspath(os.fsdecode(path)))  # type: ignore[arg-type]
    except TypeError:
        return False
    return any(text == root or text.startswith(root + "/") for root in LIVE_ROOTS)


class LivePath(AssertionError):
    """A test reached for the live host's files."""


def _guard(path: object) -> None:
    if is_live(path):
        raise LivePath(f"a test touched the live host path {path!r}: use a temporary folder")


def install() -> None:
    global _installed
    if _installed:
        return
    _installed = True
    real_open, real_io_open, real_os_open, real_connect = builtins.open, io.open, os.open, sqlite3.connect

    def guarded_open(file, *args, **kwargs):  # type: ignore[no-untyped-def]
        _guard(file)
        return real_open(file, *args, **kwargs)

    def guarded_io_open(file, *args, **kwargs):  # type: ignore[no-untyped-def]
        _guard(file)
        return real_io_open(file, *args, **kwargs)

    def guarded_os_open(path, *args, **kwargs):  # type: ignore[no-untyped-def]
        _guard(path)
        return real_os_open(path, *args, **kwargs)

    def guarded_connect(database, *args, **kwargs):  # type: ignore[no-untyped-def]
        _guard(database)
        return real_connect(database, *args, **kwargs)

    builtins.open = guarded_open
    io.open = guarded_io_open
    os.open = guarded_os_open
    sqlite3.connect = guarded_connect
