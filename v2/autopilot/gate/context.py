"""A repository's own context: the files that hold its working rules and the rubrics its CI review appl"""

from __future__ import annotations

import fnmatch
import posixpath
from collections.abc import Sequence

from autopilot.gate.mirror import GitError, Mirror

MAX_FILES = 40  # more declared files than this is a declaration error, not a context to hand anyone


def resolve(mirror: Mirror, commit: str, patterns: Sequence[str]) -> list[str]:
    """The regular files at ``commit`` that ``patterns`` name, in declaration order, each once."""
    found: list[str] = []
    for pattern in patterns:
        pattern = pattern.strip().strip("/")
        if not pattern:
            continue
        try:
            if not any(ch in pattern for ch in "*?["):
                if mirror.file_blob(commit, pattern) and pattern not in found:
                    found.append(pattern)
                continue
            folder, name = posixpath.split(pattern)
            if any(ch in folder for ch in "*?["):
                continue  # one directory only: a recursive glob would hand over a tree, not a rule file
            entries = mirror.list_dir(commit, folder) if folder else []
        except (GitError, OSError):
            continue
        for path, _oid in sorted(entries):
            if fnmatch.fnmatch(posixpath.basename(path), name) and path not in found:
                found.append(path)
    return found[:MAX_FILES]


def listing(paths: Sequence[str]) -> str:
    """The paths as one line each, for a prompt."""
    return "\n".join(f"- {p}" for p in paths)
