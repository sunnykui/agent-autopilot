"""A repository's own context: the files that hold its working rules and the rubrics its CI review applies.

Which files these are is a fact of each repository (options ``context.rules`` and ``context.rubrics``), never
written into the gate's code. This module only resolves the declared paths and globs at a commit; what is done
with them (the analyst reads them in full, the writer self-checks against them, the reviewers judge with them)
belongs to the steps that use them.
"""

from __future__ import annotations

import fnmatch
import posixpath
from collections.abc import Sequence

from autopilot.gate.mirror import GitError, Mirror

MAX_FILES = 40  # more declared files than this is a declaration error, not a context to hand anyone


def resolve(mirror: Mirror, commit: str, patterns: Sequence[str]) -> list[str]:
    """The regular files at ``commit`` that ``patterns`` name, in declaration order, each once. A pattern is a path,
    or a glob whose wildcards stay inside one directory (``docs/rules/*.md``). Absent files are skipped: a
    repository may declare a convention file it does not have (the default ``CLAUDE.md``)."""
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
