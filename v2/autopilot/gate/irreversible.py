"""Lines a change adds that do something that cannot be undone (SPEC §2, class one: deleting data, cloud
resources, history or releases). A change with such a line is merged by the owner, like a migration.

The patterns are v1's (its "destructive" and "irreversible" classes), with two changes found in the
shadow run and its review:

* ``TRUNCATE`` counts only as an upper-case SQL keyword, or as ``truncate table``: v1 took the style
  class ``truncate`` in front-end code for an SQL statement.
* Dropping a column, and ``terraform destroy``, were missing.

Only source files count, and not documentation or tests (an example in a README deletes nothing). The
lines are read from the files themselves, and a line the previous version already had is not the
change's doing.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence

from autopilot.gate.mirror import Change, Mirror

_DOCS_OR_TESTS = re.compile(
    r"(^|/)(docs?|__tests__|tests?|spec|specs|fixtures|__mocks__|e2e)(/|$)|\.(md|mdx|txt|png|jpe?g|gif|webp|svg|ico|lock)$"
    r"|(^|/)test_[^/]*$|\.(test|spec)\.[a-z]+$",
    re.I,
)
_SOURCE = re.compile(
    r"\.(sql|ts|tsx|js|jsx|mjs|cjs|py|go|rs|rb|java|kt|sh|bash|zsh|ps1|bat|cmd|pl|php|yml|yaml|tf|mk|toml)$"
    # Files that run commands without such an extension: build recipes, container files, package scripts.
    r"|(^|/)(Makefile|GNUmakefile|Justfile|Dockerfile[^/]*|Procfile|package\.json|Taskfile[^/]*)$",
    re.I,
)
PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("DROP TABLE/DATABASE/SCHEMA", re.compile(r"\bDROP\s+(TABLE|DATABASE|SCHEMA)\b", re.I)),
    ("DROP COLUMN", re.compile(r"\bDROP\s+COLUMN\b", re.I)),
    ("TRUNCATE", re.compile(r"\bTRUNCATE\s+(TABLE\s+)?[\w.\"`]|(?i:\btruncate\s+table\b)")),
    ("DELETE FROM without WHERE", re.compile(
        r"\bDELETE\s+FROM\s+(\"[^\"]+\"|`[^`]+`|\[[^\]]+\]|\$?\{[^}]+\}|[\w.]+)\s*(;|\"|'|`|\)|$)", re.I)),
    ("deleteMany() without filter", re.compile(r"\bdeleteMany\(\s*(\{\s*(where\s*:\s*\{\s*\}\s*)?\})?\s*\)")),
    ("kubectl delete pvc/pv/namespace",
     re.compile(r"\bkubectl\s+delete\s+(pvc|pv|persistentvolume\w*|ns|namespace)\b", re.I)),
    ("object-store bulk delete", re.compile(r"\baws\s+s3\s+(rm|rb)\b|\bgsutil\s+(rm|rb)\b", re.I)),
    ("terraform destroy", re.compile(r"\bterraform\s+destroy\b", re.I)),
    ("git force-push", re.compile(r"\bgit\s+push\b[^\n]*(--force\b|--force-with-lease\b|\s-f\b)")),
    ("git ref deletion", re.compile(r"\bgit\s+(push\s+\S+\s+--delete|tag\s+-d|branch\s+-D)\b")),
    ("package publish", re.compile(r"\b(npm|pnpm|yarn|cargo|twine)\s+publish\b|\btwine\s+upload\b")),
    ("release/repo mutation", re.compile(
        r"\bgh\s+(release\s+(create|delete)|repo\s+(delete|edit|archive)|api\s+-X\s+(DELETE|PUT|PATCH))\b")),
)  # fmt: skip
MAX_SCAN_BYTES = 20 * 1024 * 1024


# Scripts, build recipes and pipeline files run as they are, wherever they sit (a cleanup script under
# tests/ runs in CI just the same); the documentation-and-tests exception is for program code only.
_RUNNABLE = re.compile(
    r"\.(sh|bash|zsh|ps1|bat|cmd|yml|yaml|mk|tf)$"
    r"|(^|/)(Makefile|GNUmakefile|Justfile|Dockerfile[^/]*|Procfile|package\.json|Taskfile[^/]*)$"
    r"|(^|/)(bin|scripts?)/[^/.]+$",
    re.I,
)


def scanned(path: str) -> bool:
    if _RUNNABLE.search(path):
        return True
    return bool(_SOURCE.search(path)) and not _DOCS_OR_TESTS.search(path)


_MIGRATION_JS = re.compile(r"(^|/)migrations?/[^/]+\.(ts|tsx|js|jsx|mjs|cjs)$", re.I)
_DOWN_METHOD_START = re.compile(
    r"^\s*(?:(?:public|private|protected)\s+)?(?:export\s+)?(?:async\s+)?(?:function\s+)?down\s*\([^)]*\)(?:\s*:\s*[^{]+)?\s*\{"
)
_ROLLBACK_SAFE_LABELS = frozenset({"DROP TABLE/DATABASE/SCHEMA", "DROP COLUMN"})


def _strip_migration_down(lines: Sequence[str]) -> list[str]:
    """Return added lines outside a JS/TS migration's ``down()`` rollback method.

    Forward-only additive migrations (``CREATE TABLE`` / ``ADD COLUMN`` in ``up()``) conventionally
    include ``DROP TABLE`` / ``DROP COLUMN`` in ``down()``. Only balanced ``down(...) { ... }``
    blocks are stripped; anything in ``up()`` or outside a balanced ``down()`` is kept verbatim.
    """
    kept: list[str] = []
    in_down = False
    depth = 0
    for line in lines:
        if not in_down and _DOWN_METHOD_START.match(line):
            in_down = True
            depth = line.count("{") - line.count("}")
            if depth <= 0:
                in_down = False
                depth = 0
            continue
        if in_down:
            depth += line.count("{") - line.count("}")
            if depth <= 0:
                in_down = False
                depth = 0
            continue
        kept.append(line)
    return kept


def scan(added: Mapping[str, Sequence[str]]) -> list[str]:
    """``path: what`` for every kind of irreversible line in each scanned file (at most 20)."""
    found: list[str] = []
    for path, lines in sorted(added.items()):
        if not scanned(path):
            continue
        # Also the added lines read as one text: a command or statement wrapped over several lines.
        joined = " ".join(line.rstrip("\\").strip() for line in lines)
        forward_lines = _strip_migration_down(lines) if _MIGRATION_JS.search(path) else lines
        forward_joined = (
            " ".join(line.rstrip("\\").strip() for line in forward_lines) if forward_lines is not lines else joined
        )
        for label, pattern in PATTERNS:
            target_lines = forward_lines if label in _ROLLBACK_SAFE_LABELS else lines
            target_joined = forward_joined if label in _ROLLBACK_SAFE_LABELS else joined
            hit = any(pattern.search(line) for line in target_lines) or pattern.search(target_joined)
            if hit and f"{path}: {label}" not in found:
                found.append(f"{path}: {label}")
    return found[:20]


def unreadable(changes: Sequence[Change]) -> list[str]:
    """Changes whose effect is not in any line: a new symbolic link (it may point at a dangerous file
    under a name something runs) and a submodule moved to other code nobody here has read."""
    out = []
    for change in changes:
        if change.status == "D":
            continue
        if change.new_mode == "120000" and change.old_mode != "120000":
            out.append(f"{change.path}: a new symbolic link")
        elif change.new_mode == "160000":
            out.append(f"{change.path}: a submodule change")
    return out[:20]


def added_lines(mirror: Mirror, changes: Sequence[Change]) -> dict[str, list[str]]:
    """The lines each scanned file gains, read from the blobs (not from diff text)."""
    # A submodule entry names a commit, not a file: there is nothing to read.
    present = [c for c in changes if c.status != "D" and c.new_mode != "160000" and scanned(c.path)]
    wanted = [c.new_blob for c in present] + [c.old_blob for c in present if c.status != "A" and c.old_mode != "160000"]
    blobs = mirror.blobs(wanted, max_total_bytes=MAX_SCAN_BYTES)
    out: dict[str, list[str]] = {}
    for change in present:
        new = _text(blobs[change.new_blob]).split("\n")
        # A file that becomes executable may now be run as a whole: every line of it counts as new.
        made_runnable = change.new_mode == "100755" and change.old_mode != "100755"
        old = (
            _text(blobs[change.old_blob]).split("\n")
            if change.status != "A" and change.old_mode != "160000" and not made_runnable
            else []
        )
        allowance = Counter(line.rstrip("\r") for line in old)
        lines = []
        for line in (item.rstrip("\r") for item in new):
            if allowance[line] > 0:
                allowance[line] -= 1
            else:
                lines.append(line)
        out[change.path] = lines
    return out


def _text(data: bytes) -> str:
    """A file's text: UTF-16 when it says so (a byte-order mark), otherwise UTF-8."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    return data.decode("utf-8", "replace")
