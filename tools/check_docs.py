"""Deterministic documentation check for tracked and untracked Markdown files.

Verifies two invariants without embedding private words in this public repo:
1. Relative Markdown links resolve to existing files on disk.
2. No hardcoded local home paths (``/Users/<name>`` or ``/home/<name>``) appear in prose.

Fenced code blocks and inline code spans are ignored so examples stay flexible.
Exit code 1 with one line per finding.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

_FENCE = re.compile(r"^\s*(```+|~~~+)")
_INLINE_CODE = re.compile(r"`[^`]*`")
_LINK = re.compile(
    r"\]\(\s*(?:<([^>\n]*)>|((?:[^\s()]|\([^()]*\))*))"
    r'(?:\s+["\'][^\n]*?["\'])?\s*\)'
)
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_LOCAL_HOME = re.compile(r"/(?:Users|home)/[^/\s<>\"'`]+")


def markdown_files(root: Path) -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=root,
        capture_output=True,
        check=True,
    ).stdout
    result: list[Path] = []
    for raw in out.decode("utf-8").split("\0"):
        if raw.endswith(".md"):
            path = root / raw
            if path.is_file():
                result.append(path)
    return sorted(result)


def check_file(path: Path, root: Path) -> list[str]:
    problems: list[str] = []
    rel = path.relative_to(root)
    text = path.read_text(encoding="utf-8")
    in_fence = False
    fence_char = ""
    for lineno, line in enumerate(text.splitlines(), 1):
        fence_match = _FENCE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
            elif marker[0] == fence_char:
                in_fence = False
                fence_char = ""
            continue
        if in_fence:
            continue
        stripped = _INLINE_CODE.sub("", line)
        if _LOCAL_HOME.search(stripped):
            problems.append(f"{rel}:{lineno}: hardcoded local home path in Markdown prose")
        for match in _LINK.finditer(stripped):
            target = match.group(1) if match.group(1) is not None else match.group(2)
            if not target or target.startswith(("#", "//", "/")) or _SCHEME.match(target):
                continue
            target_path = unquote(target.split("#", 1)[0])
            if not target_path:
                continue
            resolved = path.parent / target_path
            if not resolved.exists():
                problems.append(f"{rel}:{lineno}: broken relative link -> {target_path}")
    return problems


def findings(files: list[Path], root: Path) -> list[str]:
    problems: list[str] = []
    for path in files:
        problems.extend(check_file(path, root))
    return problems


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    problems = findings(markdown_files(root), root)
    for line in problems:
        print(line)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
