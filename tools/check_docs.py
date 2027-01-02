"""Deterministic documentation check for tracked and untracked Markdown files.

Verifies two invariants without embedding private words in this public repo:

1. Relative links resolve to existing files inside the repository: inline links and images,
   reference definitions (``[label]: target``) and HTML ``href`` / ``src`` attributes. A target that
   starts with ``/`` is resolved from the repository root, as the code host renders it.
2. No hardcoded local home path (``/Users/<name>``, ``/home/<name>``, ``C:\\Users\\<name>``).
   In prose every name is reported. In inline code and fenced blocks, where examples live, a
   placeholder name (``alice``, ``USER``, ``$USER``, ``{name}``, ...) passes and a real one is reported.

Links are not looked for inside code. Fences follow CommonMark: a block closes only on a fence of the
same character, at least as long as the one that opened it, with nothing after it; a fence left open
is reported, since it would hide the rest of the file. URLs and one-line HTML comments are skipped.
Indented (four-space) code blocks are not recognised and are read as prose.

Exit code 1 with one line per finding.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

_QUOTE = re.compile(r"^(?: {0,3}> ?)+")
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_INLINE_CODE = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)")
_COMMENT = re.compile(r"<!--.*?-->")
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s<>\"'`)]+")
_LINK = re.compile(
    r"\]\(\s*(?:<([^>\n]*)>|((?:[^\s()]|\([^()]*\))*))"
    r'(?:\s+["\'][^\n]*?["\'])?\s*\)'
)
_REFERENCE = re.compile(r"^ {0,3}\[[^\]\n]+\]:\s*(?:<([^>\n]*)>|(\S+))")
_ATTRIBUTE = re.compile(r"""\b(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.IGNORECASE)
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_LOCAL_HOME = re.compile(r"(?:/(?:Users|home)/|\b[A-Za-z]:\\Users\\)([^/\\\s<>\"'`]+)")
_PLACEHOLDER_NAMES = frozenset({"alice", "bob", "example", "name", "user", "username", "you"})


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


def _is_placeholder(name: str) -> bool:
    return name.startswith(("$", "{", "%")) or name.isupper() or name.lower() in _PLACEHOLDER_NAMES


def _real_home_in_code(code: str) -> bool:
    return any(not _is_placeholder(m.group(1)) for m in _LOCAL_HOME.finditer(_URL.sub("", code)))


def _link_problem(target: str, path: Path, root: Path) -> str | None:
    if not target or target.startswith(("#", "//")) or _SCHEME.match(target):
        return None
    target_path = unquote(target.split("#", 1)[0])
    if not target_path:
        return None
    base = root if target_path.startswith("/") else path.parent
    resolved = (base / target_path.lstrip("/")).resolve()
    if not resolved.is_relative_to(root.resolve()):
        return f"link leaves the repository -> {target_path}"
    if not resolved.exists():
        return f"broken relative link -> {target_path}"
    return None


def check_file(path: Path, root: Path) -> list[str]:
    problems: list[str] = []
    rel = path.relative_to(root)
    text = path.read_text(encoding="utf-8")
    fence = ""  # the marker that opened the current block, or "" outside one
    fence_line = 0
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = _QUOTE.sub("", raw)
        fence_match = _FENCE.match(line)
        if fence:
            closes = (
                fence_match is not None
                and fence_match.group(1)[0] == fence[0]
                and len(fence_match.group(1)) >= len(fence)
                and not fence_match.group(2).strip()
            )
            if closes:
                fence = ""
            elif _real_home_in_code(line):
                problems.append(f"{rel}:{lineno}: hardcoded local home path in Markdown code")
            continue
        if fence_match:
            fence = fence_match.group(1)
            fence_line = lineno
            continue

        line = _COMMENT.sub("", line)
        if any(_real_home_in_code(m.group(2)) for m in _INLINE_CODE.finditer(line)):
            problems.append(f"{rel}:{lineno}: hardcoded local home path in Markdown code")
        prose = _INLINE_CODE.sub("", line)
        if _LOCAL_HOME.search(_URL.sub("", prose)):
            problems.append(f"{rel}:{lineno}: hardcoded local home path in Markdown prose")

        targets: list[str] = []
        for pattern in (_LINK, _REFERENCE, _ATTRIBUTE):
            for match in pattern.finditer(prose):
                targets.append(match.group(1) if match.group(1) is not None else match.group(2))
        for target in targets:
            problem = _link_problem(target, path, root)
            if problem:
                problems.append(f"{rel}:{lineno}: {problem}")
    if fence:
        problems.append(f"{rel}:{fence_line}: unclosed code fence hides the rest of the file")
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
