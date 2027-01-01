"""Deterministic code-hygiene check for ``autopilot/`` production code.

Prevents recurring agent defects at the source:
1. No runtime ``assert`` statements in ``autopilot/`` (compiled out under ``python3 -O``; raise domain errors).
2. No ``# type: ignore`` comments in ``autopilot/`` (strict typing without escape hatches).
3. No static imports from ``tests`` in ``autopilot/`` (production/test directory boundary).
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

_TYPE_IGNORE = re.compile(r"#\s*type:\s*ignore\b")


def check_tree(pkg_root: Path) -> list[str]:
    errors: list[str] = []
    for path in sorted(pkg_root.rglob("*.py")):
        rel = path.relative_to(pkg_root.parent)
        source = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(source.splitlines(), 1):
            if _TYPE_IGNORE.search(line):
                errors.append(f"{rel}:{lineno}: '# type: ignore' is forbidden in production code")
        tree = ast.parse(source, filename=str(rel))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                errors.append(f"{rel}:{node.lineno}: runtime 'assert' is forbidden in production code")
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "tests" or alias.name.startswith("tests."):
                        errors.append(f"{rel}:{node.lineno}: production code must not import {alias.name!r}")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod == "tests" or mod.startswith("tests."):
                    errors.append(f"{rel}:{node.lineno}: production code must not import from {mod!r}")
    return errors


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    problems = check_tree(root / "autopilot")
    if (root / "config").is_dir():
        problems.extend(check_tree(root / "config"))
    for line in problems:
        print(line, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
