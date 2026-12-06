"""Import-rule check (SPEC §4.4): dependency direction is fixed.

* ``autopilot.kernel`` imports nothing from the rest of the package.
* ``autopilot.plugins`` imports only ``autopilot.kernel.interfaces`` (and other
  plugin modules).
* Inside the package, plain ``import autopilot.x`` is not allowed: it binds the
  root package, through which any loaded module is reachable as an attribute.
  Use ``from ... import ...`` or ``import ... as ...``.
* Everything else in ``autopilot`` may import the kernel, never the plugins —
  plugins are wired in by configuration, not by import.

Exit code 1 and one line per violation when a rule is broken.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT_PACKAGE = "autopilot"
KERNEL = f"{ROOT_PACKAGE}.kernel"
PLUGINS = f"{ROOT_PACKAGE}.plugins"
PLUGIN_API = f"{KERNEL}.interfaces"


def _within(module: str, package: str) -> bool:
    return module == package or module.startswith(package + ".")


def _module_name(root: Path, path: Path) -> str:
    parts = list(path.relative_to(root).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _imports(module: str, is_package: bool, tree: ast.AST) -> list[tuple[int, str, bool]]:
    """Every imported name as (line, dotted target, binds the top-level package)."""
    found: list[tuple[int, str, bool]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            # ``import a.b.c`` binds ``a``, which exposes every loaded submodule as an attribute.
            found.extend((node.lineno, alias.name, alias.asname is None) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = module.split(".")
                drop = node.level - (1 if is_package else 0)
                base = base[: len(base) - drop] if drop else base
                prefix = ".".join(base)
                target = f"{prefix}.{node.module}" if node.module else prefix
            else:
                target = node.module or ""
            # ``from pkg import name`` may import the submodule ``pkg.name``; judge each name.
            found.extend((node.lineno, f"{target}.{alias.name}", False) for alias in node.names)
    return found


def _allowed(module: str, target: str, binds_root: bool) -> bool:
    if not _within(target, ROOT_PACKAGE):
        return True
    if binds_root:
        # Inside the package use ``from ... import ...`` so that nothing gets a handle on the root.
        return False
    if _within(module, KERNEL):
        return _within(target, KERNEL) and target != KERNEL
    if _within(module, PLUGINS):
        return (_within(target, PLUGINS) and target != PLUGINS) or _within(target, PLUGIN_API)
    return not _within(target, PLUGINS) and target != ROOT_PACKAGE


def violations(root: Path) -> list[str]:
    """``root`` is the directory that contains the ``autopilot`` package."""
    problems: list[str] = []
    for path in sorted((root / ROOT_PACKAGE).rglob("*.py")):
        module = _module_name(root, path)
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for lineno, target, binds_root in _imports(module, path.name == "__init__.py", tree):
            if not _allowed(module, target, binds_root):
                problems.append(f"{path.relative_to(root)}:{lineno}: {module} must not import {target}")
    return problems


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parent.parent
    problems = violations(root)
    for line in problems:
        print(line)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
