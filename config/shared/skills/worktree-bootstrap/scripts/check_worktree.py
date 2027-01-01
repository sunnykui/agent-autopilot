#!/usr/bin/env python3
"""Read-only git worktree dependency and environment readiness checker."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any


def check(workdir: Path) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    ready = True

    if not workdir.is_dir():
        return {"workdir": str(workdir), "ready": False, "error": "directory does not exist"}

    pkg = workdir / "package.json"
    if pkg.is_file():
        has_nm = (workdir / "node_modules").is_dir()
        if (workdir / "pnpm-lock.yaml").is_file():
            install = "pnpm install --frozen-lockfile"
            pm = "pnpm"
        elif (workdir / "bun.lock").is_file() or (workdir / "bun.lockb").is_file():
            install = "bun install --frozen-lockfile"
            pm = "bun"
        elif (workdir / "yarn.lock").is_file():
            install = "yarn install --frozen-lockfile"
            pm = "yarn"
        else:
            install = "npm ci" if (workdir / "package-lock.json").is_file() else "npm install"
            pm = "npm"
        pm_bin = shutil.which(pm) is not None
        ok = has_nm and pm_bin
        if not ok:
            ready = False
        findings.append(
            {
                "ecosystem": "node",
                "manager": pm,
                "manager_installed": pm_bin,
                "node_modules_present": has_nm,
                "ok": ok,
                "suggested_fix": None if ok else (install if pm_bin else f"install {pm} then run `{install}`"),
            }
        )

    has_py = any((workdir / f).is_file() for f in ("pyproject.toml", "requirements.txt", "uv.lock"))
    if has_py:
        venv = (workdir / ".venv").is_dir() or (workdir / "venv").is_dir()
        uv_ok = shutil.which("uv") is not None
        if (workdir / "uv.lock").is_file():
            fix = "uv sync --frozen" if uv_ok else "install uv then run `uv sync --frozen`"
        else:
            fix = "python3 -m venv .venv && .venv/bin/pip install -r requirements.txt"
        findings.append(
            {
                "ecosystem": "python",
                "venv_present": venv,
                "uv_installed": uv_ok,
                "ok": venv,
                "suggested_fix": None if venv else fix,
            }
        )
        if not venv:
            ready = False

    if (workdir / "go.mod").is_file():
        go_ok = shutil.which("go") is not None
        if not go_ok:
            ready = False
        findings.append(
            {
                "ecosystem": "go",
                "go_installed": go_ok,
                "ok": go_ok,
                "suggested_fix": None if go_ok else "install Go toolchain",
            }
        )

    if (workdir / "Cargo.toml").is_file():
        cargo_ok = shutil.which("cargo") is not None
        if not cargo_ok:
            ready = False
        findings.append(
            {
                "ecosystem": "rust",
                "cargo_installed": cargo_ok,
                "ok": cargo_ok,
                "suggested_fix": None if cargo_ok else "install rustup/cargo",
            }
        )

    return {"workdir": str(workdir), "ready": ready, "ecosystems": findings}


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    target = Path(args[0] if args else ".").resolve()
    result = check(target)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
