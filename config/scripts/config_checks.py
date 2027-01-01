"""Read-only configuration checks shared by source validation and offline tests."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from pathlib import Path
from typing import Any

from config.scripts.frontmatter import FrontmatterError, split_frontmatter


def executable_issue(spec: dict[str, Any]) -> str | None:
    """Check a stdio MCP launcher without executing it or printing credentials."""
    if spec.get("type", "stdio") != "stdio":
        return None
    command = spec.get("command")
    if not isinstance(command, str) or not command.strip():
        return "stdio command is missing or invalid"
    if "$" in command:
        return "stdio command contains an unresolved variable; executable not verified"
    command = os.path.expanduser(command)
    env = spec.get("env") or {}
    search_path = env.get("PATH", os.environ.get("PATH", "")) if isinstance(env, dict) else None
    if not isinstance(search_path, str):
        return "stdio PATH is invalid"
    if os.path.isabs(command):
        executable = Path(command)
    elif "/" in command:
        return "relative stdio command depends on session cwd; executable not verified"
    else:
        found = shutil.which(command, path=search_path)
        if not found:
            return "stdio command not found on its configured PATH"
        executable = Path(found)
    if not executable.is_file():
        return "stdio executable is missing or is not a regular file"
    if not os.access(executable, os.X_OK):
        return "stdio file exists but is not executable"
    return None


def overlay_issues(overlay: Path) -> list[str]:
    """Check both the tracked snapshot and installed file against an overlay manifest."""
    issues: list[str] = []
    try:
        manifest = json.loads((overlay / "manifest.json").read_text(encoding="utf-8"))
        files = manifest["files"]
        if not isinstance(files, dict) or not files:
            return ["INVALID overlay manifest: no file entries"]
        for rel, entry in files.items():
            if not isinstance(entry, dict):
                issues.append(f"INVALID overlay entry: {rel}")
                continue
            relative = Path(rel)
            if relative.is_absolute() or ".." in relative.parts:
                issues.append("INVALID overlay relative path")
                continue
            expected = entry.get("sha256", "")
            if not isinstance(expected, str) or not re.fullmatch(r"[a-f0-9]{64}", expected):
                issues.append(f"INVALID overlay digest: {rel}")
                continue
            snapshot = overlay / relative
            live = Path(os.path.expanduser(str(entry["live_path"])))
            if not live.is_absolute():
                issues.append(f"INVALID live path: {rel}")
                continue
            if not snapshot.is_file():
                issues.append(f"MISSING overlay: {rel}")
            elif hashlib.sha256(snapshot.read_bytes()).hexdigest() != expected:
                issues.append(f"OVERLAY STALE: {rel}")
            if not live.is_file():
                issues.append(f"MISSING live: {rel}")
            elif hashlib.sha256(live.read_bytes()).hexdigest() != expected:
                issues.append(f"LIVE DRIFT: {rel}")
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        issues.append("Overlay unreadable or malformed; consistency not verified")
    return issues


def record_memory_drift(message: str, *, scope: str, errors: list[str], warnings: list[str]) -> None:
    """Only backup freshness changes severity; security checks stay independent."""
    if scope not in {"all", "config"}:
        raise ValueError("Unknown validation scope")
    (errors if scope == "all" else warnings).append(message)


def agent_frontmatter_issues(directory: Path) -> list[str]:
    """Validate parseable Agent metadata; report paths, never raw file content."""
    issues: list[str] = []
    for path in sorted(directory.glob("*.md")):
        try:
            text = path.read_text(encoding="utf-8")
            metadata, _ = split_frontmatter(text)
            if not all(
                isinstance(metadata.get(key), str) and str(metadata[key]).strip()
                for key in ("name", "description")
            ):
                raise ValueError("metadata incomplete")
        except (OSError, ValueError, FrontmatterError):
            issues.append(f"AGENT FRONTMATTER INVALID: {path}")
    return issues


def marketplace_issues(declared: Any, installed: Any) -> list[str]:
    """Optional declared markets may be absent; every installed market must be pinned."""
    if not isinstance(declared, dict) or not isinstance(installed, dict):
        return ["MARKETPLACE REGISTRY INVALID: expected objects"]
    issues: list[str] = []
    for name, values in declared.items():
        if not isinstance(values, dict) or values.get("autoUpdate") is not False:
            issues.append(f"MARKETPLACE POLICY INVALID: {name}: autoUpdate must be false")
    for name, values in installed.items():
        if name not in declared:
            issues.append(f"MARKETPLACE UNDECLARED: {name}")
        if not isinstance(values, dict) or values.get("autoUpdate") is not False:
            issues.append(f"MARKETPLACE LIVE DRIFT: {name}: autoUpdate must be false")
    return issues
