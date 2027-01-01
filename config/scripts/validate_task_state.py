#!/usr/bin/env python3
"""Validate a project-local .agent/tasks/<id>/state.md file using stdlib only."""

from __future__ import annotations

import argparse
import re
import sys
from datetime import datetime
from pathlib import Path

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from config.scripts.frontmatter import FrontmatterError, FrontmatterMap, split_frontmatter  # noqa: E402

REQUIRED_FIELDS = (
    "schema_version",
    "task_id",
    "state",
    "goal",
    "scope",
    "authorization",
    "repo",
    "branch",
    "base_sha",
    "current_sha",
    "environment",
    "next_action",
    "last_updated",
)
ALLOWED_STATES = {"exploring", "implementing", "testing", "blocked", "accepted"}
REQUIRED_HEADINGS = (
    "Facts",
    "Decisions",
    "Changed files",
    "Tests",
    "Evidence",
    "Next action",
    "Blockers",
)


def parse_frontmatter(path: Path) -> tuple[FrontmatterMap, str, list[str]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        data, body = split_frontmatter(text)
    except FrontmatterError as error:
        msg = str(error)
        if msg in {"missing YAML frontmatter", "unterminated YAML frontmatter"}:
            return {}, text, [msg]
        return {}, text, [f"invalid YAML frontmatter: {msg}"]
    return data, body, []


def validate(path: Path) -> list[str]:
    if not path.is_file():
        return ["file does not exist"]
    data, body, errors = parse_frontmatter(path)
    for field in REQUIRED_FIELDS:
        value = data.get(field)
        if value is None or (isinstance(value, str) and not value.strip()):
            errors.append(f"missing required field: {field}")
    if data.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    task_id = data.get("task_id")
    if task_id is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", str(task_id)):
        errors.append("task_id must contain only letters, numbers, '.', '_' or '-'")
    if data.get("state") not in ALLOWED_STATES:
        errors.append(f"state must be one of: {', '.join(sorted(ALLOWED_STATES))}")
    timestamp = data.get("last_updated")
    if timestamp is not None:
        try:
            datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
        except ValueError:
            errors.append("last_updated must be an ISO-8601 timestamp")
    for heading in REQUIRED_HEADINGS:
        if not re.search(rf"^# {re.escape(heading)}\s*$", body, re.MULTILINE):
            errors.append(f"missing section: {heading}")
    return errors


def discover(root: Path) -> list[Path]:
    return sorted((root / ".agent/tasks").glob("*/state.md"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", type=Path)
    args = parser.parse_args(argv)
    paths: list[Path] = args.paths or discover(Path.cwd())
    if not paths:
        print("no task state files found")
        return 0
    failed = False
    for path in paths:
        errors = validate(path)
        if errors:
            failed = True
            for error in errors:
                print(f"{path}: {error}")
        else:
            print(f"valid {path}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
