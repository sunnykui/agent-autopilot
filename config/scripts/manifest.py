#!/usr/bin/env python3
"""Build and validate the configuration root's authoritative Skill provenance manifest."""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
SOURCES: tuple[tuple[str, str, str, str], ...] = (
    ("agents", "~/.agents/skills", "shared/skills", "shared"),
    ("codex", "~/.codex/skills", "clients/codex/skills", "codex-specific"),
    ("claude", "~/.claude/skills", "clients/claude/skills", "claude-specific"),
    ("pi", "~/.pi/agent/skills", "clients/pi/skills", "pi-specific"),
)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


def build_manifest(root: Path = DEFAULT_ROOT) -> dict[str, Any]:
    root = root.resolve()
    entries: list[dict[str, str]] = []
    for source, source_root, rel_dir, classification in SOURCES:
        local_root = root / rel_dir
        if not local_root.is_dir():
            continue
        for skill_file in sorted(local_root.glob("*/SKILL.md")):
            resolved = skill_file.resolve()
            if not resolved.is_relative_to(root):
                raise ValueError(f"Skill file escapes configuration root: {skill_file}")
            name = skill_file.parent.name
            entries.append(
                {
                    "name": name,
                    "source": source,
                    "source_path": f"{source_root}/{name}",
                    "target": str(skill_file.relative_to(root).parent),
                    "sha256": sha256(skill_file),
                    "classification": classification,
                }
            )
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "schema_version": 2,
        "sources": {source: source_root for source, source_root, _, _ in SOURCES},
        "skills": entries,
    }


def write_manifest(path: Path, root: Path = DEFAULT_ROOT) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(build_manifest(root), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--path", type=Path, default=None)
    args = parser.parse_args(argv)
    root: Path = args.root.resolve()
    manifest_path: Path = (args.path or (root / "manifests/installed-skills.json")).resolve()
    expected_data = build_manifest(root)
    if args.write:
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(json.dumps(expected_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return 0
    if args.check:
        actual_data = json.loads(manifest_path.read_text(encoding="utf-8"))
        actual_data.pop("generated_at", None)
        expected_cmp = dict(expected_data)
        expected_cmp.pop("generated_at", None)
        if actual_data != expected_cmp:
            raise SystemExit(f"manifest drift: regenerate {manifest_path}")
        skills = actual_data.get("skills", [])
        count = len(skills) if isinstance(skills, list) else 0
        print(f"manifest current: {count} skills")
        return 0
    parser.error("choose --check or --write")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
