#!/usr/bin/env python3
"""Validate a portable config source tree offline without reading HOME or installing anything."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from config.scripts import context_policy, installation, manifest, sync  # noqa: E402
from config.scripts.frontmatter import FrontmatterError, split_frontmatter  # noqa: E402

DEFAULT_ROOT = Path(__file__).resolve().parents[1]


def check(root: Path) -> list[str]:
    root = root.resolve()
    errors: list[str] = []
    for client in ("shared", "claude", "codex", "pi"):
        try:
            installation.skill_sources(root, client, apply_host_policy=False)
        except ValueError as error:
            errors.append(str(error))
    try:
        routing = context_policy.load(root)
    except ValueError as error:
        errors.append(str(error))
        routing = {}
    for value in routing.get("codex_disabled_sources", []):
        try:
            relative = context_policy.relative_subpath(str(value))
            if relative.name != "SKILL.md" or not (root / relative).is_file():
                errors.append(f"Disabled Codex source is missing: {value}")
        except ValueError as error:
            errors.append(str(error))
    manifest_file = root / "manifests/installed-skills.json"
    if not manifest_file.is_file():
        errors.append("Missing manifests/installed-skills.json")
    else:
        actual = json.loads(manifest_file.read_text(encoding="utf-8"))
        expected = manifest.build_manifest(root)
        actual.pop("generated_at", None)
        expected.pop("generated_at", None)
        if actual != expected:
            errors.append("Source skill manifest is stale")
    for client, path in sync.context_targets(root).items():
        if not path.is_file() or path.read_text(encoding="utf-8") != sync.rendered_context(client, repo_root=root):
            errors.append(f"Generated context stale: {client}")
    claude_policy_path = root / "clients/claude/settings.policy.json"
    if claude_policy_path.is_file():
        policy = json.loads(claude_policy_path.read_text(encoding="utf-8"))
        try:
            projected = installation.skill_sources(root, "claude", apply_host_policy=False)
            unknown = set(policy.get("skillOverrides", {})) - set(projected)
            if unknown:
                errors.append(f"Claude overrides lack a projected skill: {sorted(unknown)}")
        except ValueError as error:
            errors.append(str(error))
    host_policy_path = root / "manifests/host-policy.json"
    if host_policy_path.is_file():
        hp = json.loads(host_policy_path.read_text(encoding="utf-8"))
        for name, cfg in hp.get("skills", {}).get("host_local", {}).items():
            repo_path = cfg.get("repo_path") if isinstance(cfg, dict) else None
            if repo_path and not (root / str(repo_path) / "SKILL.md").is_file():
                errors.append(f"host_local skill missing SKILL.md: {name} -> {repo_path}")
    for folder in ("shared/skills", "clients/claude/skills", "clients/codex/skills", "clients/pi/skills"):
        folder_path = root / folder
        if not folder_path.is_dir():
            continue
        for file in sorted(folder_path.glob("*/SKILL.md")):
            try:
                meta, body = split_frontmatter(file.read_text(encoding="utf-8"))
                name_val = meta.get("name")
                desc_val = meta.get("description")
                valid_name = isinstance(name_val, str) and bool(name_val.strip())
                valid_desc = isinstance(desc_val, str) and bool(desc_val.strip())
                if not (valid_name and valid_desc):
                    errors.append(f"Invalid skill metadata: {file.relative_to(root)}")
                for target in re.findall(r"\]\(((?:\.\.?/)[^)#]+)", body):
                    resolved_ref = (file.parent / target).resolve()
                    if not resolved_ref.is_relative_to(root) or not resolved_ref.exists():
                        errors.append(f"Broken skill relative reference: {file.relative_to(root)}: {target}")
            except FrontmatterError:
                errors.append(f"Invalid skill metadata: {file.relative_to(root)}")
    for rule in context_policy.rule_sources(root):
        text = rule.read_text(encoding="utf-8")
        relative = rule.relative_to(root / "clients/claude/rules")
        if relative.parts[0] != "common":
            try:
                meta, _ = split_frontmatter(text)
                if not meta.get("paths"):
                    errors.append(f"Non-common rule lacks paths scope: {relative}")
            except FrontmatterError:
                errors.append(f"Non-common rule lacks valid frontmatter: {relative}")
        for target in re.findall(r"\]\((\.\./common/[^)#]+)", text):
            if not (rule.parent / target).is_file():
                errors.append(f"Broken rule reference: {relative}: {target}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    args = parser.parse_args(argv)
    problems = check(args.root)
    if problems:
        print("\n".join(problems))
        return 1
    print("PASS source manifest, generated contexts, routing, rules and skill references; HOME was not read")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
