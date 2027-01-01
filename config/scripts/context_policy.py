"""Source-owned skill projections and narrow settings changes, with no model calls."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import tomllib
from pathlib import Path
from typing import Any

SKILL_ROOTS = (".agents/skills", ".claude/skills", ".codex/skills", ".pi/agent/skills")
MANAGED_TAG = "# agent-autopilot-config: managed skill exclusion"
_SKILL_NAME_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")


def load(root: Path) -> dict[str, Any]:
    path = root / "manifests/skill-routing.json"
    if not path.is_file():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema_version") != 1:
        raise ValueError("Unsupported skill-routing schema")
    for key in ("claude_shared", "codex_excluded", "codex_disabled_sources", "retired_links"):
        if not isinstance(raw.get(key, []), list):
            raise ValueError(f"Invalid routing list: {key}")
    for key in ("claude_shared", "codex_excluded"):
        names = raw.get(key, [])
        if any(not isinstance(n, str) or not _SKILL_NAME_RE.fullmatch(n) for n in names):
            raise ValueError(f"Invalid skill name in {key}")
        if len(set(names)) != len(names):
            raise ValueError(f"Duplicate routing name in {key}")
    return raw


def project(root: Path, client: str, shared: dict[str, Path], own: dict[str, Path]) -> dict[str, Path]:
    data = load(root)
    if client == "claude":
        names: list[str] = data.get("claude_shared", list(shared))
        missing = set(names) - set(shared)
        if missing:
            raise ValueError(f"Unknown Claude shared skills: {sorted(missing)}")
        return {**{n: shared[n] for n in names}, **own}
    if client == "codex":
        excluded: list[str] = data.get("codex_excluded", [])
        missing = set(excluded) - set(own)
        if missing:
            raise ValueError(f"Unknown Codex projections: {sorted(missing)}")
        return {n: p for n, p in own.items() if n not in excluded}
    return own


def relative_subpath(value: str) -> Path:
    p = Path(value)
    if p.is_absolute() or ".." in p.parts or not p.parts:
        raise ValueError("Routing paths must be nonempty relative paths without traversal")
    return p


def source_roots(root: Path, home: Path) -> set[Path]:
    result = {root.resolve()}
    for client, relative in (
        ("claude", ".claude/CLAUDE.md"),
        ("codex", ".codex/AGENTS.md"),
        ("pi", ".pi/agent/AGENTS.md"),
    ):
        live = home / relative
        if live.is_symlink():
            target = live.resolve()
            if target.parent.name == client and target.parent.parent.name == "clients":
                result.add(target.parents[2])
    return result


def retirement_candidates(root: Path, home: Path) -> list[Path]:
    """Return only explicitly reviewed symlinks; a revived or foreign target blocks."""
    roots = source_roots(root, home)
    result: list[Path] = []
    seen: set[Path] = set()
    for item in load(root).get("retired_links", []):
        if not isinstance(item, dict):
            raise ValueError("Retirement entry must be an object")
        rel = relative_subpath(str(item.get("path", "")))
        if str(rel.parent) not in SKILL_ROOTS or rel.name.startswith(".") or rel in seen:
            raise ValueError("Retirement must name a unique top-level user skill")
        seen.add(rel)
        targets_raw = item.get("targets")
        if not item.get("reason") or not isinstance(targets_raw, list) or not targets_raw:
            raise ValueError("Retirement requires evidence and exact target alternatives")
        allowed: set[Path] = set()
        for value in targets_raw:
            prefix, sep, suffix = str(value).partition(":")
            p = relative_subpath(suffix)
            if not sep or prefix not in {"repo", "home"}:
                raise ValueError("Retirement targets must use repo: or home:")
            bases = roots if prefix == "repo" else {home.resolve()}
            allowed.update((base / p).resolve() for base in bases)
        live = home / rel
        if not live.exists() and not live.is_symlink():
            continue
        if not live.is_symlink() or live.resolve() not in allowed:
            raise RuntimeError(f"Refusing to retire unowned skill: {live}")
        if item.get("broken_only", True) and live.exists():
            raise RuntimeError(f"Retired skill became readable again; review before removal: {live}")
        result.append(live)
    return result


def claude_settings(current: dict[str, Any], root: Path) -> dict[str, Any]:
    """Only skill visibility is owned here. Models, hooks and permissions are untouched."""
    policy_path = root / "clients/claude/settings.policy.json"
    if not policy_path.is_file():
        return copy.deepcopy(current)
    desired = json.loads(policy_path.read_text(encoding="utf-8"))
    result = copy.deepcopy(current)
    overrides = dict(result.get("skillOverrides", {}))
    for name in desired.get("clearSkillOverrides", []):
        overrides.pop(name, None)
    overrides.update(desired.get("skillOverrides", {}))
    result["skillOverrides"] = overrides
    return result


def codex_settings(text: str, root: Path, home: Path) -> str:
    """Edit only array-of-table skill entries. Refuse unsupported syntax, never reserialize TOML."""
    del home
    spec = load(root)
    if not spec:
        return text
    parsed = tomllib.loads(text)
    targets: list[str] = []
    resolved_root = root.resolve()
    for value in spec.get("codex_disabled_sources", []):
        rel = relative_subpath(str(value))
        candidate = root / rel
        if rel.name != "SKILL.md" or not candidate.is_file():
            raise ValueError(f"Disabled source is not a readable skill: {rel}")
        resolved_candidate = candidate.resolve()
        if not resolved_candidate.is_relative_to(resolved_root):
            raise ValueError(f"Disabled source escapes configuration root: {rel}")
        targets.append(str(resolved_candidate))
    entries = parsed.get("skills", {}).get("config", [])
    starts = list(re.finditer(r"(?m)^[ \t]*\[", text))
    blocks: list[tuple[int, int, dict[str, Any], str]] = []
    for i, match in enumerate(starts):
        end = starts[i + 1].start() if i + 1 < len(starts) else len(text)
        block = text[match.start() : end]
        if re.match(r"^\s*\[\[skills\.config\]\](?:\s|#|$)", block):
            value = tomllib.loads(block)["skills"]["config"]
            if len(value) != 1:
                raise ValueError("Unsupported skills.config table layout")
            blocks.append((match.start(), end, value[0], block))
    if len(blocks) != len(entries):
        raise ValueError("skills.config must use [[skills.config]] tables; unchanged")
    edits: list[tuple[int, int]] = []
    for start, end, entry, block in blocks:
        managed = MANAGED_TAG in block
        if managed and (set(entry) != {"path", "enabled"} or entry.get("enabled") is not False):
            raise ValueError("Managed skill exclusion was edited; reconcile before applying")
        if managed:
            edits.append((start, end))
        elif entry.get("path") in targets:
            if entry.get("enabled") is not False:
                raise ValueError("Existing explicit skill enablement conflicts with routing policy")
            targets.remove(str(entry["path"]))
    result = text
    for start, end in reversed(edits):
        result = result[:start] + result[end:]
    if targets:
        result = result.rstrip() + "\n\n"
        for target in targets:
            result += (
                "[[skills.config]]\n"
                + MANAGED_TAG
                + "\npath = "
                + json.dumps(target)
                + "\nenabled = false\n\n"
            )
        result = result.rstrip() + "\n"
    after = tomllib.loads(result)
    for doc in (parsed, after):
        skills = doc.get("skills")
        if isinstance(skills, dict):
            skills.pop("config", None)
            if not skills:
                doc.pop("skills")
    if parsed != after:
        raise RuntimeError("Unexpected non-skill TOML change; refusing write")
    return result


def settings_render(root: Path, home: Path) -> dict[Path, str]:
    result: dict[Path, str] = {}
    claude_path = home / ".claude/settings.json"
    if claude_path.is_file():
        current = claude_path.read_text(encoding="utf-8")
        parsed = json.loads(current)
        updated = claude_settings(parsed, root)
        result[claude_path] = (
            current if updated == parsed else json.dumps(updated, ensure_ascii=False, indent=2) + "\n"
        )
    codex_path = home / ".codex/config.toml"
    if codex_path.is_file():
        result[codex_path] = codex_settings(codex_path.read_text(encoding="utf-8"), root, home)
    return result


def rule_sources(root: Path) -> list[Path]:
    rules_dir = root / "clients/claude/rules"
    if not rules_dir.is_dir():
        return []
    return sorted(rules_dir.rglob("*.md"))


def issues(root: Path, home: Path) -> list[str]:
    if not load(root):
        return []
    problems: list[str] = []
    try:
        pending = retirement_candidates(root, home)
        problems.extend(f"RETIRED SKILL STILL REGISTERED: {p}" for p in pending)
        for path, rendered in settings_render(root, home).items():
            if path.read_text(encoding="utf-8") != rendered:
                problems.append(f"CONTEXT POLICY DRIFT: {path}")
    except (OSError, ValueError, RuntimeError) as error:
        problems.append(str(error))
    return problems


def verify_rule_inputs(root: Path, home: Path) -> None:
    """First-adoption hashes prevent replacing rules edited after an audit."""
    manifest_path = root / "manifests/rule-adoption.json"
    if not manifest_path.is_file():
        return
    recorded = json.loads(manifest_path.read_text(encoding="utf-8")).get("sha256", {})
    for source in rule_sources(root):
        rel = source.relative_to(root / "clients/claude/rules")
        live = home / ".claude/rules" / rel
        if not live.exists() and not live.is_symlink():
            continue
        if not live.is_file():
            raise RuntimeError(f"Rule is not a readable file: {live}")
        digest = hashlib.sha256(live.read_bytes()).hexdigest()
        allowed = {
            recorded.get(str(rel)),
            hashlib.sha256(source.read_bytes()).hexdigest(),
        }
        if digest not in allowed:
            raise RuntimeError(f"Rule changed after review; reconcile before installation: {live}")
