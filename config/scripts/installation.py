"""Installed-state contracts and host-filtered projections. No model calls or network access."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import pwd
import socket
import tempfile
from pathlib import Path
from typing import Any

from config.scripts import context_policy

CONTENT_EXCLUDES = {"node_modules", "cache", ".cache", ".git", "__pycache__"}
EXTERNAL_SKILL_SLOTS = (
    ".agents/skills",
    ".claude/skills",
    ".codex/skills",
    ".pi/agent/skills",
    ".gemini/config/skills",
    ".cursor/skills",
    ".config/opencode/skills",
    ".zcode/skills",
)


def load_host_policy(root: Path) -> dict[str, Any]:
    path = root / "manifests/host-policy.json"
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("manifests/host-policy.json must contain a JSON object")
    return data


def detect_host(
    root: Path,
    *,
    host: str | None = None,
    policy: dict[str, Any] | None = None,
    system: str | None = None,
    hostname: str | None = None,
) -> str | None:
    if host:
        return host
    env_host = os.environ.get("PORTABLE_CONFIG_HOST", "").strip()
    if env_host:
        return env_host
    data = load_host_policy(root) if policy is None else policy
    hosts = data.get("hosts", {})
    if not isinstance(hosts, dict) or not hosts:
        return None
    host_name = (hostname if hostname is not None else socket.gethostname()).lower()
    ranked = sorted(
        (
            (str(item).lower(), str(key))
            for key, cfg in hosts.items()
            if isinstance(cfg, dict)
            for item in (key, *cfg.get("hostnames", []))
            if item
        ),
        key=lambda pair: (-len(pair[0]), pair[0]),
    )
    for candidate, key in ranked:
        if host_name == candidate:
            return key
    for candidate, key in ranked:
        if host_name.startswith(candidate + "."):
            return key
    sys_name = (system if system is not None else platform.system()).lower()
    for key, cfg in hosts.items():
        if isinstance(cfg, dict):
            platforms = [str(p).lower() for p in cfg.get("platforms", [])]
            if sys_name in platforms:
                return str(key)
    return None


def skill_allowed_for_host(name: str, policy: dict[str, Any], host: str | None) -> bool:
    if not policy:
        return True
    skills_cfg = policy.get("skills", {})
    if not isinstance(skills_cfg, dict):
        return True
    retired = skills_cfg.get("retired", {})
    if isinstance(retired, dict) and name in retired:
        return False
    host_local = skills_cfg.get("host_local", {})
    local_cfg = host_local.get(name) if isinstance(host_local, dict) else None
    if isinstance(local_cfg, dict):
        allowed_hosts = local_cfg.get("hosts", [])
        if host is None or host not in allowed_hosts:
            return False
    return True


def is_declared_external_skill(name: str, policy: dict[str, Any]) -> bool:
    skills_cfg = policy.get("skills", {})
    if not isinstance(skills_cfg, dict):
        return False
    external_owned = skills_cfg.get("external_owned", {})
    if isinstance(external_owned, dict) and name in external_owned:
        return True
    prefixes = skills_cfg.get("external_owned_prefixes", [])
    return isinstance(prefixes, list) and any(isinstance(p, str) and p and name.startswith(p) for p in prefixes)


def external_owned_target(live: Path, root: Path, home: Path, policy: dict[str, Any] | None = None) -> Path | None:
    """Recognize an existing external-owned skill entry at a managed client skill path."""
    data = load_host_policy(root) if policy is None else policy
    if not is_declared_external_skill(live.name, data):
        return None
    allowed_parents = {home / slot for slot in EXTERNAL_SKILL_SLOTS}
    if live.parent not in allowed_parents:
        return None
    if not live.exists() and not live.is_symlink():
        return None
    resolved_root = root.resolve()
    roots = context_policy.source_roots(root, home) | {resolved_root}
    if live.is_symlink():
        raw_target = live.readlink()
        resolved = (live.parent / raw_target).resolve()
        if any(resolved == r or resolved.is_relative_to(r) for r in roots):
            return None
        return raw_target
    if live.is_dir():
        return live
    return None


def require_readable_external_skill(live: Path) -> None:
    try:
        skill_md = live / "SKILL.md"
        if not skill_md.is_file():
            raise RuntimeError("SKILL.md missing")
        with skill_md.open("rb") as stream:
            stream.read(1)
    except (OSError, RuntimeError) as error:
        raise RuntimeError(f"INSTALLED EXTERNAL BROKEN: {live} (external SKILL.md unreadable)") from error


def ensure_skill_tree_contained(skill_dir: Path, root: Path) -> None:
    """Reject any symlink inside a source skill directory that escapes the config root."""
    resolved_root = root.resolve()
    if skill_dir.is_symlink() or not skill_dir.resolve().is_relative_to(resolved_root):
        raise ValueError(f"Skill directory escapes configuration root: {skill_dir}")
    for dirpath, dirnames, filenames in os.walk(skill_dir, followlinks=False):
        folder = Path(dirpath)
        for entry in (*dirnames, *filenames):
            candidate = folder / entry
            resolved = candidate.resolve()
            if not resolved.is_relative_to(resolved_root):
                raise ValueError(f"Skill path escapes configuration root via symlink: {candidate}")


def skill_sources(
    root: Path,
    client: str,
    *,
    host: str | None = None,
    apply_host_policy: bool = True,
) -> dict[str, Path]:
    resolved_root = root.resolve()

    def collect(base: Path) -> dict[str, Path]:
        if not base.is_dir():
            return {}
        found: dict[str, Path] = {}
        for skill_md in sorted(base.glob("*/SKILL.md")):
            if skill_md.is_symlink() or not skill_md.is_file():
                raise ValueError(f"Skill entrypoint must be a regular file inside root: {skill_md}")
            ensure_skill_tree_contained(skill_md.parent, resolved_root)
            found[skill_md.parent.name] = skill_md.parent
        return found

    policy = load_host_policy(root) if apply_host_policy else {}
    resolved_host = detect_host(root, host=host, policy=policy) if policy else None

    def filter_host(mapping: dict[str, Path]) -> dict[str, Path]:
        if not policy:
            return mapping
        return {name: path for name, path in mapping.items() if skill_allowed_for_host(name, policy, resolved_host)}

    all_shared = collect(root / "shared/skills")
    shared = filter_host(all_shared)
    if client == "shared":
        return shared
    own = collect(root / "clients" / client / "skills")
    projected = context_policy.project(root, client, all_shared, own)
    return filter_host(projected)


def content_matches(live: Path, source: Path) -> bool:
    def tree_fp(path: Path) -> Any:
        if path.is_dir():
            return {
                entry.name: tree_fp(entry)
                for entry in sorted(path.iterdir())
                if entry.name not in CONTENT_EXCLUDES
            }
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(65536), b""):
                digest.update(block)
        return digest.digest()

    return bool(tree_fp(live) == tree_fp(source))


def extra_contexts(root: Path, home: Path) -> list[tuple[Path, Path, bool]]:
    """Additional global entries. Only vacant or previously owned slots may be linked."""
    result: list[tuple[Path, Path, bool]] = []
    core = root / "shared/context/core.md"
    legacy = root / "clients/codex/AGENTS.md"
    for relative, source in (
        (".config/opencode/AGENTS.md", core),
        (".zcode/AGENTS.md", core),
        (".cursor/rules/global-agents.mdc", root / "clients/cursor/rules/global-agents.mdc"),
        (".cursor/AGENTS.md", core),
    ):
        live = home / relative
        cursor = relative.startswith(".cursor/")
        if not source.is_file() or (not cursor and not live.parent.is_dir()):
            continue
        if relative == ".cursor/AGENTS.md" and not live.is_symlink():
            continue
        allowed = False
        try:
            if live.parent.resolve() == live.parent.absolute():
                allowed = not live.exists() and not live.is_symlink()
                if live.is_symlink():
                    current = live.resolve(strict=True)
                    legacy_ok = cursor and legacy.exists() and current == legacy.resolve()
                    allowed = current == source.resolve() or legacy_ok
        except (OSError, RuntimeError):
            allowed = False
        result.append((live, source, allowed))
    return result


def zcode_via_agents(root: Path, host: str | None = None) -> bool:
    """Use .agents only where native discovery of this root has been verified in host policy."""
    policy = load_host_policy(root)
    clients_cfg = policy.get("clients", {})
    client = clients_cfg.get("zcode", {}) if isinstance(clients_cfg, dict) else {}
    via_hosts = client.get("via_agents_hosts", []) if isinstance(client, dict) else []
    detected = detect_host(root, host=host, policy=policy)
    return detected is not None and detected in via_hosts


def _direct_pair(repo: Path, alias: Path, primary: Path) -> bool:
    source = repo / "shared/skills" / alias.name
    generated = repo / ".generated/current/shared-skills" / alias.name
    marker = source / "SKILL.md"
    if marker.is_symlink() or not marker.is_file():
        return False
    for link in (alias, primary):
        if not link.is_symlink():
            return False
        raw = link.readlink()
        if raw == generated:
            if not generated.is_symlink() or generated.readlink() != source:
                return False
        elif raw != source:
            return False
        if link.resolve() != source:
            return False
    return True


def zcode_duplicates(
    root: Path,
    home: Path,
    *,
    host: str | None = None,
    preview: bool = False,
) -> list[Path]:
    """Only direct managed aliases with a surviving, independently usable .agents link."""
    if not zcode_via_agents(root, host=host):
        return []
    base = home / ".zcode/skills"
    common = home / ".agents/skills"
    if not base.parent.exists() and not base.parent.is_symlink():
        return []
    for folder in (base, common):
        if folder.resolve() != folder.absolute() or (folder.exists() and not folder.is_dir()):
            raise RuntimeError(f"Refusing unowned skill root: {folder}")
    if not base.is_dir():
        return []
    policy = load_host_policy(root)
    roots = context_policy.source_roots(root, home) if preview else {root.resolve()}
    result: list[Path] = []
    for name in skill_sources(root, "shared", host=host):
        alias, primary = base / name, common / name
        if not (alias.is_symlink() or alias.exists()):
            continue
        if external_owned_target(alias, root, home, policy=policy) is not None:
            continue
        if not any(_direct_pair(repo, alias, primary) for repo in roots):
            raise RuntimeError(f"Refusing unowned ZCode skill pair: {alias}")
        result.append(alias)
    return result


def expected_links(root: Path, home: Path, *, host: str | None = None) -> list[tuple[Path, Path, bool]]:
    policy = load_host_policy(root)
    pairs: list[tuple[Path, Path, bool]] = []
    pairs.extend((p, s, False) for p, s, owned in extra_contexts(root, home) if owned)
    for client, destination, filename in (
        ("claude", ".claude", "CLAUDE.md"),
        ("codex", ".codex", "AGENTS.md"),
        ("pi", ".pi/agent", "AGENTS.md"),
    ):
        pairs.append((home / destination / filename, root / "clients" / client / filename, False))
    for live_rel, source_rel in (
        (".gemini/config/AGENTS.md", "clients/antigravity/AGENTS.md"),
        (".claude/AGENTS.md", "clients/claude/AGENTS.md"),
        (".agent-playbook/core.md", "shared/playbook/core.md"),
        (".agent-playbook/audit-checklist.md", "shared/playbook/audit-checklist.md"),
        (".agent-playbook/references", "shared/playbook/references"),
    ):
        target = root / source_rel
        if target.exists():
            pairs.append((home / live_rel, target, target.is_dir()))
    cursor_rules_dir = root / "clients/cursor/rules"
    if cursor_rules_dir.is_dir():
        for source in sorted(cursor_rules_dir.glob("*.mdc")):
            if source.name == "global-agents.mdc":
                continue
            pairs.append((home / ".cursor/rules" / source.name, source, False))
    for client, destination in (
        ("shared", ".agents/skills"),
        ("shared", ".gemini/config/skills"),
        ("shared", ".cursor/skills"),
        ("claude", ".claude/skills"),
        ("codex", ".codex/skills"),
        ("pi", ".pi/agent/skills"),
    ):
        for name, source in skill_sources(root, client, host=host).items():
            live = home / destination / name
            ext = external_owned_target(live, root, home, policy=policy)
            pairs.append((live, ext if ext is not None else source, True))
    for parent, destination in (
        (".config/opencode", ".config/opencode/skills"),
        (".zcode", ".zcode/skills"),
    ):
        if parent == ".zcode" and zcode_via_agents(root, host=host):
            continue
        if (home / parent).is_dir():
            for name, source in skill_sources(root, "shared", host=host).items():
                live = home / destination / name
                ext = external_owned_target(live, root, home, policy=policy)
                pairs.append((live, ext if ext is not None else source, True))
    ag_rules_dir = root / "clients/antigravity/rules"
    if ag_rules_dir.is_dir():
        for source in sorted(ag_rules_dir.glob("*.md")):
            pairs.append((home / ".gemini/config/rules" / source.name, source, False))
    for source in context_policy.rule_sources(root):
        relative = source.relative_to(root / "clients/claude/rules")
        pairs.append((home / ".claude/rules" / relative, source, False))
    return pairs


def verify_skill_inputs(root: Path, home: Path, *, host: str | None = None) -> None:
    """Do not adopt a user's file or external same-name skill during projection."""
    root, home = root.resolve(), home.resolve()
    if home.is_symlink():
        raise RuntimeError(f"Refusing symlinked installation HOME: {home}")
    policy = load_host_policy(root)
    zcode_duplicates(root, home, host=host, preview=True)
    roots = context_policy.source_roots(root, home)
    checked: set[Path] = set()
    for live, source, is_dir in expected_links(root, home, host=host):
        if not is_dir or live.parent.name != "skills":
            continue
        base = live.parent
        if base not in checked:
            checked.add(base)
            # Ensure no ancestor between HOME and base.parent traverses a symlink out of HOME.
            parent = base.parent
            if parent.resolve() != parent.absolute() or not parent.resolve().is_relative_to(home):
                raise RuntimeError(f"Refusing unowned skill parent: {parent}")
        if base.is_symlink():
            if not base.resolve().is_relative_to(home) and not any(
                base.resolve().is_relative_to(r) for r in roots
            ):
                raise RuntimeError(f"Refusing escaping skill root symlink: {base}")
            continue
        if external_owned_target(live, root, home, policy=policy) is not None:
            require_readable_external_skill(live)
            continue
        if not (live.is_symlink() or live.exists()):
            continue
        if live.is_symlink() and source.is_relative_to(root):
            relatives = {source.relative_to(root)}
            for client in ("codex", "claude"):
                alias = root / "clients" / client / "skills" / live.name
                if alias.is_symlink() and alias.resolve() == source.resolve():
                    relatives.add(alias.relative_to(root))
            current = live.resolve()
            if any(
                current.is_relative_to(r) and current == (r / rel).resolve()
                for r in roots
                for rel in relatives
            ):
                continue
        raise RuntimeError(f"Refusing unowned skill at managed name: {live}")


def installed_issues(
    root: Path,
    home: Path,
    *,
    host: str | None = None,
    include_unmanaged: bool = True,
) -> list[str]:
    issues: list[str] = []
    policy = load_host_policy(root)
    expected = expected_links(root, home, host=host)
    try:
        for alias in zcode_duplicates(root, home, host=host):
            issues.append(f"INSTALLED DUPLICATE ZCODE SKILL: {alias}")
    except (OSError, RuntimeError) as error:
        issues.append(str(error))
    for live, source, directory in expected:
        if external_owned_target(live, root, home, policy=policy) is not None:
            try:
                require_readable_external_skill(live)
            except RuntimeError as error:
                issues.append(str(error))
            continue
        try:
            valid = live.is_dir() if directory else live.is_file()
            if not valid:
                detail = " (broken link)" if live.is_symlink() else ""
                issues.append(f"INSTALLED MISSING: {live}{detail}")
            elif not live.is_symlink() or live.resolve(strict=True) != source.resolve(strict=True):
                content = "identical" if content_matches(live, source) else "differs"
                issues.append(f"INSTALLED DRIFT: {live} (source path mismatch; content {content})")
            elif directory and source.name not in {"references"} and not (live / "SKILL.md").is_file():
                issues.append(f"INSTALLED SKILL UNREADABLE: {live}")
        except (OSError, RuntimeError):
            issues.append(f"INSTALLED UNREADABLE: {live}")
    if include_unmanaged:
        managed = {p for p, _, _ in expected}
        for relative in (".agents/skills", ".claude/skills", ".codex/skills", ".pi/agent/skills"):
            base = home / relative
            if base.is_dir():
                for entry in sorted(base.iterdir()):
                    if entry not in managed and entry.is_symlink() and not entry.exists():
                        issues.append(f"INSTALLED EXTERNAL BROKEN: {entry}")
    return issues


def assert_stable_source(root: Path, home: Path, *, real_home: Path | None = None) -> None:
    """Tests may use a temporary HOME; real-user installs may not use a temp source."""
    actual = (real_home or Path(pwd.getpwuid(os.getuid()).pw_dir)).resolve()
    if home.resolve() != actual:
        return
    resolved = root.resolve()
    for prefix in (
        Path(tempfile.gettempdir()),
        Path("/tmp"),
        Path("/private/tmp"),
        Path("/var/folders"),
        Path("/private/var/folders"),
    ):
        if not prefix.exists():
            continue
        boundary = prefix.resolve()
        if resolved == boundary or boundary in resolved.parents:
            raise RuntimeError(
                "Refusing temporary source deployment to the real HOME; use a permanent checkout or an isolated --home."
            )
