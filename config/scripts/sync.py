#!/usr/bin/env python3
"""Synchronize portable agent context and skills with recoverable, dry-run-safe transactions."""

from __future__ import annotations

import argparse
import datetime
import fcntl
import hashlib
import json
import os
import shutil
import sys
import tempfile
import tomllib
import uuid
from pathlib import Path
from typing import IO

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from config.scripts import context_policy, installation, transaction_receipt  # noqa: E402

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
PLAYBOOK_ITEMS = ("core.md", "audit-checklist.md", "references")
GENERATED_HEADER = (
    "<!-- GENERATED FILE. Edit shared/context/core.md or the client adapter, then run config/scripts/sync.py. -->\n\n"
)


def remove_path(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


class Transaction:
    """Track reversible filesystem changes made by one apply operation."""

    def __init__(
        self,
        backup_root: Path,
        *,
        capture_config: bool = True,
        config_paths: tuple[Path, ...] = (),
    ) -> None:
        self.backup_root = backup_root
        self.moved: list[tuple[Path, Path]] = []
        self.created: list[Path] = []
        self.replaced_links: list[tuple[Path, str | None]] = []
        self.copied: list[tuple[Path, Path]] = []
        self.external_moves: list[tuple[Path, Path]] = []
        self.generated_stages: list[Path] = []
        self.input_bytes: dict[Path, bytes] = {
            p.resolve(): p.read_bytes() for p in config_paths if capture_config and p.is_file()
        }
        self.written_hashes: dict[Path, str] = {}

    def backup_move(self, path: Path) -> Path | None:
        if not path.exists() and not path.is_symlink():
            return None
        target = self.backup_root / path.as_posix().lstrip("/").replace("/", "__")
        if target.exists() or target.is_symlink():
            target = target.with_name(f"{target.name}-{uuid.uuid4().hex[:8]}")
        target.parent.mkdir(parents=True, exist_ok=True)
        print(f"BACKUP {path} -> {target}")
        shutil.move(str(path), str(target))
        self.moved.append((target, path))
        return target

    def rollback(self) -> None:
        for path in reversed(self.created):
            if path.exists() or path.is_symlink():
                remove_path(path)
        for path, old_target in reversed(self.replaced_links):
            if path.exists() or path.is_symlink():
                remove_path(path)
            if old_target is not None:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.symlink_to(old_target, target_is_directory=True)
        for target, destination in reversed(self.external_moves):
            if target.exists() or target.is_symlink():
                if destination.exists() or destination.is_symlink():
                    remove_path(destination)
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(target), str(destination))
        for target, destination in reversed(self.moved):
            if target.exists() or target.is_symlink():
                if destination.exists() or destination.is_symlink():
                    remove_path(destination)
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(target), str(destination))
        for backup, destination in reversed(self.copied):
            if backup.exists():
                expected = self.written_hashes.get(destination)
                if expected is not None and (
                    not destination.is_file()
                    or hashlib.sha256(destination.read_bytes()).hexdigest() != expected
                ):
                    print(
                        f"ROLLBACK CONFLICT: preserved concurrent change at {destination}; original is in the backup"
                    )
                    continue
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(backup, destination)
        for stage in reversed(self.generated_stages):
            if stage.exists() or stage.is_symlink():
                remove_path(stage)


class SyncLock:
    """Prevent two sync processes from mutating the same user home concurrently."""

    def __init__(self, home: Path) -> None:
        self.home = home
        self.handle: IO[str] | None = None

    def __enter__(self) -> SyncLock:
        lock_path = self.home / ".agent-config-sync.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        self.handle = os.fdopen(fd, "r+", encoding="utf-8")
        try:
            fcntl.flock(self.handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            self.handle.close()
            self.handle = None
            raise RuntimeError(f"sync already running: {lock_path}") from error
        return self

    def __exit__(self, *_args: object) -> None:
        if self.handle is None:
            raise RuntimeError("SyncLock exited without an active file handle")
        try:
            fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
        finally:
            self.handle.close()
            self.handle = None


def create_backup_root(home: Path) -> Path:
    parent = home / ".agent-config-backups"
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%d-%H%M%S")
    return Path(tempfile.mkdtemp(prefix=f"{stamp}-", dir=parent))


def rendered_context(client: str, core: str | None = None, *, repo_root: Path = DEFAULT_ROOT) -> str:
    if core is None:
        core = (repo_root / "shared/context/core.md").read_text(encoding="utf-8")
    if client == "cursor":
        return (
            "---\ndescription: Shared portable agent workflow\nalwaysApply: true\n---\n\n"
            + GENERATED_HEADER
            + core.rstrip()
            + "\n"
        )
    adapter = repo_root / "clients" / client / "adapter.md"
    return GENERATED_HEADER + core.rstrip() + "\n\n" + adapter.read_text(encoding="utf-8").strip() + "\n"


def context_targets(root: Path) -> dict[str, Path]:
    targets: dict[str, Path] = {}
    for client, filename in (
        ("codex", "AGENTS.md"),
        ("claude", "CLAUDE.md"),
        ("pi", "AGENTS.md"),
        ("antigravity", "AGENTS.md"),
    ):
        if (root / "clients" / client / "adapter.md").is_file():
            targets[client] = root / "clients" / client / filename
    if (root / "clients/cursor/rules").is_dir():
        targets["cursor"] = root / "clients/cursor/rules/global-agents.mdc"
    return targets


def render_contexts(root: Path, dry: bool, transaction: Transaction | None = None) -> None:
    core = (root / "shared/context/core.md").read_text(encoding="utf-8")
    if not core.endswith("\n"):
        core += "\n"
    for client, target in context_targets(root).items():
        rendered = rendered_context(client, core, repo_root=root)
        current = target.read_text(encoding="utf-8") if target.exists() else None
        if current == rendered:
            print(f"OK     {target} (generated context current)")
            continue
        print(f"WRITE  {target} (generated context)")
        if dry:
            continue
        if transaction is None:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(rendered, encoding="utf-8")
            continue
        if target.exists():
            backup = transaction.backup_root / "repo-context" / target.relative_to(root)
            backup.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(target, backup)
            transaction.copied.append((backup, target))
        else:
            transaction.created.append(target)
        temp = target.with_suffix(target.suffix + ".tmp")
        temp.write_text(rendered, encoding="utf-8")
        os.replace(temp, target)
        transaction.written_hashes[target] = hashlib.sha256(target.read_bytes()).hexdigest()


def ensure_link(
    path: Path,
    target: Path,
    *,
    root: Path,
    home: Path,
    dry: bool,
    transaction: Transaction | None,
    directory: bool,
) -> None:
    if installation.external_owned_target(path, root, home) is not None:
        installation.require_readable_external_skill(path)
        print(f"EXTERNAL {path} (external-owned; preserved)")
        return
    if path.is_symlink() and path.exists() and path.resolve() == target.resolve():
        print(f"OK     {path} -> {target}")
        return
    if path.exists() or path.is_symlink():
        if dry:
            print(f"BACKUP {path}")
        else:
            if transaction is None:
                raise RuntimeError("Transaction required for non-dry-run backup_move")
            transaction.backup_move(path)
    print(f"LINK   {path} -> {target}")
    if not dry:
        if transaction is None:
            raise RuntimeError("Transaction required for non-dry-run link creation")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(target, target_is_directory=directory)
        transaction.created.append(path)


def ensure_optional_link(
    path: Path,
    target: Path,
    *,
    root: Path,
    home: Path,
    dry: bool,
    transaction: Transaction | None,
    directory: bool,
) -> None:
    if not target.exists():
        print(f"SKIP   {path} ({target.name} not present in repo)")
        return
    ensure_link(path, target, root=root, home=home, dry=dry, transaction=transaction, directory=directory)


def _is_generated_link(path: Path, generated_base: Path) -> bool:
    if not path.is_symlink():
        return False
    resolved = Path(os.path.realpath(path))
    resolved_base = generated_base.resolve()
    return resolved == resolved_base or resolved_base in resolved.parents


def ensure_skill_root(
    path: Path,
    stage_dir: Path,
    *,
    root: Path,
    home: Path,
    host: str | None,
    dry: bool,
    transaction: Transaction | None,
) -> None:
    generated_base = root / ".generated"
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        if dry:
            print(f"BACKUP {path} (migrate skill root to directory)")
        else:
            if transaction is None:
                raise RuntimeError("Transaction required for skill root migration")
            transaction.backup_move(path)
    if not dry:
        if transaction is None:
            raise RuntimeError("Transaction required for skill root creation")
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.mkdir()
            transaction.created.append(path)
    client = "shared" if stage_dir.name == "shared-skills" else stage_dir.parent.name
    sources = [stage_dir / name for name in sorted(installation.skill_sources(root, client, host=host))]
    source_names = {source.name for source in sources}
    if path.exists() and not path.is_symlink():
        for child in sorted(path.iterdir()):
            if child.name not in source_names and _is_generated_link(child, generated_base):
                if dry:
                    print(f"REMOVE {child} (stale generated skill link)")
                else:
                    if transaction is None:
                        raise RuntimeError("Transaction required for stale link removal")
                    transaction.backup_move(child)
    for source in sources:
        ensure_link(
            path / source.name,
            source,
            root=root,
            home=home,
            dry=dry,
            transaction=transaction,
            directory=True,
        )


def write_text_atomic(path: Path, rendered: str, dry: bool, transaction: Transaction | None) -> None:
    resolved_path = path.resolve(strict=True)
    current = resolved_path.read_text(encoding="utf-8")
    if current == rendered:
        print(f"OK     {resolved_path} (policy already applied)")
        return
    print(f"BACKUP {resolved_path}")
    print(f"WRITE  {resolved_path}")
    if dry:
        return
    if transaction is None:
        raise RuntimeError("Transaction required for atomic config write")
    before = resolved_path.read_bytes()
    if transaction.input_bytes.get(resolved_path, before) != before:
        raise RuntimeError(f"Concurrent configuration change: {resolved_path}; refusing stale write")
    backup = transaction.backup_root / resolved_path.as_posix().lstrip("/").replace("/", "__")
    backup.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(resolved_path, backup)
    transaction.copied.append((backup, resolved_path))
    fd, name = tempfile.mkstemp(prefix=f".{resolved_path.name}.", dir=resolved_path.parent)
    temp = Path(name)
    try:
        os.fchmod(fd, resolved_path.stat().st_mode & 0o777)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(rendered)
            stream.flush()
            os.fsync(stream.fileno())
        if resolved_path.read_bytes() != before:
            raise RuntimeError(f"Concurrent configuration change: {resolved_path}; refusing stale write")
        os.replace(temp, resolved_path)
        transaction.written_hashes[resolved_path] = hashlib.sha256(resolved_path.read_bytes()).hexdigest()
    finally:
        if temp.exists():
            temp.unlink()


def build_generated(
    root: Path,
    *,
    host: str | None,
    dry: bool,
    transaction: Transaction | None,
) -> Path:
    generated_root = root / ".generated"
    current = generated_root / "current"
    if dry:
        print(f"PLAN   generated tree -> {current}")
        return current
    if current.is_symlink() and current.is_dir():
        matches = True
        for client in ("shared", "claude", "pi", "codex"):
            base = current / ("shared-skills" if client == "shared" else f"{client}/skills")
            expected = installation.skill_sources(root, client, host=host)
            if not base.is_dir() or {p.name for p in base.iterdir()} != set(expected):
                matches = False
                break
            if any(
                not (base / n).is_symlink()
                or not (base / n).exists()
                or (base / n).resolve() != p.resolve()
                for n, p in expected.items()
            ):
                matches = False
                break
        if matches:
            print(f"OK     {current} (generated routing unchanged)")
            return current
    if transaction is None:
        raise RuntimeError("Transaction required for building generated routing tree")
    generated_root.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix="build-", dir=generated_root))
    transaction.generated_stages.append(stage)
    try:
        for client in ("shared", "claude", "pi", "codex"):
            destination = stage / ("shared-skills" if client == "shared" else f"{client}/skills")
            destination.mkdir(parents=True, exist_ok=True)
            for name, source in installation.skill_sources(root, client, host=host).items():
                (destination / name).symlink_to(source.resolve(), target_is_directory=True)
        next_link = generated_root / f".current-{uuid.uuid4().hex}.new"
        next_link.symlink_to(stage.name, target_is_directory=True)
        old_target: str | None = None
        if current.is_symlink():
            old_target = os.readlink(current)
        elif current.exists():
            transaction.backup_move(current)
        os.replace(next_link, current)
        transaction.replaced_links.append((current, old_target))
        return current
    except Exception:
        if stage.exists():
            remove_path(stage)
        raise


def prune_generated(root: Path, home: Path, *, keep: int = 2) -> None:
    generated_root = root / ".generated"
    current = generated_root / "current"
    if not current.is_symlink():
        return
    live = os.path.realpath(current)
    stages = sorted(
        (p for p in generated_root.iterdir() if p.is_dir() and p.name.startswith("build-")),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    stale = [p for p in stages if os.path.realpath(p) != live][max(0, keep - 1) :]
    for path in stale:
        archive = home / ".agent-config-backups" / "generated-archives"
        archive.mkdir(parents=True, exist_ok=True, mode=0o700)
        destination = archive / f"{path.name}-{uuid.uuid4().hex[:8]}"
        print(f"ARCHIVE {path} -> {destination}")
        shutil.move(str(path), str(destination))


def apply_owned_entries(root: Path, home: Path, dry: bool, transaction: Transaction | None) -> None:
    for path, source, owned in installation.extra_contexts(root, home):
        if not owned:
            print(f"PRESERVE {path} (unowned context entry)")
            continue
        ensure_link(path, source, root=root, home=home, dry=dry, transaction=transaction, directory=False)
    for source in context_policy.rule_sources(root):
        relative = source.relative_to(root / "clients/claude/rules")
        ensure_link(
            home / ".claude/rules" / relative,
            source,
            root=root,
            home=home,
            dry=dry,
            transaction=transaction,
            directory=False,
        )
    cursor_rules_dir = root / "clients/cursor/rules"
    if cursor_rules_dir.is_dir():
        for source in sorted(cursor_rules_dir.glob("*.mdc")):
            if source.name == "global-agents.mdc":
                continue
            ensure_link(
                home / ".cursor/rules" / source.name,
                source,
                root=root,
                home=home,
                dry=dry,
                transaction=transaction,
                directory=False,
            )
    ensure_optional_link(
        home / ".gemini/config/AGENTS.md",
        root / "clients/antigravity/AGENTS.md",
        root=root,
        home=home,
        dry=dry,
        transaction=transaction,
        directory=False,
    )
    ag_rules_dir = root / "clients/antigravity/rules"
    if ag_rules_dir.is_dir():
        for source in sorted(ag_rules_dir.glob("*.md")):
            ensure_link(
                home / ".gemini/config/rules" / source.name,
                source,
                root=root,
                home=home,
                dry=dry,
                transaction=transaction,
                directory=False,
            )
    for name in PLAYBOOK_ITEMS:
        playbook_target = root / "shared/playbook" / name
        ensure_optional_link(
            home / ".agent-playbook" / name,
            playbook_target,
            root=root,
            home=home,
            dry=dry,
            transaction=transaction,
            directory=playbook_target.is_dir(),
        )


def validate_live_configs(home: Path) -> None:
    claude_settings = home / ".claude/settings.json"
    if claude_settings.is_file():
        json.loads(claude_settings.read_text(encoding="utf-8"))
    codex_config = home / ".codex/config.toml"
    if codex_config.is_file():
        tomllib.loads(codex_config.read_text(encoding="utf-8"))


def _apply(
    root: Path,
    home: Path,
    *,
    dry: bool,
    context_skills: bool,
    host: str | None = None,
) -> Path | None:
    installation.verify_skill_inputs(root, home, host=host)
    context_policy.verify_rule_inputs(root, home)
    retirements = context_policy.retirement_candidates(root, home)
    retirements.extend(installation.zcode_duplicates(root, home, host=host, preview=dry))
    claude_settings = home / ".claude/settings.json"
    codex_config = home / ".codex/config.toml"
    if context_skills:
        validate_live_configs(home)
    context_before = {
        p.resolve(): p.read_bytes()
        for p in (claude_settings, codex_config)
        if context_skills and p.is_file()
    }
    context_rendered = context_policy.settings_render(root, home) if context_skills else {}
    if context_skills and (
        {p.resolve() for p in context_rendered} != set(context_before)
        or any(not p.is_file() or p.read_bytes() != before for p, before in context_before.items())
    ):
        raise RuntimeError("Context settings changed during preview; refusing stale installation")

    if dry:
        for path in retirements:
            print(f"RETIRE {path} (reviewed link; recoverable backup)")
        render_contexts(root, True, None)
        generated_root = build_generated(root, host=host, dry=True, transaction=None)
        for path, target in (
            (home / ".claude/CLAUDE.md", root / "clients/claude/CLAUDE.md"),
            (home / ".pi/agent/AGENTS.md", root / "clients/pi/AGENTS.md"),
            (home / ".codex/AGENTS.md", root / "clients/codex/AGENTS.md"),
        ):
            ensure_link(path, target, root=root, home=home, dry=True, transaction=None, directory=False)
        ensure_optional_link(
            home / ".claude/AGENTS.md",
            root / "clients/claude/AGENTS.md",
            root=root,
            home=home,
            dry=True,
            transaction=None,
            directory=False,
        )
        for dest, stage_sub in (
            (".agents/skills", "shared-skills"),
            (".gemini/config/skills", "shared-skills"),
            (".cursor/skills", "shared-skills"),
            (".claude/skills", "claude/skills"),
            (".pi/agent/skills", "pi/skills"),
        ):
            ensure_skill_root(
                home / dest,
                generated_root / stage_sub,
                root=root,
                home=home,
                host=host,
                dry=True,
                transaction=None,
            )
        if (home / ".config/opencode").is_dir():
            ensure_skill_root(
                home / ".config/opencode/skills",
                generated_root / "shared-skills",
                root=root,
                home=home,
                host=host,
                dry=True,
                transaction=None,
            )
        if (home / ".zcode").is_dir() and not installation.zcode_via_agents(root, host=host):
            ensure_skill_root(
                home / ".zcode/skills",
                generated_root / "shared-skills",
                root=root,
                home=home,
                host=host,
                dry=True,
                transaction=None,
            )
        for source in installation.skill_sources(root, "codex", host=host).values():
            ensure_link(
                home / ".codex/skills" / source.name,
                generated_root / "codex/skills" / source.name,
                root=root,
                home=home,
                dry=True,
                transaction=None,
                directory=True,
            )
        apply_owned_entries(root, home, True, None)
        if context_skills:
            for cfg_path, rendered in context_rendered.items():
                write_text_atomic(cfg_path, rendered, True, None)
        print("DRY RUN complete; no filesystem changes were made.")
        return None

    backup_root = create_backup_root(home)
    transaction = Transaction(
        backup_root,
        capture_config=context_skills,
        config_paths=tuple(context_rendered) if context_skills else (),
    )
    try:
        if context_skills:
            transaction.input_bytes = context_before
        if (
            context_policy.retirement_candidates(root, home)
            + installation.zcode_duplicates(root, home, host=host)
            != retirements
        ):
            raise RuntimeError("Skill retirement inputs changed during preview")
        for path in retirements:
            transaction.backup_move(path)
        render_contexts(root, False, transaction)
        generated_root = build_generated(root, host=host, dry=False, transaction=transaction)
        ensure_link(
            home / ".claude/CLAUDE.md",
            root / "clients/claude/CLAUDE.md",
            root=root,
            home=home,
            dry=False,
            transaction=transaction,
            directory=False,
        )
        ensure_optional_link(
            home / ".claude/AGENTS.md",
            root / "clients/claude/AGENTS.md",
            root=root,
            home=home,
            dry=False,
            transaction=transaction,
            directory=False,
        )
        ensure_link(
            home / ".pi/agent/AGENTS.md",
            root / "clients/pi/AGENTS.md",
            root=root,
            home=home,
            dry=False,
            transaction=transaction,
            directory=False,
        )
        ensure_link(
            home / ".codex/AGENTS.md",
            root / "clients/codex/AGENTS.md",
            root=root,
            home=home,
            dry=False,
            transaction=transaction,
            directory=False,
        )
        for dest, stage_sub in (
            (".agents/skills", "shared-skills"),
            (".gemini/config/skills", "shared-skills"),
            (".cursor/skills", "shared-skills"),
            (".claude/skills", "claude/skills"),
            (".pi/agent/skills", "pi/skills"),
        ):
            ensure_skill_root(
                home / dest,
                generated_root / stage_sub,
                root=root,
                home=home,
                host=host,
                dry=False,
                transaction=transaction,
            )
        if (home / ".config/opencode").is_dir():
            ensure_skill_root(
                home / ".config/opencode/skills",
                generated_root / "shared-skills",
                root=root,
                home=home,
                host=host,
                dry=False,
                transaction=transaction,
            )
        if (home / ".zcode").is_dir() and not installation.zcode_via_agents(root, host=host):
            ensure_skill_root(
                home / ".zcode/skills",
                generated_root / "shared-skills",
                root=root,
                home=home,
                host=host,
                dry=False,
                transaction=transaction,
            )
        codex_skills = home / ".codex/skills"
        if codex_skills.is_symlink() or (codex_skills.exists() and not codex_skills.is_dir()):
            transaction.backup_move(codex_skills)
        if not codex_skills.exists():
            codex_skills.parent.mkdir(parents=True, exist_ok=True)
            codex_skills.mkdir()
            transaction.created.append(codex_skills)
        for source in sorted((generated_root / "codex/skills").iterdir()):
            ensure_link(
                codex_skills / source.name,
                source,
                root=root,
                home=home,
                dry=False,
                transaction=transaction,
                directory=True,
            )
        apply_owned_entries(root, home, False, transaction)
        if context_skills:
            for cfg_path, rendered in context_rendered.items():
                write_text_atomic(cfg_path, rendered, False, transaction)
        problems = installation.installed_issues(root, home, host=host, include_unmanaged=False)
        if context_skills:
            problems += context_policy.issues(root, home)
        if problems:
            raise RuntimeError("Installed-state verification failed: " + "; ".join(problems[:10]))
        receipt_path = transaction_receipt.save(transaction, home=home)
    except Exception:
        transaction.rollback()
        raise
    try:
        prune_generated(root, home)
    except OSError:
        print("WARN old generated stages retained; archival did not complete")
    print(f"BACKUP_ROOT {backup_root}")
    print(f"RECEIPT {receipt_path}")
    return receipt_path


def apply(
    *,
    repo_root: Path = DEFAULT_ROOT,
    home: Path | None = None,
    dry: bool = False,
    scope: str = "context-skills",
    host: str | None = None,
) -> Path | None:
    if scope not in {"context-skills", "links-context"}:
        raise ValueError(f"Unknown sync scope: {scope}")
    resolved_root = repo_root.resolve()
    target_home = Path.home() if home is None else home
    if target_home.is_symlink():
        raise RuntimeError(f"Refusing symlinked installation HOME: {target_home}")
    resolved_home = target_home.resolve()
    if dry:
        return _apply(
            resolved_root,
            resolved_home,
            dry=True,
            context_skills=(scope == "context-skills"),
            host=host,
        )
    installation.assert_stable_source(resolved_root, resolved_home)
    with SyncLock(resolved_home):
        return _apply(
            resolved_root,
            resolved_home,
            dry=False,
            context_skills=(scope == "context-skills"),
            host=host,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["apply"])
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--scope", choices=["context-skills", "links-context"], default="context-skills")
    parser.add_argument("--repo-root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--home", type=Path, default=Path.home())
    parser.add_argument("--host", type=str, default=None)
    args = parser.parse_args(argv)
    apply(
        repo_root=args.repo_root,
        home=args.home,
        dry=args.dry_run,
        scope=args.scope,
        host=args.host,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
