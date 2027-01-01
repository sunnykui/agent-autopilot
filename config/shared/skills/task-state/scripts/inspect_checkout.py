"""Local handoff preflight. No network, chat, project code, file bodies or Git writes."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

SKILL_DIRS = (".agents", ".claude", ".cursor", ".codex")
RULES = (
    "AGENTS.override.md",
    "AGENTS.md",
    "CLAUDE.md",
    "CLAUDE.local.md",
    "GEMINI.md",
    ".claude/CLAUDE.md",
    ".claude/rules",
    ".cursor/rules",
    ".agents/rules",
)
ORIGIN = re.compile(
    r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)"
    r"([a-z0-9][a-z0-9-]*)/([a-z0-9_.-]+?)(?:\.git)?/?",
    re.IGNORECASE | re.ASCII,
)


def git(folder: Path, *args: str) -> bytes:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_OPTIONAL_LOCKS="0",
        GIT_TERMINAL_PROMPT="0",
        GIT_NO_LAZY_FETCH="1",
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_ALLOW_PROTOCOL="",
        GIT_LITERAL_PATHSPECS="1",
    )
    proc = subprocess.run(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "diff.renames=false",
            *args,
        ],
        cwd=folder,
        env=env,
        timeout=5 if args[0] == "status" else 15,
        capture_output=True,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    if proc.returncode:
        raise ValueError("Git metadata unavailable")
    return proc.stdout


def fingerprint(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def origin_identity(root: Path) -> tuple[str | None, str | None]:
    try:
        raw = git(root, "config", "--local", "--no-includes", "--get-all", "remote.origin.url")
        effective = git(root, "remote", "get-url", "--all", "origin")
        if raw.count(b"\n") != 1:
            return None, "unknown-origin"
        if raw != effective:
            return None, "rewritten-origin"
        match = ORIGIN.fullmatch(raw[:-1].decode("ascii"))
        if match and match[2] not in (".", ".."):
            return fingerprint(("/".join(match.groups()).lower()).encode()), None
    except (ValueError, UnicodeError):
        pass
    return None, "unknown-origin"


def paths_for(folder: Path, root: Path) -> list[str]:
    prefixes = [Path(".")]
    for part in folder.relative_to(root).parts:
        prefixes.append(prefixes[-1] / part)
    return [
        str(prefix / item)
        for prefix in prefixes
        for item in (*RULES, *(f"{d}/skills" for d in SKILL_DIRS))
    ] + [".github/copilot-instructions.md", "docs/agent", "docs/agents"]


def codex_budget(root: Path, records: dict[bytes, bytes], paths: list[str]) -> dict[str, Any] | None:
    """Estimate committed guidance for the default Codex names, without reading bodies."""
    docs = {"AGENTS.override.md", "AGENTS.md"}
    selected: set[Path] = set()
    total = 0
    for name in paths:
        path = Path(name)
        if path.name not in docs or path.parent in selected:
            continue
        item = records.get(os.fsencode(name))
        if not item:
            continue
        mode, kind, oid = item.split()
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            return None
        try:
            size = int(git(root, "cat-file", "-s", oid.decode("ascii")))
        except (ValueError, OSError, subprocess.TimeoutExpired):
            return None
        if size:
            selected.add(path.parent)
            total += size
    return {"bytes": total, "files": len(selected), "over_32k": total > 32 * 1024}


def describe(root: Path, commit: str, paths: list[str]) -> dict[str, Any]:
    tree = git(root, "ls-tree", "-rz", commit, "--", *paths)
    entries: dict[bytes, bytes] = {}
    for row in tree.split(b"\0"):
        if row:
            meta, name = row.split(b"\t", 1)
            entries[name] = meta
    skills: dict[str, int] = {}
    for client in SKILL_DIRS:
        pattern = re.compile(rb"(?:^|/)" + re.escape(client.encode()) + rb"/skills/[^/]+/SKILL\.md$")
        skills[client] = sum(bool(pattern.search(path)) for path in entries)
    instruction_names = {Path(r).name.encode() for r in RULES if r.endswith(".md")}
    return {
        "commit": commit,
        "context": fingerprint(tree),
        "codex_default": codex_budget(root, entries, paths),
        "skills": skills,
        "instructions": sum(p.split(b"/")[-1] in instruction_names for p in entries),
    }


def inspect(
    folder: Path,
    target: str | None = None,
    expected: str | None = None,
) -> dict[str, Any]:
    resolved_folder = folder.resolve(strict=True)
    root = Path(os.fsdecode(git(resolved_folder, "rev-parse", "--show-toplevel").removesuffix(b"\n"))).resolve()
    paths = paths_for(resolved_folder, root)
    head = git(root, "rev-parse", "--verify", "HEAD^{commit}").strip().decode("ascii")
    raw_branch = git(root, "rev-parse", "--abbrev-ref", "HEAD").strip()
    current = describe(root, head, paths)
    identity, origin_issue = origin_identity(root)
    reasons: list[str] = []
    if origin_issue:
        reasons.append(origin_issue)
    elif expected is not None and expected != identity:
        reasons.append("different-origin")
    status = ("status", "--porcelain=v1", "-z", "--ignore-submodules=all")
    try:
        if git(root, *status, "--untracked-files=normal"):
            reasons.append("local-changes")
        if git(root, *status, "--untracked-files=all", "--ignored=matching", "--", *paths):
            reasons.append("local-instructions")
    except (subprocess.TimeoutExpired, ValueError, OSError):
        reasons.append("worktree-scan-incomplete")
    other: dict[str, Any] | None = None
    if target is not None:
        if not re.fullmatch(r"[0-9a-f]{7,64}", target):
            reasons.append("invalid-target")
        else:
            oid = ""
            try:
                oid = git(root, "rev-parse", "--verify", target + "^{commit}").strip().decode("ascii")
                if not oid.startswith(target):
                    raise ValueError("Target is not a commit ID")
                other = current if oid == head else describe(root, oid, paths)
            except ValueError:
                reasons.append("target-unavailable")
            if other and oid != head:
                reasons.append("different-revision")
                if current["context"] != other["context"]:
                    reasons.append("different-project-context")
    if git(root, "rev-parse", "--verify", "HEAD^{commit}").strip().decode("ascii") != head:
        reasons.append("head-moved")
    state = "review-required" if reasons else ("aligned" if other else "observed")
    return {
        "state": state,
        "reasons": reasons,
        "head": current,
        "target": other,
        "origin_id": identity,
        "branch_id": None if raw_branch == b"HEAD" else fingerprint(raw_branch),
        "worktree_count": git(root, "worktree", "list", "--porcelain", "-z").count(b"\0\0"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--cwd", type=Path, required=True)
    parser.add_argument("--target", help="Locally available commit, 7-64 lowercase hex digits")
    parser.add_argument("--origin-id", help="Fingerprint obtained independently at the handoff source")
    args = parser.parse_args(argv)
    try:
        report = inspect(args.cwd, args.target, args.origin_id)
    except (ValueError, OSError, subprocess.TimeoutExpired, RuntimeError):
        report = {"state": "unavailable", "reasons": ["git-metadata-unavailable"]}
    print(json.dumps(report, sort_keys=True))
    return int(report["state"] in ("review-required", "unavailable"))


if __name__ == "__main__":
    sys.exit(main())
