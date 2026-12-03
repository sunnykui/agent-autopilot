"""Universal project onboarding: generates authoritative WORKFLOW.md + isolated advisory PROJECT_MAP & exemplars."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from .db import AutopilotDB
from .models import (
    AutopilotError,
    WorkflowConfig,
    default_config_root,
    default_state_root,
    ensure_secure_dir,
    now_iso,
    render_workflow_markdown,
)

_PROD_CD_ACTION_RE = re.compile(
    r"(kubectl\s+apply|helm\s+(?:upgrade|install)|terraform\s+apply|aws\s+ecs\s+update-service|"
    r"fly(?:ctl)?\s+deploy|vercel\s+[^\n]*--prod|wrangler\s+(?:deploy|publish)|npm\s+publish|"
    r"gh\s+release\s+create|docker\s+push|aws\s+ecr|deploy-prod|deploy_prod|production\s+deploy)",
    re.IGNORECASE,
)
_PROD_KEYWORD_RE = re.compile(r"\b(prod|production|live|release)\b", re.IGNORECASE)
_NON_PROD_ONLY_RE = re.compile(r"\b(dev|staging|preview|validation|test|ci)\b", re.IGNORECASE)
_ENV_BLOCK_RE = re.compile(r"^\s*environment\s*:", re.MULTILINE)


def _workflow_triggers_push_to_base(yml_text: str, base_ref: str) -> bool:
    """Conservative static check for whether a GitHub Actions workflow triggers on `push` to `base_ref`."""
    # Match inline `on: [push, ...]` or `on: push` strictly on the SAME line (never `\s*` across newlines!).
    m_inline = re.search(r"(?m)^(?:on|\"on\"|'on')[ \t]*:[ \t]*([^\r\n#]+)", yml_text)
    if m_inline:
        rhs = m_inline.group(1).strip()
        if rhs:
            return bool(re.search(r"\bpush\b", rhs))
    m_on = re.search(r"(?m)^(?:on|\"on\"|'on')[ \t]*:[ \t]*(?:#[^\r\n]*)?$", yml_text)
    if not m_on:
        return False
    after_on = yml_text[m_on.end() :]
    on_lines: list[str] = []
    for ln in after_on.splitlines():
        if ln.strip() and not ln.lstrip().startswith("#") and not ln[0].isspace():
            break
        on_lines.append(ln)
    on_block = "\n".join(on_lines)
    m_push = re.search(r"(?m)^[ \t]+(?:push|\"push\"|'push')[ \t]*:(.*)$", on_block)
    if not m_push:
        return False
    push_indent = len(m_push.group(0)) - len(m_push.group(0).lstrip(" \t"))
    sub_lines: list[str] = []
    for ln in on_block[m_push.end() :].splitlines():
        if ln.strip() and (len(ln) - len(ln.lstrip(" \t"))) <= push_indent:
            break
        sub_lines.append(ln)
    sub_block = "\n".join(sub_lines)
    if not sub_block.strip():
        return True  # Unfiltered `push:` triggers on all branches including base_ref!
    has_tags_only = bool(re.search(r"(?m)^[ \t]+tags[ \t]*:", sub_block)) and not bool(
        re.search(r"(?m)^[ \t]+branches[ \t]*:", sub_block)
    )
    if has_tags_only:
        return False
    m_br = re.search(r"(?m)^[ \t]+branches[ \t]*:[ \t]*([^\r\n#]*)", sub_block)
    if not m_br:
        return True  # `push:` with only `paths:` still triggers on base_ref!
    br_inline = m_br.group(1).strip()
    if br_inline:
        return base_ref in br_inline or "*" in br_inline
    br_indent = len(m_br.group(0)) - len(m_br.group(0).lstrip(" \t"))
    for ln in sub_block[m_br.end() :].splitlines():
        if ln.strip() and (len(ln) - len(ln.lstrip(" \t"))) <= br_indent:
            break
        if base_ref in ln or "*" in ln:
            return True
    return False


def _read_workflows_from_managed_gitdir(managed_gitdir: Path, base_sha: str) -> tuple[str, dict[str, str]]:
    """Read `(workflows_tree_sha, {filename: text})` from authoritative `managed_gitdir` at `base_sha`."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": "/tmp",
        "LANG": "C.UTF-8",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_DIR": str(managed_gitdir.resolve()),
    }
    base_chk = subprocess.run(
        ["git", "rev-parse", "--verify", f"{base_sha}^{{tree}}"],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if base_chk.returncode != 0 or not base_chk.stdout.strip():
        return "unknown", {}
    rev = subprocess.run(
        ["git", "rev-parse", "--verify", f"{base_sha}:.github/workflows"],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if rev.returncode != 0 or not rev.stdout.strip():
        return "none", {}
    tree_sha = rev.stdout.strip()
    ls = subprocess.run(
        ["git", "ls-tree", "-r", "--name-only", tree_sha],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    files: dict[str, str] = {}
    if ls.returncode == 0:
        for rel in sorted(x.strip() for x in ls.stdout.splitlines() if x.strip()):
            if not rel.endswith((".yml", ".yaml")):
                continue
            show = subprocess.run(
                ["git", "show", f"{tree_sha}:{rel}"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if show.returncode == 0:
                files[rel] = show.stdout
    return tree_sha, files


def _read_workflows_from_repo_dir(repo_dir: Path) -> tuple[str, dict[str, str]]:
    """Read `(deterministic_sha, {filename: text})` from a local workspace `.github/workflows`."""
    wf_dir = repo_dir / ".github" / "workflows"
    if not wf_dir.is_dir():
        return "none", {}
    # Prefer git tree hash at HEAD if workspace is a git repo so it matches managed_gitdir's base_sha tree hash!
    git_tree = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--verify", "HEAD:.github/workflows"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    files: dict[str, str] = {}
    h = hashlib.sha256()
    for p in sorted(wf_dir.iterdir()):
        if p.is_file() and not p.is_symlink() and p.suffix.lower() in (".yml", ".yaml"):
            txt = p.read_text(encoding="utf-8", errors="replace")
            files[p.name] = txt
            h.update(p.name.encode("utf-8") + b"\0" + txt.encode("utf-8") + b"\0")
    if git_tree.returncode == 0 and git_tree.stdout.strip():
        return git_tree.stdout.strip(), files
    return (h.hexdigest()[:40] if files else "none"), files


def inspect_repo_prod_cd_risk(
    *,
    repo_dir: Path | None = None,
    managed_gitdir: Path | None = None,
    base_sha: str | None = None,
    base_ref: str = "main",
) -> dict[str, Any]:
    """Static veto gate checking whether pushing/merging to `base_ref` can trigger un-gated production deploys.

    Note: A clean scan NEVER alone authorizes auto-merge (external CD like Vercel/Argo is invisible to workflow scans);
    auto-merge additionally requires operator attestation bound to `workflows_tree_sha` (`extra.prod_cd_gate_workflows_sha`).
    """
    if managed_gitdir is not None and base_sha:
        tree_sha, files = _read_workflows_from_managed_gitdir(managed_gitdir, base_sha)
        if tree_sha == "unknown":
            return {
                "workflows_tree_sha": "unknown",
                "workflows_scanned": 0,
                "auto_prod_deploy_on_base": True,
                "flagged_workflows": ["<unreadable_base_tree>"],
                "unverified_environments": [],
            }
    elif repo_dir is not None and repo_dir.is_dir():
        tree_sha, files = _read_workflows_from_repo_dir(repo_dir)
    else:
        return {
            "workflows_tree_sha": "unknown",
            "workflows_scanned": 0,
            "auto_prod_deploy_on_base": True,
            "flagged_workflows": ["<unreadable_repo_workflows>"],
            "unverified_environments": [],
        }

    flagged: list[str] = []
    unverified_envs: list[str] = []
    for fname, content in sorted(files.items()):
        if not _workflow_triggers_push_to_base(content, base_ref):
            continue
        has_action = bool(_PROD_CD_ACTION_RE.search(content))
        fname_l = fname.lower()
        is_dev_only_name = bool(_NON_PROD_ONLY_RE.search(fname_l)) and not bool(_PROD_KEYWORD_RE.search(fname_l))
        has_prod_word = bool(_PROD_KEYWORD_RE.search(fname_l)) or bool(_PROD_KEYWORD_RE.search(content))
        # Distinguish dev-only image builds (e.g. `jp-dev-images.yml` with zero `prod`/`production` refs) from prod CD!
        if has_action and has_prod_word and not is_dev_only_name:
            if _ENV_BLOCK_RE.search(content):
                unverified_envs.append(fname)
            else:
                flagged.append(fname)
    return {
        "workflows_tree_sha": tree_sha,
        "workflows_scanned": len(files),
        "auto_prod_deploy_on_base": bool(flagged),
        "flagged_workflows": flagged,
        "unverified_environments": unverified_envs,
    }


def _discover_exemplar_files(repo_dir: Path, max_files: int = 8) -> dict[str, list[str]]:
    """Auto-discover clean, representative source files per top-level module for Principle 05 (Shortcut = Answer)."""
    buckets: dict[str, list[str]] = {}
    if not repo_dir.is_dir():
        return buckets
    candidates_roots = ["apps", "packages", "services", "crates", "src", "skills", "lib"]
    for root_name in candidates_roots:
        rpath = repo_dir / root_name
        if not rpath.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(rpath):
            dirnames[:] = [
                d
                for d in dirnames
                if d not in ("node_modules", "dist", "build", ".git", "__pycache__", "migrations", "target")
            ]
            dp = Path(dirpath)
            for fn in sorted(filenames):
                if not fn.endswith((".ts", ".tsx", ".py", ".rs", ".mjs")):
                    continue
                if ".test." in fn or ".spec." in fn or fn.startswith("test_"):
                    continue
                rel = str((dp / fn).relative_to(repo_dir))
                top_mod = "/".join(rel.split("/")[:2])
                lst = buckets.setdefault(top_mod, [])
                if len(lst) < 2:
                    lst.append(rel)
            if sum(len(v) for v in buckets.values()) >= max_files:
                return buckets
    return buckets


def _inspect_repo_anatomy(repo_dir: Path) -> dict[str, Any]:
    """Inspect a repository (even a brand-new stranger repo with no SOP) to extract stack, module, and risk boundaries."""
    if not repo_dir.is_dir():
        return {
            "has_repo_sop": False,
            "sop_files": [],
            "package_manager": "unknown",
            "subpackages": [],
            "migration_dirs": [],
            "sensitive_boundaries": [],
            "test_runners": [],
        }
    sop_files = [
        rel
        for rel in ("AGENTS.md", "CLAUDE.md", ".cursorrules", "CONTRIBUTING.md")
        if (repo_dir / rel).is_file() and not (repo_dir / rel).is_symlink()
    ]
    pkg_mgr = "unknown"
    for lock_rel, mgr_name in (
        ("pnpm-lock.yaml", "pnpm"),
        ("pnpm-workspace.yaml", "pnpm"),
        ("yarn.lock", "yarn"),
        ("package-lock.json", "npm"),
        ("bun.lockb", "bun"),
        ("Cargo.lock", "cargo"),
        ("Cargo.toml", "cargo"),
        ("go.mod", "go"),
        ("uv.lock", "uv"),
        ("poetry.lock", "poetry"),
        ("pyproject.toml", "python"),
    ):
        if (repo_dir / lock_rel).is_file():
            pkg_mgr = mgr_name
            break

    subpackages: list[str] = []
    for group in ("apps", "packages", "services", "crates"):
        gdir = repo_dir / group
        if gdir.is_dir() and not gdir.is_symlink():
            for child in sorted(gdir.iterdir()):
                if child.is_dir() and not child.name.startswith(".") and not child.is_symlink():
                    subpackages.append(f"{group}/{child.name}")

    migration_dirs: list[str] = []
    sensitive_boundaries: list[str] = []
    for cand in (
        "prisma/migrations",
        "apps/api/prisma/migrations",
        "migrations",
        "drizzle",
        "db/migrations",
    ):
        if (repo_dir / cand).is_dir():
            migration_dirs.append(cand)
    for root_scan in (repo_dir / "src", repo_dir / "apps", repo_dir / "packages", repo_dir / "services"):
        if not root_scan.is_dir() or root_scan.is_symlink():
            continue
        for dirpath, dirnames, _ in os.walk(root_scan):
            dirnames[:] = [
                d
                for d in dirnames
                if d not in ("node_modules", "dist", "build", ".git", "__pycache__", "target", ".next")
            ]
            dp = Path(dirpath)
            rel_d = dp.relative_to(repo_dir).as_posix()
            leaf_l = dp.name.lower()
            if leaf_l in ("auth", "billing", "payments", "credits", "security", "egress-gateway", "migrations", "i18n", "locales"):
                if len(sensitive_boundaries) < 16:
                    sensitive_boundaries.append(rel_d)

    test_runners: list[str] = []
    pkg_json = repo_dir / "package.json"
    if pkg_json.is_file():
        with contextlib.suppress(OSError, json.JSONDecodeError):
            raw_pkg = pkg_json.read_text(encoding="utf-8")
            for runner in ("vitest", "playwright", "jest", "mocha"):
                if runner in raw_pkg and runner not in test_runners:
                    test_runners.append(runner)
    if (repo_dir / "pyproject.toml").is_file() or (repo_dir / "pytest.ini").is_file():
        test_runners.append("pytest")
    if (repo_dir / "tests").is_dir() and "unittest" not in test_runners:
        test_runners.append("unittest")
    if (repo_dir / "Cargo.toml").is_file():
        test_runners.append("cargo")
    if (repo_dir / "go.mod").is_file():
        test_runners.append("go-test")

    return {
        "has_repo_sop": bool(sop_files),
        "sop_files": sop_files,
        "package_manager": pkg_mgr,
        "subpackages": subpackages[:24],
        "migration_dirs": migration_dirs,
        "sensitive_boundaries": sorted(set(sensitive_boundaries)),
        "test_runners": test_runners,
    }


def _synthesize_cold_start_sop_markdown(
    *,
    project_id: str,
    kind: str,
    ws_resolved: Path,
    authorized_base_ref: str,
    branch_prefix: str,
    trust_tier: str,
    eff_verify: str,
    eff_scope: tuple[str, ...],
    repo_notes: str,
    anatomy: dict[str, Any],
) -> str:
    """Synthesize authoritative SOP contract in WORKFLOW.md so even a brand-new stranger repo starts with battle-tested guardrails."""
    if kind != "issue":
        return (
            f"# {project_id} Autopilot Authoritative Contract\n\n"
            f"- Kind: `{kind}` | Workspace: `{ws_resolved}`\n"
            f"- Base Branch: `{authorized_base_ref}` | Branch Prefix: `{branch_prefix}` | Tier: `{trust_tier}`\n"
            f"- Notes: {repo_notes}\n"
        )
    sop_mode = (
        f"Existing repo SOP detected ({', '.join(f'`{x}`' for x in anatomy['sop_files'])}) — read & honor all repo-local `AGENTS.md` files."
        if anatomy.get("has_repo_sop")
        else "Cold-start stranger repository (no `AGENTS.md` in repo) — enforcing synthesized Universal Engineering SOP below."
    )
    subpkg_line = ", ".join(f"`{x}`" for x in (anatomy.get("subpackages") or [])[:10]) or "(single-package layout)"
    sens_line = ", ".join(f"`{x}`" for x in (anatomy.get("sensitive_boundaries") or [])[:10]) or "(standard paths)"
    mig_line = ", ".join(f"`{x}`" for x in (anatomy.get("migration_dirs") or [])) or "(none detected)"
    scope_line = ", ".join(f"`{x}`" for x in eff_scope) or "(none)"
    return (
        f"# {project_id} Autopilot Authoritative SOP Contract\n\n"
        f"- **Kind**: `{kind}` | **Workspace**: `{ws_resolved}` | **Package Manager**: `{anatomy.get('package_manager', 'unknown')}`\n"
        f"- **Base Branch**: `{authorized_base_ref}` | **Branch Prefix**: `{branch_prefix}` | **Tier**: `{trust_tier}`\n"
        f"- **Write Scope**: {scope_line}\n"
        f"- **Authoritative Verify Gate**: `{eff_verify}` ({repo_notes})\n"
        f"- **SOP Mode**: {sop_mode}\n"
        f"- **Detected Modules**: {subpkg_line}\n"
        f"- **High-Risk / Sensitive Boundaries**: {sens_line} | **Migrations**: {mig_line}\n\n"
        f"## Universal Engineering Hard Invariants (Mandatory for Writer & Referee)\n"
        f"1. **Fail-Closed Context Reading**: Read all linked files, sibling modules, and issue context completely before editing. "
        f"If requirements are genuinely contradictory, missing external credentials, or require paid/destructive choices, stop and output `NEEDS_HUMAN_DECISION: <one-sentence question + recommended default>`.\n"
        f"2. **Test-First (`Red -> Green`) & Whole-Class Root-Cause Fix**: Reproduce every bug with a failing regression test first; "
        f"fix the root cause in the authoritative state-owning layer (never mask upstream dirty state with UI-only `if` patches), and sweep sibling call sites across the workspace so solving 1 issue eliminates its entire bug class.\n"
        f"3. **Self-Evolving Anti-Recurrence Guard**: Every fix must leave behind an executable contract/regression test or narrowed type so the defect class cannot silently regress.\n"
        f"4. **Model-Judged Multi-Family Escalation**: If a change touches auth, billing/credits, schema migrations, subtle concurrency, or cross-service contracts, emit `ESCALATE_MULTI_REFEREE: <reason>` to invoke parallel independent flagship referees.\n"
        f"5. **Two-Stage Issue Closure**: When post-merge Dev/E2E acceptance is enabled (`extra.require_dev_acceptance: true`), PR bodies MUST reference issues with `Refs #N` (never `Fixes/Closes/Resolves #N`).\n"
    )


def _bootstrap_stranger_repo_sop_files(
    *,
    repo_dir: Path,
    project_id: str,
    inferred_verify: str,
    anatomy: dict[str, Any],
) -> dict[str, str]:
    """Optionally bootstrap starter `AGENTS.md` and `scripts/ap-verify.sh` inside a cold-start repository without clobbering existing files."""
    created: dict[str, str] = {}
    if not repo_dir.is_dir() or repo_dir.is_symlink():
        return created

    verify_rel = "scripts/ap-verify.sh"
    verify_abs = repo_dir / verify_rel
    if not verify_abs.exists() and not (repo_dir / "scripts" / "verify.sh").exists():
        scripts_dir = repo_dir / "scripts"
        if not scripts_dir.is_symlink():
            scripts_dir.mkdir(parents=True, exist_ok=True)
            inner_cmd = inferred_verify if inferred_verify and "ap-verify.sh" not in inferred_verify else "true"
            verify_abs.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                f"# Auto-bootstrapped deterministic verification gate for {project_id}\n"
                f"{inner_cmd}\n",
                encoding="utf-8",
            )
            os.chmod(verify_abs, 0o755)
            created["verify_script"] = str(verify_abs)

    agents_abs = repo_dir / "AGENTS.md"
    if not agents_abs.exists():
        subpkg_bullets = "\n".join(f"- `{m}`" for m in (anatomy.get("subpackages") or [])) or "- Single-package repository"
        eff_gate = "bash scripts/ap-verify.sh" if verify_abs.is_file() else inferred_verify
        agents_abs.write_text(
            f"# {project_id} Engineering SOP (`AGENTS.md`)\n\n"
            f"## Module Map\n{subpkg_bullets}\n\n"
            f"## Verification Gate\n"
            f"- Run `{eff_gate}` before opening or updating any PR.\n\n"
            f"## Core Rules\n"
            f"1. **Test-First (`Red -> Green`)**: Add or update a failing regression/contract test before fixing bugs.\n"
            f"2. **Owning-Layer Root Cause**: Fix bugs in the module that owns the authoritative state and sweep sibling call sites across the repo.\n"
            f"3. **Safe Migrations**: Never ship destructive SQL migrations (`DROP`, `TRUNCATE`, non-nullable `ADD COLUMN` without `DEFAULT`) without explicit human sign-off.\n",
            encoding="utf-8",
        )
        created["agents_md"] = str(agents_abs)
    return created


def _is_verify_cli_usable_in_clean_tree(repo_dir: Path, cli_rel: str) -> bool:
    """`verify_ring` runs against `$CLEAN_TREE` exported from git `HEAD`; an untracked `scripts/ap-verify.sh` would fail until committed!"""
    if not (repo_dir / cli_rel).is_file():
        return False
    if not (repo_dir / ".git").exists():
        return True
    head_chk = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--verify", "HEAD"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if head_chk.returncode != 0:
        return True
    tracked = subprocess.run(
        ["git", "-C", str(repo_dir), "cat-file", "-e", f"HEAD:{cli_rel}"],
        capture_output=True,
        timeout=5,
        check=False,
    )
    return tracked.returncode == 0


def _infer_repo_defaults(repo_dir: Path) -> tuple[str, list[str], str]:
    """Infer (verify_cmd, write_scope, repo_notes) from explicit verify CLIs first, then repo manifests and AGENTS.md."""
    agents_txt = (repo_dir / "AGENTS.md").read_text(encoding="utf-8", errors="replace") if (repo_dir / "AGENTS.md").is_file() else ""
    for cli_rel in ("scripts/ap-verify.sh", "scripts/verify.sh"):
        if _is_verify_cli_usable_in_clean_tree(repo_dir, cli_rel):
            # Never auto-include `scripts/**` in write_scope when a repo verify CLI lives under scripts/
            # (and policy_manifest.json hard-stops tampering with scripts/{ap-verify,verify,check}.sh).
            scopes = [d + "/**" for d in ("apps", "packages", "services", "crates", "src", "skills", "tests", "docs") if (repo_dir / d).is_dir()]
            return (f"bash {cli_rel}", scopes or ["src/**", "tests/**"], f"Project-dedicated verify CLI ({cli_rel}).")
    pkg_json = repo_dir / "package.json"
    if pkg_json.is_file():
        pkg = json.loads(pkg_json.read_text(encoding="utf-8"))
        scripts = pkg.get("scripts") or {}
        pkg_mgr_field = str(pkg.get("packageManager") or "").lower()
        if (repo_dir / "pnpm-lock.yaml").is_file() or (repo_dir / "pnpm-workspace.yaml").is_file() or "pnpm" in pkg_mgr_field:
            mgr = "pnpm"
        elif (repo_dir / "yarn.lock").is_file() or "yarn" in pkg_mgr_field:
            mgr = "yarn"
        elif (repo_dir / "bun.lock").is_file() or (repo_dir / "bun.lockb").is_file() or "bun" in pkg_mgr_field:
            mgr = "bun"
        else:
            mgr = "npm"
        run_prefix = f"{mgr} run"
        test_cmd = f"{mgr} test" if mgr != "yarn" else "yarn test"
        if "no tests allowed" in agents_txt.lower():
            # Repo policy explicitly forbids unit tests in AGENTS.md: rely on static typecheck + lint + format:check
            parts = [
                f"{run_prefix} typecheck" if "typecheck" in scripts else "",
                f"{run_prefix} lint" if "lint" in scripts else "",
                f"{run_prefix} format:check" if "format:check" in scripts else "",
            ]
            vcmd = " && ".join(p for p in parts if p)
            scopes = [d + "/**" for d in ("apps", "packages", "dashboard", "src", "docs") if (repo_dir / d).is_dir()]
            return (
                vcmd or "pnpm -r --parallel typecheck",
                scopes or ["src/**"],
                "AGENTS.md declares no-test policy; static typecheck/lint gates enforced.",
            )
        if "test" in scripts and "typecheck" in scripts:
            scopes = [d + "/**" for d in ("apps", "packages", "services", "src", "skills", "tests") if (repo_dir / d).is_dir()]
            return (f"{run_prefix} typecheck && {test_cmd}", scopes or ["apps/**", "packages/**", "src/**"], f"Node/TS workspace ({mgr}).")
        if "typecheck" in scripts:
            scopes = [d + "/**" for d in ("apps", "packages", "services", "src", "skills", "tests") if (repo_dir / d).is_dir()]
            return (f"{run_prefix} typecheck", scopes or ["apps/**", "packages/**", "src/**"], f"Node/TS workspace ({mgr}).")
        if "test" in scripts:
            scopes = [d + "/**" for d in ("apps", "packages", "services", "src", "skills", "tests") if (repo_dir / d).is_dir()]
            return (test_cmd, scopes or ["apps/**", "packages/**", "src/**"], f"Node/JS workspace ({mgr}).")
    nested_cargos = sorted(p for p in repo_dir.glob("*/Cargo.toml") if not p.parent.name.startswith("."))
    if (repo_dir / "Cargo.toml").is_file():
        member_scopes = [f"{p.parent.name}/**" for p in nested_cargos if p.parent.name not in ("src", "crates", "target")]
        base_rs = [d + "/**" for d in ("src", "crates") if (repo_dir / d).is_dir()] or ["src/**", "crates/**"]
        return ("cargo check", [*member_scopes, *base_rs], "Rust workspace.")
    if nested_cargos:
        first_rel = nested_cargos[0].relative_to(repo_dir)
        sub_name = first_rel.parts[0]
        return (
            f"cargo check --manifest-path {shlex.quote(first_rel.as_posix())}",
            [f"{sub_name}/**", "src/**"],
            f"Nested Rust workspace ({first_rel.as_posix()}).",
        )
    if (repo_dir / "go.mod").is_file():
        scopes = [d + "/**" for d in ("cmd", "internal", "pkg", "api", "src") if (repo_dir / d).is_dir()]
        return ("go test ./...", scopes or ["cmd/**", "internal/**", "pkg/**"], "Go module workspace.")
    if (repo_dir / "scripts" / "check.sh").is_file():
        scopes = [d + "/**" for d in ("apps", "clusters", "src", "tests", "docs") if (repo_dir / d).is_dir()]
        return ("bash scripts/check.sh", scopes or ["src/**", "tests/**"], "Repo gate via scripts/check.sh.")
    if (repo_dir / "pytest.ini").is_file() or (
        (repo_dir / "pyproject.toml").is_file()
        and "[tool.pytest" in (repo_dir / "pyproject.toml").read_text(encoding="utf-8", errors="replace")
    ):
        scopes = [d + "/**" for d in ("src", "app", "packages", "skills", "tests") if (repo_dir / d).is_dir()]
        return ("python3 -B -m pytest", scopes or ["src/**", "tests/**"], "Python pytest workspace.")
    if (repo_dir / "tests").is_dir():
        return ("python3 -B -m unittest discover -s tests -p 'test_*.py'", ["src/**", "skills/**", "tests/**"], "Python workspace.")
    if any(repo_dir.glob("test_*.py")):
        return ("python3 -B -m unittest discover -s . -p 'test_*.py'", ["src/**", "skills/**", "tests/**"], "Python workspace (root tests).")
    return ("python3 -B -m compileall -q .", ["src/**", "skills/**", "tests/**"], "Python workspace (syntax check until tests are added).")


def onboard_project(
    *,
    project_id: str,
    kind: str,
    workspace_path: Path,
    repos: list[str] | None = None,
    authorized_base_ref: str = "main",
    branch_prefix: str = "agent/",
    trust_tier: str = "T1",
    writer_family: str = "codex",
    referee_families: list[str] | tuple[str, ...] | None = None,
    verify_cmd: str | None = None,
    write_scope: list[str] | None = None,
    routine_driver: str = "",
    delegated_cmd: str = "",
    token_file: str = "",
    assignee: str = "@me",
    require_labels: list[str] | None = None,
    schedule_interval_sec: int = 300,
    enabled: bool = True,
    extra: dict[str, Any] | None = None,
    prompt_body: str = "",
    bootstrap_repo_sop: bool = False,
    config_root: Path | None = None,
    state_root: Path | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Create authoritative WORKFLOW.md (0600) + isolated non-authoritative PROJECT_MAP.md / PITFALLS.md / feature-map.json."""
    croot = config_root or default_config_root()
    sroot = state_root or default_state_root()
    ws_resolved = workspace_path.expanduser().resolve()

    prod_cd_gate = (
        inspect_repo_prod_cd_risk(repo_dir=ws_resolved, base_ref=authorized_base_ref)
        if kind in ("issue", "delegated")
        else {"workflows_tree_sha": "none", "workflows_scanned": 0, "auto_prod_deploy_on_base": False, "flagged_workflows": [], "unverified_environments": []}
    )
    if trust_tier in ("T3", "T4") and prod_cd_gate["auto_prod_deploy_on_base"]:
        raise AutopilotError(
            f"Refusing onboard at {trust_tier}: push-to-{authorized_base_ref} production deploy workflow(s) detected without environment gate: "
            f"{prod_cd_gate['flagged_workflows']}"
        )

    proj_cfg_dir = ensure_secure_dir(croot / "projects" / project_id, 0o700)
    workflow_path = proj_cfg_dir / "WORKFLOW.md"

    anatomy = _inspect_repo_anatomy(ws_resolved) if kind in ("issue", "delegated") else {"has_repo_sop": False, "sop_files": [], "package_manager": "unknown", "subpackages": [], "migration_dirs": [], "sensitive_boundaries": [], "test_runners": []}
    pre_verify, _, _ = _infer_repo_defaults(ws_resolved)
    bootstrapped_files: dict[str, str] = {}
    if bootstrap_repo_sop and kind == "issue" and (overwrite or not workflow_path.exists()):
        bootstrapped_files = _bootstrap_stranger_repo_sop_files(
            repo_dir=ws_resolved,
            project_id=project_id,
            inferred_verify=verify_cmd or pre_verify,
            anatomy=anatomy,
        )
        if bootstrapped_files:
            anatomy = _inspect_repo_anatomy(ws_resolved)

    inferred_verify, inferred_scope, repo_notes = _infer_repo_defaults(ws_resolved)
    eff_verify = verify_cmd if verify_cmd is not None else (inferred_verify if kind == "issue" else "")
    eff_scope = tuple(write_scope if write_scope is not None else (inferred_scope if kind == "issue" else []))

    default_body = prompt_body or _synthesize_cold_start_sop_markdown(
        project_id=project_id,
        kind=kind,
        ws_resolved=ws_resolved,
        authorized_base_ref=authorized_base_ref,
        branch_prefix=branch_prefix,
        trust_tier=trust_tier,
        eff_verify=eff_verify,
        eff_scope=eff_scope,
        repo_notes=repo_notes,
        anatomy=anatomy,
    )
    eff_extra = dict(extra or {})
    eff_refs = tuple(str(x).strip() for x in (referee_families or []) if str(x).strip())
    if kind == "issue" and not eff_refs:
        from . import preflight

        usable_fams = [f for f in ("claude", "codex", "agy") if preflight.family_usable(f, self_refreshing=True)[0]]
        if len(usable_fams) == 1 and usable_fams[0] == writer_family:
            # Open-source single-subscription fallback: run clean-room same-family referee and publish Draft PRs safely.
            eff_refs = (writer_family,)
            eff_extra.setdefault("allow_single_family_referee", True)
            if sys.platform == "darwin":
                eff_extra.setdefault("execution_isolation", "host")
            eff_extra.setdefault("use_public_model_defaults", True)
        elif len(usable_fams) >= 2 and writer_family in usable_fams:
            cross_usable = [f for f in usable_fams if f != writer_family]
            if cross_usable:
                eff_refs = (cross_usable[0],)

    cfg = WorkflowConfig(
        project_id=project_id,
        kind=kind,
        enabled=enabled,
        repos=tuple(repos or []),
        workspace_path=str(ws_resolved),
        authorized_base_ref=authorized_base_ref,
        branch_prefix=branch_prefix,
        trust_tier=trust_tier,
        max_in_progress=1,
        max_per_day=24 if kind == "routine" else 5,
        write_scope=eff_scope,
        verify_cmd=eff_verify,
        writer_family=writer_family,
        referee_families=eff_refs,
        schedule_interval_sec=schedule_interval_sec,
        routine_driver=routine_driver or ("custom" if kind == "routine" else ""),
        delegated_cmd=delegated_cmd,
        token_file=token_file,
        assignee=assignee,
        require_labels=tuple(str(x).strip() for x in (require_labels or []) if str(x).strip()),
        extra=eff_extra,
        prompt_body=default_body,
    )

    if overwrite or not workflow_path.exists():
        import uuid as _uuid
        from .models import parse_workflow_file

        rendered = render_workflow_markdown(cfg)
        tmp_wf = proj_cfg_dir / f".WORKFLOW.md.{_uuid.uuid4().hex[:8]}.tmp"
        try:
            tmp_wf.write_text(rendered, encoding="utf-8")
            os.chmod(tmp_wf, 0o600)
            # Validate candidate WORKFLOW.md with the authoritative parser BEFORE publishing!
            parse_workflow_file(tmp_wf)
            if overwrite:
                os.replace(tmp_wf, workflow_path)
            else:
                try:
                    # Atomic non-overwriting publish so concurrent first-time onboard cannot clobber!
                    os.link(tmp_wf, workflow_path)
                except FileExistsError:
                    pass
        finally:
            with contextlib.suppress(OSError):
                if tmp_wf.exists():
                    tmp_wf.unlink()

    # Non-authoritative advisory files (Principle 02 + 03 + 05)
    adv_dir = ensure_secure_dir(sroot / "advisory" / project_id, 0o700)
    exemplars = _discover_exemplar_files(ws_resolved) if kind in ("issue", "delegated") else {}

    fmap_path = adv_dir / "feature-map.json"
    fmap_path.write_text(
        json.dumps(
            {
                "project_id": project_id,
                "generated_at": now_iso(),
                "authoritative": False,
                "anatomy": anatomy,
                "exemplar_files_by_module": exemplars,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    pmap_path = adv_dir / "PROJECT_MAP.md"
    if overwrite or not pmap_path.exists():
        exemplar_lines = "\n".join(
            f"- `{mod}`: " + ", ".join(f"`{f}`" for f in files)
            for mod, files in exemplars.items()
        ) or "- (Routine / non-code workspace)"
        subpkg_summary = ", ".join(f"`{m}`" for m in (anatomy.get("subpackages") or [])[:12]) or "(single-package)"
        sens_summary = ", ".join(f"`{m}`" for m in (anatomy.get("sensitive_boundaries") or [])[:12]) or "(none detected)"
        pmap_path.write_text(
            f"# 5-Second Genius Map: `{project_id}` (Advisory Only)\n\n"
            f"- **Workspace**: `{ws_resolved}`\n"
            f"- **Repos**: {', '.join(repos or ['(local routine)'])}\n"
            f"- **Package Manager / Runners**: `{anatomy.get('package_manager', 'unknown')}` / {', '.join(f'`{r}`' for r in (anatomy.get('test_runners') or [])) or '(default)'}\n"
            f"- **Modules**: {subpkg_summary}\n"
            f"- **High-Risk Boundaries**: {sens_summary}\n"
            f"- **Executable DoD Gate**: `{eff_verify or '(routine probe)'}`\n"
            f"- **Repo Rules**: {repo_notes}\n\n"
            f"## Golden Exemplar Files (Copy Idioms From Here)\n{exemplar_lines}\n",
            encoding="utf-8",
        )

    pit_path = adv_dir / "PITFALLS.md"
    if not pit_path.exists():
        pit_path.write_text(
            f"# {project_id} Pitfall Rules (Advisory — Excluded from Referee & Visual)\n\n",
            encoding="utf-8",
        )

    return {
        "project_id": project_id,
        "workflow_path": str(workflow_path),
        "advisory_dir": str(adv_dir),
        "project_map": str(pmap_path),
        "feature_map": str(fmap_path),
        "pitfalls": str(pit_path),
        "prod_cd_gate": prod_cd_gate,
        "bootstrapped_repo_sop": bootstrapped_files,
        "cold_start_sop_synthesized": bool(kind == "issue" and not anatomy.get("has_repo_sop")),
    }


def import_legacy_autopilot_state(
    *,
    db: AutopilotDB,
    legacy_state_dir: Path,
    backup_dir: Path,
    project_id: str = "default",
) -> dict[str, Any]:
    """Backup legacy autopilot state non-destructively (preserving mtimes), import terminal issues, and write tombstone."""
    import uuid as _uuid
    from .models import AutopilotError

    src = legacy_state_dir.resolve()
    dst = backup_dir.resolve()
    if src == dst or src in dst.parents or dst in src.parents:
        raise AutopilotError(f"Refusing overlapping legacy_state_dir={src} and backup_dir={dst}")

    ensure_secure_dir(dst.parent, 0o700)
    final_backup = dst
    if src.is_dir():
        stage_dst = dst.parent / f".{dst.name}.staging-{_uuid.uuid4().hex[:8]}"
        shutil.copytree(src, stage_dst, copy_function=shutil.copy2)
        src_files = sum(1 for p in src.rglob("*") if p.is_file())
        dst_files = sum(1 for p in stage_dst.rglob("*") if p.is_file())
        if src_files != dst_files:
            shutil.rmtree(stage_dst, ignore_errors=True)
            raise AutopilotError(f"Backup verification failed: {dst_files} != {src_files} files")
        if dst.exists():
            prev_dst = dst.parent / f"{dst.name}.prev-{_uuid.uuid4().hex[:8]}"
            os.replace(dst, prev_dst)
            os.replace(stage_dst, dst)
            shutil.rmtree(prev_dst, ignore_errors=True)
        else:
            os.replace(stage_dst, dst)

    imported: list[str] = []
    repo_to_pid: dict[str, str] = {}
    cfg_projects = default_config_root() / "projects"
    if cfg_projects.is_dir():
        from .models import parse_workflow_file
        for wf_p in sorted(cfg_projects.glob("*/WORKFLOW.md")):
            with contextlib.suppress(Exception):
                wfc = parse_workflow_file(wf_p)
                for rp in wfc.repos:
                    repo_to_pid[rp] = wfc.project_id
    state_sub = legacy_state_dir / "state"
    if state_sub.is_dir():
        for jf in sorted(state_sub.glob("*.json")):
            data = json.loads(jf.read_text(encoding="utf-8"))
            repo = str(data.get("repo") or "")
            num = data.get("issueNumber") or data.get("number")
            term = str(data.get("terminal") or "")
            if repo and num:
                ukey = f"{repo}#{int(num)}"
                eff_pid = repo_to_pid.get(repo, project_id)
                db.ensure_work_unit(unit_key=ukey, project_id=eff_pid, repo=repo, issue_number=int(num))
                if term == "done":
                    db.mark_unit_done(ukey)
                elif term:
                    db.mark_unit_needs_human(ukey, f"imported_legacy_terminal:{term}")
                imported.append(ukey)

    tombstone: Path | None = None
    if legacy_state_dir.is_dir():
        tombstone = legacy_state_dir / "runner.disabled"
        tombstone.write_text(
            json.dumps({"migrated_to": "agent-autopilot", "migrated_at": now_iso()}, indent=2) + "\n",
            encoding="utf-8",
        )
    return {
        "imported_units": imported,
        "backup_dir": str(backup_dir),
        "tombstone": str(tombstone) if tombstone else None,
    }
