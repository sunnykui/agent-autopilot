"""Universal, stack-agnostic delivery safety guards for any repository onboarded into `agent-autopilot`.

Provides three reusable, zero-third-party-dependency primitives distilled from production incidents:
  1. `scan_sql_for_destructive_ops` & `check_git_blob_destructive_migrations`:
     Scans SQL migrations directly from git blobs (`git show <head>:<path>`) across both raw SQL and
     comment-stripped SQL (defeating string-literal `--` tricks), allowing additive `DROP NOT NULL`,
     `DROP DEFAULT`, and `ALTER TYPE ... ADD VALUE` while blocking destructive `DROP`, `TRUNCATE`,
     `RENAME`, `DELETE FROM`, `ALTER ... TYPE / SET NOT NULL`, `ADD ... NOT NULL` without `DEFAULT`,
     and deleted/renamed migration files.
  2. `scan_python_static_safety`:
     Repository-wide Python `ast` analyzer catching entire bug classes:
     - Function-local `import` statements that shadow module-level imports (runtime `UnboundLocalError`),
     - Duplicate constant dictionary keys.
  3. `PromotionWal`:
     Crash-durable atomic Write-Ahead Log (`pending_promotion.json`) + per-commit circuit breaker for
     any autonomous Dev -> Prod GitOps promoter so host crashes or client timeouts never leave Prod
     unverified or stuck in infinite retry loops.
"""
from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

_FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_MIGRATION_METADATA_EXTS = frozenset({".toml", ".json", ".md", ".txt", ".lock"})
_SAFE_DROP_CLAUSE_RE = re.compile(r"\bDROP\s+(?:NOT\s+NULL|DEFAULT)\b", re.I)
_SAFE_ENUM_ADD_VALUE_RE = re.compile(r"\bALTER\s+TYPE\b[^;]*\bADD\s+VALUE\b", re.I)
_DESTRUCTIVE_SQL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("DROP clause", re.compile(r"\bDROP\b", re.I)),
    ("TRUNCATE statement", re.compile(r"\bTRUNCATE\b", re.I)),
    ("RENAME clause", re.compile(r"\bRENAME\b", re.I)),
    ("DELETE FROM", re.compile(r"\bDELETE\s+FROM\b", re.I)),
    ("UPDATE SET", re.compile(r"\bUPDATE\b[^;]*\bSET\b", re.I)),
    ("ALTER TYPE / SET NOT NULL", re.compile(r"\bALTER\b[^;]*\b(?:TYPE|SET\s+NOT\s+NULL)\b", re.I)),
)


def _normalize_full_sha(raw_sha: str, *, label: str = "commit_sha") -> str:
    norm = str(raw_sha or "").strip().lower()
    if not _FULL_SHA_RE.match(norm):
        raise ValueError(f"{label} must be a full 40-char hex git SHA, got {raw_sha!r}")
    return norm


def _strip_sql_comments(sql: str) -> str:
    no_block = re.sub(r"/\*[\s\S]*?\*/", " ", sql)
    return re.sub(r"--[^\r\n]*", " ", no_block)


def scan_sql_for_destructive_ops(raw_sql: str, rel_path: str = "<sql>") -> list[str]:
    """Return a list of destructive SQL findings (empty list = safe additive migration)."""
    findings: list[str] = []
    seen: set[str] = set()
    for variant in (raw_sql or "", _strip_sql_comments(raw_sql or "")):
        scrubbed = _SAFE_ENUM_ADD_VALUE_RE.sub(" ", _SAFE_DROP_CLAUSE_RE.sub(" ", variant))
        for label, rx in _DESTRUCTIVE_SQL_PATTERNS:
            if rx.search(scrubbed):
                msg = f"destructive_sql({label}):{rel_path}"
                if msg not in seen:
                    seen.add(msg)
                    findings.append(msg)
        for stmt in scrubbed.split(";"):
            if (
                re.search(r"\bADD\b", stmt, re.I)
                and re.search(r"\bNOT\s+NULL\b", stmt, re.I)
                and not re.search(r"\bDEFAULT\b", stmt, re.I)
            ):
                msg = f"destructive_sql(ADD NOT NULL without DEFAULT):{rel_path}"
                if msg not in seen:
                    seen.add(msg)
                    findings.append(msg)
    return findings


def check_git_blob_destructive_migrations(
    repo_dir: Path,
    base_sha: str,
    head_sha: str,
    *,
    migration_pathspecs: tuple[str, ...] = (":(glob)**/migrations/**",),
) -> tuple[bool, list[str]]:
    """Inspect all migration changes in `base_sha..head_sha` directly from git blobs (fail-closed)."""
    base_norm = _normalize_full_sha(base_sha, label="base_sha")
    head_norm = _normalize_full_sha(head_sha, label="head_sha")
    if base_norm == head_norm:
        return True, []
    findings: list[str] = []
    checked_blobs: set[str] = set()
    for spec in migration_pathspecs:
        diff_r = subprocess.run(
            [
                "git",
                "-C",
                str(repo_dir),
                "-c",
                "core.quotePath=false",
                "diff",
                "--name-status",
                f"{base_norm}..{head_norm}",
                "--",
                spec,
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if diff_r.returncode != 0:
            return False, [f"git_diff_migrations_failed:{diff_r.stderr.strip()}"]
        for raw_ln in diff_r.stdout.splitlines():
            if not raw_ln.strip():
                continue
            parts = raw_ln.split("\t")
            status = parts[0].strip().upper()
            rel_path = parts[-1].strip()
            if status.startswith(("D", "R")):
                findings.append(f"deleted_or_renamed_migration_blocked:{rel_path}")
                continue
            ext = Path(rel_path).suffix.lower()
            if ext in _MIGRATION_METADATA_EXTS:
                continue
            if ext != ".sql":
                findings.append(f"unscanned_non_sql_migration:{rel_path}")
                continue
            if rel_path in checked_blobs:
                continue
            checked_blobs.add(rel_path)
            blob_r = subprocess.run(
                ["git", "-C", str(repo_dir), "show", f"{head_norm}:{rel_path}"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            if blob_r.returncode != 0:
                findings.append(f"unreadable_migration_blob:{rel_path}")
                continue
            findings.extend(scan_sql_for_destructive_ops(blob_r.stdout, rel_path))
    return (len(findings) == 0), findings


def scan_python_static_safety(
    scan_roots: list[Path] | tuple[Path, ...],
    *,
    skip_dirs: frozenset[str] = frozenset({".git", "__pycache__", ".venv", "venv", "node_modules", "dist", "build"}),
) -> list[str]:
    """Scan Python trees via `ast` for module-import local shadowing (`UnboundLocalError`) and duplicate dict keys."""
    violations: list[str] = []
    for root in scan_roots:
        if not root.exists():
            continue
        py_files = [root] if root.is_file() and root.suffix == ".py" else []
        if root.is_dir():
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in sorted(dirnames) if d not in skip_dirs]
                for fn in sorted(filenames):
                    if fn.endswith(".py"):
                        py_files.append(Path(dirpath) / fn)
        for py_path in py_files:
            try:
                source = py_path.read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(source, filename=str(py_path))
            except SyntaxError as exc:
                violations.append(f"{py_path}:{exc.lineno or 1}: SyntaxError: {exc.msg}")
                continue

            # 1. Collect module-level imported bindings
            mod_imports: set[str] = set()
            for node in tree.body:
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        mod_imports.add(alias.asname or alias.name.split(".", 1)[0])
                elif isinstance(node, ast.ImportFrom):
                    for alias in node.names:
                        if alias.name != "*":
                            mod_imports.add(alias.asname or alias.name)

            # 2. Check every function for local import shadowing a module-level import used elsewhere in that function
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    local_imports: dict[str, int] = {}
                    loaded_names: set[str] = set()
                    # Walk only this function's own scope (do not descend into nested def/class)
                    stack: list[ast.AST] = list(node.body)
                    while stack:
                        cur = stack.pop()
                        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            continue
                        if isinstance(cur, ast.Import):
                            for alias in cur.names:
                                bound = alias.asname or alias.name.split(".", 1)[0]
                                local_imports.setdefault(bound, getattr(cur, "lineno", node.lineno))
                        elif isinstance(cur, ast.ImportFrom):
                            for alias in cur.names:
                                if alias.name != "*":
                                    bound = alias.asname or alias.name
                                    local_imports.setdefault(bound, getattr(cur, "lineno", node.lineno))
                        elif isinstance(cur, ast.Name) and isinstance(cur.ctx, ast.Load):
                            loaded_names.add(cur.id)
                        stack.extend(ast.iter_child_nodes(cur))
                    for bound_name, lineno in sorted(local_imports.items()):
                        if bound_name in mod_imports and bound_name in loaded_names:
                            violations.append(
                                f"{py_path}:{lineno}: local import `{bound_name}` in `{node.name}()` shadows module-level import (UnboundLocalError risk)"
                            )
                elif isinstance(node, ast.Dict):
                    seen_keys: set[tuple[str, Any]] = set()
                    for k in node.keys:
                        if isinstance(k, ast.Constant) and isinstance(k.value, (str, int, float, bool)):
                            k_id = (type(k.value).__name__, k.value)
                            if k_id in seen_keys:
                                violations.append(
                                    f"{py_path}:{getattr(k, 'lineno', 1)}: duplicate dictionary key {k.value!r}"
                                )
                            seen_keys.add(k_id)
    return violations


class PromotionWal:
    """Crash-durable atomic Write-Ahead Log + per-commit circuit breaker for autonomous GitOps promotion."""

    def __init__(self, work_root: Path, *, wal_filename: str = "pending_prod_verification.json") -> None:
        self.work_root = work_root
        self.wal_path = work_root / wal_filename

    def has_pending(self) -> bool:
        return self.wal_path.is_file()

    def write_pending(self, payload: dict[str, Any]) -> Path:
        self.work_root.mkdir(parents=True, exist_ok=True)
        tmp = self.work_root / f".{self.wal_path.name}.{os.getpid()}.tmp"
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            try:
                os.write(fd, (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, self.wal_path)
            dir_fd = os.open(str(self.work_root), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except BaseException:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        return self.wal_path

    def load_pending(self) -> dict[str, Any] | None:
        if not self.wal_path.is_file():
            return None
        loaded = json.loads(self.wal_path.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else None

    def clear_pending(self) -> None:
        self.wal_path.unlink(missing_ok=True)

    def breaker_path(self, kind: str, commit_sha: str) -> Path:
        safe_kind = re.sub(r"[^a-zA-Z0-9_-]", "_", kind)
        norm_sha = _normalize_full_sha(commit_sha, label="commit_sha")
        return self.work_root / f"{safe_kind}-{norm_sha}.json"

    def is_breaker_tripped(self, commit_sha: str, kinds: tuple[str, ...] = ("failed-dev-verify", "failed-prod-promote")) -> str:
        norm_sha = _normalize_full_sha(commit_sha, label="commit_sha")
        for k in kinds:
            if self.breaker_path(k, norm_sha).is_file():
                return f"{k}:{norm_sha[:9]}"
        return ""

    def trip_breaker(self, kind: str, commit_sha: str, detail: str) -> Path:
        norm_sha = _normalize_full_sha(commit_sha, label="commit_sha")
        self.work_root.mkdir(parents=True, exist_ok=True)
        p = self.breaker_path(kind, norm_sha)
        p.write_text(
            json.dumps({"commit": norm_sha, "detail": str(detail)[-1000:], "tripped_at": time.time()}, indent=2) + "\n",
            encoding="utf-8",
        )
        return p
