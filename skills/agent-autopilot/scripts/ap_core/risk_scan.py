"""Mechanical high-risk classification of a candidate diff (ask-before classes beyond migrations/secrets).

What it is for: with `extra.human_gate: high_risk_only` the pipeline finishes most work on its own, so the human gate for
money / access-control / privacy / prod / supply-chain / destructive-data / irreversible-outward changes sits at the MERGE:
a PR carrying any of these classes is published as a Draft with an explicit risk section and is NEVER auto-merged.

Detection is deliberately by DIRECTORY SEGMENT (not keyword): keyword matching flags 40%+ of ordinary commits (e.g.
`session-usage-copy.ts`, `credits.webp`). Content patterns are applied only to non-test, non-doc source files. This is a
heuristic net with a fail-closed rule: if the diff cannot be inspected the result is `scan_failed`, which also blocks auto-merge.
Per-project directories can be added with `extra.ask_before_paths: {"money": ["apps/api/src/modules/credits/**"], ...}`.
"""
from __future__ import annotations

import fnmatch
import json
import re
import subprocess
from pathlib import Path
from typing import Any, Callable, Mapping

SCAN_FAILED = "scan_failed"

CLASSES = ("money", "access_control", "privacy", "prod_change", "supply_chain", "destructive_data", "external_irreversible")

# Directory SEGMENTS (exact names) that mark a class. A path matches when any directory component equals one of these.
_SEGMENTS: dict[str, frozenset[str]] = {
    "money": frozenset({"billing", "payment", "payments", "credits", "credit", "wallet", "pricing", "stripe", "subscriptions"}),
    "access_control": frozenset({"auth", "authz", "authn", "admin-access", "rbac", "permissions", "throttle", "guards", "cors"}),
    "privacy": frozenset({"consent", "privacy", "gdpr", "pii"}),
}
_FILE_STEM_RE: dict[str, re.Pattern[str]] = {
    "access_control": re.compile(r"^(auth|authz|authn|rbac)([.-](service|controller|module|guard|middleware|gateway|policy))?\.(ts|js|py|go|rs)$", re.I),
    "money": re.compile(r"^(credits?|billing|payments?|wallet|pricing|stripe)([.-](service|controller|module|middleware|webhook|ledger|repository|gateway))?\.(ts|js|py|go|rs)$", re.I),
}
_ACCESS_FILE_RE = re.compile(r"\.(guard|guards|policy|policies)\.(ts|js|py|go|rs)$", re.I)
_PROD_DIR_RE = re.compile(r"(^|/)apps/(?:[^/]*[-_.])?prod(?:uction)?(?:[-_.][^/]*)?/|(^|/)(production|prod)/", re.I)
_DOCISH_RE = re.compile(r"(^|/)(docs?|__tests__|tests?|spec|specs|fixtures|__mocks__|e2e)(/|$)|\.(md|mdx|txt|png|jpe?g|gif|webp|svg|ico|lock)$|\.(test|spec)\.[a-z]+$", re.I)
_SOURCE_EXT_RE = re.compile(r"\.(sql|ts|tsx|js|jsx|mjs|cjs|py|go|rs|rb|java|kt|sh|bash|yml|yaml)$", re.I)

_DESTRUCTIVE_CODE_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("DROP TABLE/DATABASE/SCHEMA", re.compile(r"\bDROP\s+(TABLE|DATABASE|SCHEMA)\b", re.I)),
    ("TRUNCATE", re.compile(r"\bTRUNCATE\s+(TABLE\s+)?\w", re.I)),
    ("DELETE FROM without WHERE", re.compile(r"\bDELETE\s+FROM\s+[\w.\"`]+\s*(;|\"|'|`)", re.I)),
    ("deleteMany() without filter", re.compile(r"\bdeleteMany\(\s*(\{\s*(where\s*:\s*\{\s*\}\s*)?\})?\s*\)")),
    ("kubectl delete pvc/pv/namespace", re.compile(r"\bkubectl\s+delete\s+(pvc|pv|persistentvolume\w*|ns|namespace)\b", re.I)),
    ("object-store bulk delete", re.compile(r"\baws\s+s3\s+(rm|rb)\b|\bgsutil\s+(rm|rb)\b", re.I)),
)
_IRREVERSIBLE_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("git force-push", re.compile(r"\bgit\s+push\b[^\n]*(--force\b|--force-with-lease\b|\s-f\b)")),
    ("git ref deletion", re.compile(r"\bgit\s+(push\s+\S+\s+--delete|tag\s+-d|branch\s+-D)\b")),
    ("package publish", re.compile(r"\b(npm|pnpm|yarn|cargo|twine)\s+publish\b|\btwine\s+upload\b")),
    ("release/repo mutation", re.compile(r"\bgh\s+(release\s+(create|delete)|repo\s+(delete|edit|archive)|api\s+-X\s+(DELETE|PUT|PATCH))\b")),
)
_NON_REGISTRY_DEP_RE = re.compile(r"(git\+|github:|https?://|file:|ssh://)", re.I)
_INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")


def _segments(path: str) -> list[str]:
    return [p for p in path.split("/")[:-1] if p]


def classify_paths(paths: list[str], extra: Mapping[str, Any] | None = None) -> dict[str, list[str]]:
    """Directory-based classes for the changed paths (+ project-configured `ask_before_paths` globs)."""
    found: dict[str, list[str]] = {}

    def add(cls: str, path: str) -> None:
        found.setdefault(cls, [])
        if path not in found[cls]:
            found[cls].append(path)

    extra_globs = (extra or {}).get("ask_before_paths") or {}
    for path in paths:
        if _DOCISH_RE.search(path):
            continue
        segs = {s.lower() for s in _segments(path)}
        for cls, names in _SEGMENTS.items():
            if segs & names:
                add(cls, path)
        if _ACCESS_FILE_RE.search(path):
            add("access_control", path)
        if Path(path).name.lower().startswith("consent"):
            add("privacy", path)
        for cls_stem, rx_stem in _FILE_STEM_RE.items():
            if rx_stem.match(Path(path).name):
                add(cls_stem, path)
        if _PROD_DIR_RE.search(path):
            add("prod_change", path)
        name = Path(path).name
        if name.startswith("Dockerfile") or name.lower().endswith(".dockerfile"):
            add("supply_chain", path)
        if isinstance(extra_globs, Mapping):
            for cls, globs in extra_globs.items():
                if cls in CLASSES and any(fnmatch.fnmatch(path, str(g)) for g in (globs or ())):
                    add(str(cls), path)
    return found


def classify_added_lines(added: Mapping[str, list[str]]) -> dict[str, list[str]]:
    """Content classes (destructive data / irreversible outward actions) from ADDED lines of non-test, non-doc source files."""
    found: dict[str, list[str]] = {}
    for path, lines in added.items():
        if _DOCISH_RE.search(path) or not _SOURCE_EXT_RE.search(path):
            continue
        for ln in lines:
            for label, rx in _DESTRUCTIVE_CODE_RES:
                if rx.search(ln):
                    found.setdefault("destructive_data", []).append(f"{path}: {label}")
            for label, rx in _IRREVERSIBLE_RES:
                if rx.search(ln):
                    found.setdefault("external_irreversible", []).append(f"{path}: {label}")
    for cls, items in found.items():
        found[cls] = list(dict.fromkeys(items))[:10]
    return found


def classify_manifest_change(path: str, before: str | None, after: str | None) -> list[str]:
    """New runtime dependencies / non-registry sources / install scripts / overrides in a package.json (mechanical supply-chain signals)."""
    if Path(path).name != "package.json" or after is None:
        return []
    try:
        old = json.loads(before) if before else {}
        new = json.loads(after)
    except ValueError:
        return [f"{path}: unparsable package.json"]
    if not isinstance(old, dict) or not isinstance(new, dict):
        return [f"{path}: unexpected package.json shape"]

    def sect(d: dict, name: str) -> dict:
        v = d.get(name)
        return v if isinstance(v, dict) else {}

    out: list[str] = []
    for section in ("dependencies", "optionalDependencies", "peerDependencies"):
        for name in sorted(set(sect(new, section)) - set(sect(old, section))):
            out.append(f"{path}: new {section} entry {name}")
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in sect(new, section).items():
            if sect(old, section).get(name) != spec and _NON_REGISTRY_DEP_RE.search(str(spec)):
                out.append(f"{path}: non-registry source for {name}")
    for sname in _INSTALL_SCRIPTS:
        if sect(new, "scripts").get(sname) and sect(new, "scripts").get(sname) != sect(old, "scripts").get(sname):
            out.append(f"{path}: install-time script `{sname}` changed")
    for sname in ("overrides", "resolutions"):
        if new.get(sname) != old.get(sname) and new.get(sname):
            out.append(f"{path}: `{sname}` changed")
    return out


def scan_changes(
    changed_paths: list[str],
    added_lines: Mapping[str, list[str]],
    read_blob: Callable[[str, str], str | None],
    extra: Mapping[str, Any] | None = None,
) -> dict[str, list[str]]:
    """Pure classifier. `read_blob(which, path)` returns file text for which in {'before', 'after'} (None if absent)."""
    found = classify_paths(changed_paths, extra)
    for cls, items in classify_added_lines(added_lines).items():
        found.setdefault(cls, []).extend(items)
    for path in changed_paths:
        if Path(path).name == "package.json":
            items = classify_manifest_change(path, read_blob("before", path), read_blob("after", path))
            if items:
                found.setdefault("supply_chain", []).extend(items)
    return {k: list(dict.fromkeys(v))[:10] for k, v in found.items() if v}


def scan_enabled(extra: Mapping[str, Any] | None) -> bool:
    """On with the `high_risk_only` policy OR whenever the project auto-merges (an auto-merging project must never skip the net)."""
    from .human_gate import policy_of

    flag = (extra or {}).get("high_risk_scan")
    if isinstance(flag, bool):
        return flag
    return policy_of(extra) != "strict" or bool((extra or {}).get("auto_merge_pr"))


def scan_candidate(
    repo_dir: Path, base_sha: str, candidate_sha: str, extra: Mapping[str, Any] | None = None, *, triple_dot: bool = False
) -> dict[str, list[str]]:
    """Scan `base..candidate` inside `repo_dir` (any worktree/clone of the managed repo). Fail closed: `{scan_failed: [...]}`."""
    def git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(repo_dir), "-c", "core.quotePath=false", *args],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, check=False,
        )

    span = f"{base_sha}...{candidate_sha}" if triple_dot else f"{base_sha}..{candidate_sha}"  # `...` = since merge-base
    try:
        # --no-renames: a move out of a protected directory must list BOTH the old and the new path.
        ns = git("diff", "--name-only", "--no-renames", span)
        if ns.returncode != 0:
            return {SCAN_FAILED: [f"git diff --name-only failed: {ns.stderr.strip()[:120]}"]}
        paths = [p for p in ns.stdout.splitlines() if p.strip()]
        added: dict[str, list[str]] = {}
        if paths:
            d = git("diff", "-U0", "--no-color", "--no-renames", span)
            if d.returncode != 0:
                return {SCAN_FAILED: [f"git diff -U0 failed: {d.stderr.strip()[:120]}"]}
            cur: str | None = None
            in_header = False
            for ln in d.stdout.splitlines():
                if ln.startswith("diff --git "):
                    in_header, cur = True, None
                elif in_header and ln.startswith("+++ "):
                    name = ln[4:].split("\t")[0].strip().strip('"')
                    cur = name[2:] if name.startswith("b/") else None
                    if cur is not None:
                        added.setdefault(cur, [])
                elif ln.startswith("@@"):
                    in_header = False
                elif not in_header and ln.startswith("+") and cur is not None:
                    added[cur].append(ln[1:])  # a content line like `++i;` arrives as `+++i;` and is kept

        def read_blob(which: str, path: str) -> str | None:
            if which == "after":
                sha = candidate_sha
            else:
                sha = git("merge-base", base_sha, candidate_sha).stdout.strip() if triple_dot else base_sha
            r = git("show", f"{sha or base_sha}:{path}")
            return r.stdout if r.returncode == 0 else None

        return scan_changes(paths, added, read_blob, extra)
    except Exception as exc:  # any surprise (decoding, shape, timeout) must block auto-merge, never crash the pipeline
        return {SCAN_FAILED: [f"{type(exc).__name__}: {str(exc)[:120]}"]}


def build_risk_section(classes: Mapping[str, list[str]], dropped_paths: list[str] | None = None) -> str:
    """Markdown block for the PR body: what needs a human and why (empty string when nothing to flag)."""
    lines: list[str] = []
    if classes:
        lines.append("### ⚠️ Human review required before merge")
        lines.append("Autopilot will NOT auto-merge this PR. Detected high-risk classes:")
        for cls, items in classes.items():
            lines.append(f"- **{cls}**")
            lines.extend(f"  - `{i}`" for i in items[:5])
    if dropped_paths:
        lines.append("### ✂️ Edits autopilot may not make (needs a human to do this part)")
        lines.extend(f"- `{p}`" for p in dropped_paths[:10])
    return ("\n".join(lines) + "\n") if lines else ""


def unit_blocks_auto_merge(unit: Mapping[str, Any]) -> list[str]:
    """Risk classes recorded on the unit; a non-empty result forbids auto-merge. Corrupt data fails closed."""
    raw = unit.get("risk_classes_json") if hasattr(unit, "get") else None
    if raw in (None, "", "[]", "{}"):
        return []
    try:
        data = json.loads(str(raw))
    except ValueError:
        return [SCAN_FAILED]
    if isinstance(data, dict):
        return sorted(str(k) for k in data)
    if isinstance(data, list):
        return [str(x) for x in data] or []
    return [SCAN_FAILED]
