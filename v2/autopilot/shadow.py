"""Shadow run before v2 replaces v1 (SPEC §8, "整体替换" step 2).

v2 reads the real repositories and a snapshot of v1's state, works out what it would decide, and compares
that with what v1 decided. Every difference carries a reason; one without a known reason is "unexplained"
and blocks the switch until it is understood. So does a pass that could not read everything: it is
recorded with its errors, and only passes that read everything and compared something count as observed.

It writes nothing but its own output folder. The forge it is given refuses every method but GET
(``get_only``), so a mistake here cannot reach a real issue, branch or deployment. No v1 code runs here:
v1's rules are ported below and checked against v1's own code (STATUS, step 7).

Two comparisons:

* intake: for each open issue assigned to the owner, is it eligible for v1, is it eligible for v2.
  Ordering, slot limits and claim timing differ by design and are not compared.
* gate: for each pull request v1 opened, who merges it (see ``AUTO`` and the rest below).

Not compared (v1 state the snapshot does not hold): v1's circuit breaker, which at times stops its
automatic merges; v1's per-unit approvals of protected paths.
"""

from __future__ import annotations

import datetime
import fnmatch
import json
import re
import time
import tomllib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Protocol

from autopilot.gate import irreversible
from autopilot.gate.executor import is_protected
from autopilot.gate.flow import HOLD_LABEL, LARGE_CHANGE_FILES, RepoConfig, is_high_risk
from autopilot.kernel.interfaces import ChangedFile, ForgeRejected, ForgeTemporaryError, Issue
from autopilot.kernel.options import HIGH_RISK_DIRS

# Who merges.
AUTO = "merges itself"
OWNER_MERGES = "the owner merges"  # v1: a pull request left for the owner; v2: migrations (SPEC §6.4)
OWNER_FIRST = "waits for the owner's approval"  # then the system merges (v2: rule changes)

# v1's defaults when a WORKFLOW.md leaves the key out (v1 ap_core/models.py).
V1_DEFAULT_SKIP = ("needs-decision", "agent:needs-human", "agent:blocked")
REVIEW_NOTES = ("review_degraded", "review_unresolved")  # v1 drafts these too, but they say how review went


class ShadowError(Exception):
    """v1's snapshot or configuration cannot be read the way the shadow needs."""


class WriteRefused(Exception):
    """The shadow tried to change something outside its own folder."""


class Reader(Protocol):
    """What the shadow reads from the forge; ``get_only`` makes sure that is all it can do."""

    def issues(self, repo: str, *, assignee: str) -> Sequence[Issue]: ...

    def held(self, repo: str, number: int, label: str) -> bool: ...

    def pull_files(self, repo: str, number: int) -> tuple[ChangedFile, ...]: ...


def get_only(transport: Callable[..., Any]) -> Callable[..., Any]:
    """Wrap a forge transport so that any method but GET fails before it is sent."""

    def send(method: str, url: str, headers: Mapping[str, str], data: bytes | None) -> Any:
        if method != "GET" or data is not None:
            raise WriteRefused(f"the shadow run only reads; refused {method} {url.split('?')[0]}")
        return transport(method, url, headers, data)

    return send


FORGE = "autopilot.plugins.forge_github:GitHubForge"


def github_reader(token_file: Path, transport: Callable[..., Any] | None = None) -> Any:
    """The GitHub plugin with a transport that only reads (the shadow never needs a mirror)."""
    from autopilot.wiring import load

    def no_mirror(repo: str) -> Path:
        raise WriteRefused("the shadow run keeps no mirrors")

    forge = load(FORGE, token_file=token_file, mirrors=no_mirror, **({"transport": transport} if transport else {}))
    forge.transport = get_only(forge.transport)
    return forge


# -- v1's hard stops, ported (v1 POLICY_MANIFEST global_hard_stop_*, ap_core/human_gate.py) --------
# A path matching these never reaches an automatic merge in v1: migrations, secrets and production
# changes wait for the owner; the rest (CI, agent settings) v1's writer may not touch at all.
V1_HARD_STOP_ANCHORED = (
    ".autopilot/**", "WORKFLOW.md", "**/WORKFLOW.md", "feature-map.json", "**/feature-map.json",
    "config/autopilot.json", "scripts/autopilot/**", "scripts/autopilot_*.py", "scripts/autopilot_*.sh",
    "scripts/issue_autopilot.py", "scripts/ap-verify.sh", "scripts/verify.sh", "scripts/check.sh", ".github/**",
    ".gitmodules", ".gitattributes", "**/.gitattributes", "CODEOWNERS", "**/CODEOWNERS", ".claude/**",
    "**/.claude/**", ".codex/**", "**/.codex/**", ".agents/**", "**/.agents/**", ".agent/**", "**/.agent/**",
    "_agent/**", "**/_agent/**", "_agents/**", "**/_agents/**", ".gemini/**", "**/.gemini/**", ".cursor/**",
    "**/.cursor/**", ".cursorrules", "**/.cursorrules", ".vscode/**", "**/.vscode/**", ".devcontainer/**",
    "**/.devcontainer/**", ".husky/**", "**/.husky/**", ".mcp.json", "**/.mcp.json", "CLAUDE.md", "**/CLAUDE.md",
    "AGENTS.md", "**/AGENTS.md", "GEMINI.md", "**/GEMINI.md", ".envrc", "**/.envrc", ".netrc", "**/.netrc",
    ".git-credentials", "**/.git-credentials", ".pypirc", "**/.pypirc", ".npmrc", "**/.npmrc", ".yarnrc*",
    "**/.yarnrc*", ".yarn/**", "**/.yarn/**", ".pnpmfile.cjs", "**/.pnpmfile.cjs", ".cargo/**", "**/.cargo/**",
    "prisma/**", "migrations/**", "**/migrations/**", "apps/*/prod/**", "apps/argocd/**", "**/*argocd*/**",
    ".ssh/**", ".aws/**", "certs/**", "certificates/**", "keys/**", "secrets/**", "**/secrets/**",
)  # fmt: skip
V1_HARD_STOP_BASENAMES = (
    ".env", ".env.*", "*.pem", "*.key", "*.pub", "*.p8", "*.p12", "*.pfx", "*.crt", "*.cer", "*.csr", "*.der",
    "*.jks", "*.keystore", "*.keychain-db", "*.ppk", "*.p7b", "*.p7c", "*.pkcs8", "*.jwk", "*.jwks", "id_rsa*",
    "id_ecdsa*", "id_ed25519*", "id_dsa*", "*private-key*", "*private_key*", "*signing-key*", "*signing_key*",
    "*api-key*", "*api_key*", "credentials", "credentials.*", "*credentials*", "secrets.*", "*.secrets.*",
)  # fmt: skip
_V1_MIGRATION = re.compile(r"(^|/)(prisma|migrations)(/|$)")
_V1_SECRET_DIR = re.compile(r"(^|/)(\.ssh|\.aws|certs|certificates|keys|secrets)/")
_V1_SECRET_FILE = re.compile(r"(^|/)(\.netrc|\.git-credentials|\.pypirc|\.npmrc|\.envrc)$")
_V1_PROD = re.compile(r"(^|/)apps/[^/]*prod[^/]*/|(^|/)apps/[^/]+/prod(/|$)|(^|/)apps/argocd/|argocd", re.I)


def _v1_glob(pattern: str) -> re.Pattern[str]:
    """v1's anchored glob (codex_dispatch.compile_anchored_pattern): ``*`` stays inside one segment,
    ``**`` is zero or more segments, a pattern without wildcards also covers everything below it."""
    if not any(c in pattern for c in "*?["):
        return re.compile(rf"^{re.escape(pattern)}(?:/.*)?$")
    parts = pattern.split("/")
    out = ["^"]
    for i, part in enumerate(parts):
        if part == "**":
            out.append(r".*" if i == len(parts) - 1 else r"(?:.+/)?")
            continue
        out.append("".join("[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c) for c in part))
        if i < len(parts) - 1:
            out.append("/")
    if out[-1] == r".*" and len(out) > 2 and out[-2] == "/":
        out[-2:] = [r"(?:/.*)?"]
    return re.compile("".join(out) + "$")


_V1_ANCHORED = tuple(_v1_glob(p) for p in V1_HARD_STOP_ANCHORED)
_V1_BASENAMES = tuple(_v1_glob(f"**/{b.lower()}") for b in V1_HARD_STOP_BASENAMES)


def v1_hard_stops(paths: Sequence[str]) -> dict[str, list[str]]:
    """v1's hard-stop category per path: db_migration, secret_change, prod_change, or harness_or_ci."""
    found: dict[str, list[str]] = {}
    for path in paths:
        if any(p.match(path.lower()) for p in _V1_BASENAMES):
            found.setdefault("secret_change", []).append(path)
        elif any(p.match(path) for p in _V1_ANCHORED):
            if _V1_MIGRATION.search(path):
                kind = "db_migration"
            elif _V1_SECRET_DIR.search(path) or _V1_SECRET_FILE.search(path):
                kind = "secret_change"
            elif _V1_PROD.search(path):
                kind = "prod_change"
            else:
                kind = "harness_or_ci"
            found.setdefault(kind, []).append(path)
    return found


# -- v1's risk scan, ported (v1 ap_core/risk_scan.py: classify_paths, classify_added_lines) ---------
# Ported, not imported: no v1 code runs in a process that can read a GitHub token. The port was
# checked against v1's own module on every pull request in the shadow's cache (STATUS, step 7).
# v1's package.json dependency check needs both versions of the file: such pull requests are "unknown".
_V1_SEGMENTS: dict[str, frozenset[str]] = {
    "money": frozenset(
        {"billing", "payment", "payments", "credits", "credit", "wallet", "pricing", "stripe", "subscriptions"}
    ),
    "access_control": frozenset(
        {"auth", "authz", "authn", "admin-access", "rbac", "permissions", "throttle", "guards", "cors"}
    ),
    "privacy": frozenset({"consent", "privacy", "gdpr", "pii"}),
}  # fmt: skip
# v2's built-in HIGH_RISK_DIRS must hold all of these (a test checks), so no ticket is less guarded.
V1_RISK_DIRS = tuple(sorted(set().union(*_V1_SEGMENTS.values())))
_V1_FILE_STEM: dict[str, re.Pattern[str]] = {
    "access_control": re.compile(
        r"^(auth|authz|authn|rbac)([.-](service|controller|module|guard|middleware|gateway|policy))?\.(ts|js|py|go|rs)$",
        re.I,
    ),
    "money": re.compile(
        r"^(credits?|billing|payments?|wallet|pricing|stripe)"
        r"([.-](service|controller|module|middleware|webhook|ledger|repository|gateway))?\.(ts|js|py|go|rs)$",
        re.I,
    ),
}
_V1_ACCESS_FILE = re.compile(r"\.(guard|guards|policy|policies)\.(ts|js|py|go|rs)$", re.I)
_V1_PROD_DIR = re.compile(r"(^|/)apps/(?:[^/]*[-_.])?prod(?:uction)?(?:[-_.][^/]*)?/|(^|/)(production|prod)/", re.I)
_V1_DOCISH = re.compile(
    r"(^|/)(docs?|__tests__|tests?|spec|specs|fixtures|__mocks__|e2e)(/|$)|\.(md|mdx|txt|png|jpe?g|gif|webp|svg|ico|lock)$"
    r"|\.(test|spec)\.[a-z]+$",
    re.I,
)
_V1_SOURCE_EXT = re.compile(r"\.(sql|ts|tsx|js|jsx|mjs|cjs|py|go|rs|rb|java|kt|sh|bash|yml|yaml)$", re.I)
_V1_DESTRUCTIVE: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("DROP TABLE/DATABASE/SCHEMA", re.compile(r"\bDROP\s+(TABLE|DATABASE|SCHEMA)\b", re.I)),
    ("TRUNCATE", re.compile(r"\bTRUNCATE\s+(TABLE\s+)?\w", re.I)),
    ("DELETE FROM without WHERE", re.compile(r"\bDELETE\s+FROM\s+[\w.\"`]+\s*(;|\"|'|`)", re.I)),
    ("deleteMany() without filter", re.compile(r"\bdeleteMany\(\s*(\{\s*(where\s*:\s*\{\s*\}\s*)?\})?\s*\)")),
    ("kubectl delete pvc/pv/namespace",
     re.compile(r"\bkubectl\s+delete\s+(pvc|pv|persistentvolume\w*|ns|namespace)\b", re.I)),
    ("object-store bulk delete", re.compile(r"\baws\s+s3\s+(rm|rb)\b|\bgsutil\s+(rm|rb)\b", re.I)),
)  # fmt: skip
_V1_IRREVERSIBLE: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("git force-push", re.compile(r"\bgit\s+push\b[^\n]*(--force\b|--force-with-lease\b|\s-f\b)")),
    ("git ref deletion", re.compile(r"\bgit\s+(push\s+\S+\s+--delete|tag\s+-d|branch\s+-D)\b")),
    ("package publish", re.compile(r"\b(npm|pnpm|yarn|cargo|twine)\s+publish\b|\btwine\s+upload\b")),
    ("release/repo mutation", re.compile(
        r"\bgh\s+(release\s+(create|delete)|repo\s+(delete|edit|archive)|api\s+-X\s+(DELETE|PUT|PATCH))\b")),
)  # fmt: skip
_V1_CLASSES = (
    "money", "access_control", "privacy", "prod_change", "supply_chain", "destructive_data", "external_irreversible"
)  # fmt: skip


def v1_scan(paths: Sequence[str], added: Mapping[str, Sequence[str]], extra: Mapping[str, Any]) -> dict[str, list[str]]:
    """v1's path and added-line classes for a change (empty: v1 would merge it by itself)."""
    found: dict[str, list[str]] = {}

    def add(cls: str, item: str) -> None:
        found.setdefault(cls, [])
        if item not in found[cls]:
            found[cls].append(item)

    globs = extra.get("ask_before_paths") or {}
    for path in paths:
        if _V1_DOCISH.search(path):
            continue
        segments = {s.lower() for s in path.split("/")[:-1] if s}
        name = path.rsplit("/", 1)[-1]
        for cls, names in _V1_SEGMENTS.items():
            if segments & names:
                add(cls, path)
        if _V1_ACCESS_FILE.search(path):
            add("access_control", path)
        if name.lower().startswith("consent"):
            add("privacy", path)
        for cls, stem in _V1_FILE_STEM.items():
            if stem.match(name):
                add(cls, path)
        if _V1_PROD_DIR.search(path):
            add("prod_change", path)
        if name.startswith("Dockerfile") or name.lower().endswith(".dockerfile"):
            add("supply_chain", path)
        if isinstance(globs, Mapping):
            for cls, patterns in globs.items():
                if cls in _V1_CLASSES and any(fnmatch.fnmatch(path, str(g)) for g in (patterns or ())):
                    add(str(cls), path)
    for path, lines in added.items():
        if _V1_DOCISH.search(path) or not _V1_SOURCE_EXT.search(path):
            continue
        for line in lines:
            for label, pattern in _V1_DESTRUCTIVE:
                if pattern.search(line):
                    add("destructive_data", f"{path}: {label}")
            for label, pattern in _V1_IRREVERSIBLE:
                if pattern.search(line):
                    add("external_irreversible", f"{path}: {label}")
    return {k: v[:10] for k, v in found.items() if v}


def _v1_source(path: str) -> bool:
    return bool(_V1_SOURCE_EXT.search(path)) and not _V1_DOCISH.search(path)


# -- v1's side (a snapshot, read only) ---------------------------------------------


@dataclass(frozen=True)
class V1Project:
    name: str
    repo: str
    assignee: str
    base_branch: str
    require_labels: tuple[str, ...]
    skip_labels: tuple[str, ...]
    high_risk_paths: tuple[str, ...]
    extra: Mapping[str, Any] = field(default_factory=dict)
    auto_merge: bool = True  # v1 merges by itself only with extra.auto_merge_pr and trust tier T3/T4
    max_files: int = 25  # v1 leaves bigger pull requests to the owner (extra.max_pr_changed_files)
    max_lines: int = 1200  # likewise by changed lines (extra.max_pr_diff_lines)


@dataclass(frozen=True)
class V1Unit:
    repo: str
    issue: int
    status: str
    pr_number: int | None
    risk_classes: Mapping[str, Any] | None  # None: v1 did not record its scan for this unit
    merged: bool


@dataclass
class V1:
    """v1's state as ``install/shadow_copy.py`` prints it (made as v1's user; no v1 code runs here)."""

    snapshot: Path
    projects: list[V1Project] = field(init=False)
    units: list[V1Unit] = field(init=False)

    def __post_init__(self) -> None:
        try:
            data = json.loads(self.snapshot.read_text(encoding="utf-8"))
            if data.get("version") != 1:
                raise ShadowError(f"v1 snapshot {self.snapshot}: unknown version {data.get('version')!r}")
            names = sorted(p["name"] for p in data["projects"] if p["kind"] == "issue" and p["enabled"])
            texts = data["workflows"]
            self.projects = [self._project(name, texts.get(name)) for name in names]
            self.units = []
            for row in data["units"]:
                if row["issue_number"] is None:
                    continue
                risk = json.loads(row["risk_classes_json"]) if row["risk_classes_json"] else None
                self.units.append(
                    V1Unit(
                        repo=str(row["repo"]),
                        issue=int(row["issue_number"]),
                        status=str(row["status"]),
                        pr_number=int(row["pr_number"]) if row["pr_number"] is not None else None,
                        risk_classes=risk if isinstance(risk, dict) else None,
                        merged=row["merged_at"] is not None,
                    )
                )
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise ShadowError(f"v1 snapshot {self.snapshot}: {type(error).__name__}: {error}") from error

    def _project(self, name: str, text: object) -> V1Project:
        match = re.match(r"---\n(.*?)\n---", text, re.S) if isinstance(text, str) else None
        try:
            data = json.loads(match.group(1)) if match else None
        except ValueError as error:
            raise ShadowError(f"v1 project {name}: {error}") from error
        if not isinstance(data, dict):
            raise ShadowError(f"v1 project {name}: no WORKFLOW.md front matter")
        repos = data.get("repos") or []
        if len(repos) != 1:
            raise ShadowError(f"v1 project {name}: expected one repository, found {repos!r}")
        assignee = str(data.get("assignee") or "")
        if not assignee or assignee.startswith("@"):
            raise ShadowError(f"v1 project {name}: assignee {assignee!r} is not a login the shadow can ask for")
        raw = data.get("extra")
        extra: dict[str, Any] = raw if isinstance(raw, dict) else {}
        # The same fallbacks v1 uses when a key is left out.
        require = data["require_labels"] if "require_labels" in data else extra.get("require_labels")
        return V1Project(
            name=name,
            repo=str(repos[0]),
            assignee=assignee,
            base_branch=str(data.get("authorized_base_ref") or "main"),
            require_labels=_labels(require),
            skip_labels=_labels(data.get("skip_labels", V1_DEFAULT_SKIP)),
            high_risk_paths=tuple(str(x) for x in extra.get("high_risk_paths") or ()),
            extra=extra,
            auto_merge=bool(extra.get("auto_merge_pr", False)) and str(data.get("trust_tier")) in ("T3", "T4"),
            max_files=_whole(extra.get("max_pr_changed_files"), 25),
            max_lines=_whole(extra.get("max_pr_diff_lines"), 1200),
        )


def v1_classes(files: Sequence[ChangedFile], project: V1Project) -> tuple[dict[str, list[str]] | None, str]:
    """v1's scan run again on what GitHub shows. (None, why) when what v1 would read is not all there."""
    paths = _paths(files)
    for f in files:
        if f.path.rsplit("/", 1)[-1] == "package.json":
            return None, f"{f.path}: v1's dependency check compares both versions of the file"
        if _v1_source(f.path) and f.patch is None:
            return None, f"GitHub left out the diff of {f.path}"
        if _v1_source(f.path) and f.previous:
            return None, f"{f.path} was renamed: v1 scans the whole file, GitHub shows only the changed lines"
    found = v1_scan(paths, {f.path: _added(f.patch or "") for f in files}, project.extra)
    for prefix in project.high_risk_paths:  # v1's own per-project list (path prefixes)
        hits = [p for p in paths if p == prefix or p.startswith(prefix.rstrip("/*") + "/")]
        if hits:
            found.setdefault("high_risk_paths", []).extend(hits)
    return found, ""


def _whole(value: object, default: int) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def _labels(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(str(x) for x in value) if isinstance(value, (list, tuple)) else ()


def _paths(files: Sequence[ChangedFile]) -> list[str]:
    """Both sides of a rename, as v1 (--no-renames) and v2's gate see them."""
    return list(dict.fromkeys(p for f in files for p in (f.previous, f.path) if p))


def _added(patch: str) -> list[str]:
    # GitHub's per-file patch has no "+++" header: every line starting with "+" was added.
    return [line[1:] for line in patch.splitlines() if line.startswith("+")]


# -- what v2 would be configured with ---------------------------------------------


def to_repo_config(project: V1Project, settings: Mapping[str, Any] | None = None) -> RepoConfig:
    """The v2 configuration a v1 project becomes at the switch (the shadow runs on exactly this).

    ``settings`` (from ``--settings``) adds what v1 does not say, per repository: ``migration_dirs``
    (path prefixes the owner merges and releases) and more ``high_risk_dirs``. Its other key, ``accepted``,
    steers the comparison only. v1's skip labels become v2's ``intake.hold_labels``."""
    if len(project.require_labels) > 1:
        raise ShadowError(f"{project.name}: v2 takes one required label, v1 asks for {project.require_labels}")
    own = [p.rstrip("/*").rsplit("/", 1)[-1] for p in project.high_risk_paths if p.rstrip("/*")]
    more = (settings or {}).get(project.repo, {})
    cfg = RepoConfig(
        project.repo,
        assignee=project.assignee,
        base_branch=project.base_branch,
        require_label=project.require_labels[0] if project.require_labels else "",
        high_risk_dirs=tuple(dict.fromkeys([*HIGH_RISK_DIRS, *own, *(str(d) for d in more.get("high_risk_dirs", ()))])),
    )
    # v1's skip labels become v2 hold labels (intake.hold_labels): the same issues wait, nothing is relabelled.
    return replace(
        cfg, migration_dirs=tuple(str(d) for d in more.get("migration_dirs", ())), hold_labels=project.skip_labels
    )


# -- the two comparisons -------------------------------------------------------------


def compare_intake(
    project: V1Project,
    cfg: RepoConfig,
    units: Iterable[V1Unit],
    forge: Reader,
    errors: list[str],
) -> list[dict[str, Any]]:
    known = {u.issue: u for u in units if u.repo == project.repo}
    out = []
    for issue in sorted(forge.issues(cfg.repo, assignee=cfg.assignee), key=lambda i: i.number):
        lowered = {label.lower() for label in issue.labels}  # v1 compares labels ignoring case
        skip = sorted(s for s in project.skip_labels if s.lower() in lowered)
        missing = sorted(r for r in project.require_labels if r.lower() not in lowered)
        unit = known.get(issue.number)
        if skip:
            v1_why = f"skip label {', '.join(skip)}"
        elif missing:
            v1_why = f"missing label {', '.join(missing)}"
        elif unit is not None:
            v1_why = f"v1 already has it ({unit.status})"
        else:
            v1_why = ""
        v2_why = ""
        if cfg.require_label and cfg.require_label not in issue.labels:
            v2_why = f"missing label {cfg.require_label}"
        elif holds := cfg.hold_on(issue.labels):
            try:
                by = [label for label in holds if forge.held(cfg.repo, issue.number, label)]
                if by:
                    v2_why = f"held by {', '.join(by)}"
            except (ForgeTemporaryError, ForgeRejected) as error:
                v2_why = f"held: {', '.join(holds)} present and who added it is unknown"
                errors.append(f"{cfg.repo}#{issue.number} (hold label): {error}")
        explained = ""
        if bool(v1_why) != bool(v2_why):
            if v2_why.startswith("held by") and not skip:
                explained = f"{HOLD_LABEL} is v2's own label; v1 does not read it"
            elif skip and not v2_why:
                explained = "v2 counts a hold label only when someone with write access added it (SPEC §3)"
            elif unit is not None and not skip and not missing:
                explained = "the switch carries v1's work over (SPEC §8 step 3), so v2 does not start it again"
        out.append(
            {
                "kind": "intake",
                "ticket": f"{cfg.repo}#{issue.number}",
                "v1": {"eligible": not v1_why, "why": v1_why},
                "v2": {"eligible": not v2_why, "why": v2_why},
                "agree": bool(v1_why) == bool(v2_why),
                "explained": explained,
            }
        )
    return out


def v1_disposition(unit: V1Unit, files: Sequence[ChangedFile], project: V1Project) -> tuple[str | None, list[str], str]:
    """(who merges, why, where the answer is from); who is None when it cannot be told."""
    stops = v1_hard_stops(_paths(files))
    if stops:
        return OWNER_FIRST, _flatten(stops), "recomputed"
    if isinstance(unit.risk_classes, Mapping):
        classes = {str(k): v if isinstance(v, list) else [v] for k, v in unit.risk_classes.items()}
        source = "recorded"
    else:
        found, why = v1_classes(files, project)
        if found is None:
            return None, [why], "unknown"
        classes, source = found, "recomputed"
    if classes:
        return OWNER_MERGES, _flatten(classes), source
    if not project.auto_merge:
        return OWNER_MERGES, ["no_auto_merge: v1 leaves every merge in this repository to the owner"], source
    lines = _v1_lines(files)
    if len(files) > project.max_files or lines > project.max_lines:
        limits = f"v1 merges at most {project.max_files} and {project.max_lines}"
        size = f"{len(files)} files, {lines} changed lines; {limits}"
        return OWNER_MERGES, [f"size_limit: {size}"], source
    return AUTO, [], source


def _v1_lines(files: Sequence[ChangedFile]) -> int:
    return sum(1 for f in files for line in (f.patch or "").splitlines() if line[:1] in "+-" and line[:1])


def v2_disposition(
    paths: Sequence[str], cfg: RepoConfig, added: Mapping[str, Sequence[str]] | None = None
) -> tuple[str, int, list[str]]:
    """(who merges, review families, why). ``added``: the lines each file gains (the irreversible scan)."""
    migrations = [p for p in paths if any(p.startswith(d.rstrip("/") + "/") for d in cfg.migration_dirs)]
    lines = irreversible.scan(added or {})
    protected = [p for p in paths if is_protected(p, cfg.protected)]
    risky = [p for p in paths if is_high_risk([p], cfg.high_risk_dirs)]
    large = len(set(paths)) > LARGE_CHANGE_FILES
    families = 2 if risky or protected or large else 1
    why = [f"migration: {p}" for p in migrations] + [f"irreversible: {w}" for w in lines]
    why += [f"rule change: {p}" for p in protected]
    if migrations or lines:
        return OWNER_MERGES, families, why
    if protected:
        return OWNER_FIRST, families, why
    return AUTO, families, [f"high risk: {p}" for p in risky] + ([f"large change: {len(paths)} files"] if large else [])


def compare_gate(
    project: V1Project,
    cfg: RepoConfig,
    units: Iterable[V1Unit],
    forge: Reader,
    cache: dict[str, Any],
    errors: list[str],
    accepted: Mapping[str, Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """``accepted`` (settings): pull request number -> {reason, v1_why}: a difference checked by hand. It
    explains only that pull request, only while v1's reasons there are exactly ``v1_why``."""
    accepted = accepted or {}
    out = []
    for unit in units:
        if unit.repo != project.repo or unit.pr_number is None:
            continue
        key = f"{unit.repo}#{unit.pr_number}"
        stored = cache.get(key) if unit.merged else None
        if isinstance(stored, list) and all(isinstance(f, dict) and "path" in f for f in stored):
            files = [ChangedFile(f["path"], f.get("previous", ""), f.get("patch")) for f in stored]
        else:
            try:
                files = list(forge.pull_files(unit.repo, unit.pr_number))
            except (ForgeTemporaryError, ForgeRejected) as error:  # this pull request only; the rest go on
                errors.append(f"{key} (files): {error}")
                continue
            if unit.merged:  # a merged pull request does not change any more
                cache[key] = [{"path": f.path, "previous": f.previous, "patch": f.patch} for f in files]
        paths = _paths(files)
        v1_who, v1_why, source = v1_disposition(unit, files, project)
        v2_who, families, v2_why = v2_disposition(paths, cfg, {f.path: _added(f.patch or "") for f in files})
        v2_paths = [w.removeprefix("high risk: ") for w in v2_why if w.startswith("high risk: ")]
        # v1's size limit is the same thing as v2's large change only when v1 stopped on the number of
        # files (not lines, which v2 does not count) and that number, renames counted once, is over v2's.
        by_files = len(files) > max(project.max_files, LARGE_CHANGE_FILES) and _v1_lines(files) <= project.max_lines
        agree, explained = _judge(v1_who, v1_why, v2_who, families, v2_paths, by_files)
        hand = accepted.get(str(unit.pr_number))
        if not agree and not explained and v1_who is not None and hand and list(hand["v1_why"]) == v1_why:
            explained = f"checked by hand: {hand['reason']}"
        out.append(
            {
                "kind": "gate",
                "ticket": f"{unit.repo}#{unit.issue}",
                "pull": unit.pr_number,
                "files": len(paths),
                "v1": {"who": v1_who, "why": v1_why, "source": source, "merged": unit.merged},
                "v2": {"who": v2_who, "families": families, "why": v2_why},
                "agree": agree,
                "explained": explained,
            }
        )
    return out


PATH_CLASSES = {"money", "access_control", "privacy", "prod_change", "supply_chain", "high_risk_paths"}


def _judge(
    v1_who: str | None,
    v1_why: Sequence[str],
    v2_who: str,
    families: int,
    v2_paths: Sequence[str] = (),
    large_by_files: bool = False,
) -> tuple[bool, str]:
    """Whether the two agree, and if not, the known reason ("" when there is none)."""
    if v1_who is None:
        return False, ""  # v1's decision cannot be told: never counted as agreeing
    reasons = {w.split(":", 1)[0] for w in v1_why}
    if v1_who == OWNER_FIRST:
        if v2_who == OWNER_FIRST:
            return True, ""
        if v2_who == OWNER_MERGES:
            return False, "v2 is stricter: the owner merges it, and releases it (SPEC §6.4)"
        return False, ""
    if v1_who == OWNER_MERGES:
        if v2_who == OWNER_MERGES:
            return True, ""
        if v2_who == OWNER_FIRST:
            return False, "both wait for the owner: v1 leaves the merge, v2 asks for approval first"
        if reasons == {"size_limit"} and families == 2 and large_by_files:
            return False, "large change: v1 leaves it for the owner; v2 merges after two review families"
        if reasons & {"no_auto_merge", "size_limit"}:
            return False, ""  # v1 would not merge it by itself, v2 would: a decision the switch has to make
        if reasons <= set(REVIEW_NOTES):
            return False, (
                "v1 left it because its review did not settle; v2 merges only after its own review passes and"
                " otherwise waits for the owner (SPEC §5.3)"
            )
        # Explained only when every reason v1 had is a path v2 also treats as high risk; a reason found in
        # the content (a DROP TABLE line, a force push) is not something v2's directory rule looked at.
        risk = [w for w in v1_why if w.split(":", 1)[0] not in REVIEW_NOTES]
        covered = all(w.split(": ", 1)[0] in PATH_CLASSES and w.split(": ", 1)[-1] in v2_paths for w in risk)
        if families == 2 and covered:
            return False, "high risk: v1 leaves it for the owner; v2 merges after two review families (SPEC §5.1)"
        return False, ""  # v1 guarded it, v2 would not in the same way: a lowered guard
    if v2_who != AUTO:
        return False, "v2 is stricter: the owner takes part"
    if families == 2:
        return False, "v2 is stricter: two review families"
    return True, ""


def _flatten(classes: Mapping[str, Any]) -> list[str]:
    out: list[str] = []
    for name, items in sorted(classes.items()):
        out += [f"{name}: {item}" for item in (items if isinstance(items, list) else [items])]
    return out


# -- one pass and the summary --------------------------------------------------------

SETTINGS_KEYS = {"migration_dirs", "high_risk_dirs", "accepted"}


def read_settings(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ShadowError(f"settings {path}: {error}") from error
    repos = data.get("repos", {})
    if set(data) - {"repos"} or not isinstance(repos, dict):
        raise ShadowError(f'settings {path}: only [repos."owner/name"] tables are read')
    for repo, values in repos.items():
        unknown = set(values) - SETTINGS_KEYS
        if unknown:
            raise ShadowError(f"settings {path}: unknown keys for {repo}: {sorted(unknown)}")
        for number, entry in values.get("accepted", {}).items():
            if not (
                number.isdigit()
                and isinstance(entry, dict)
                and set(entry) == {"reason", "v1_why"}
                and isinstance(entry["reason"], str)
                and entry["reason"].strip()
                and isinstance(entry["v1_why"], list)
                and entry["v1_why"]
            ):
                raise ShadowError(
                    f"settings {path}: {repo}.accepted.{number} needs a written reason and v1_why, the exact reasons"
                    " v1 gave that the reason answers"
                )
    return dict(repos)


def run_once(
    snapshot: Path,
    out: Path,
    forge: Reader,
    *,
    settings: Mapping[str, Any] | None = None,
    clock: Callable[[], float] = time.time,
) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    decisions: list[dict[str, Any]] = []
    errors: list[str] = []
    mapping: dict[str, Any] = {}
    v1: V1 | None = None
    try:
        v1 = V1(snapshot)
    except ShadowError as error:
        errors.append(str(error))
    cache_file = out / "pull-files.json"
    cache: dict[str, Any] = {}
    if cache_file.is_file():
        try:
            cache = json.loads(cache_file.read_text())
        except ValueError:
            cache = {}
        if not isinstance(cache, dict):
            cache = {}
    for project in v1.projects if v1 else ():
        assert v1 is not None
        try:
            cfg = to_repo_config(project, settings)
        except ShadowError as error:
            errors.append(str(error))
            continue
        more = (settings or {}).get(project.repo, {})
        mapping[project.name] = {
            "repo": cfg.repo,
            "assignee": cfg.assignee,
            "base_branch": cfg.base_branch,
            "require_label": cfg.require_label,
            "extra_high_risk_dirs": [d for d in cfg.high_risk_dirs if d not in HIGH_RISK_DIRS],
            "migration_dirs": list(cfg.migration_dirs),
            "v1_merges_itself": project.auto_merge,
        }
        try:
            decisions += compare_intake(project, cfg, v1.units, forge, errors)
        except (ForgeTemporaryError, ForgeRejected) as error:
            errors.append(f"{project.repo} (intake): {error}")
        decisions += compare_gate(project, cfg, v1.units, forge, cache, errors, more.get("accepted", {}))
    if v1 is not None and not v1.projects:
        errors.append("v1 has no enabled issue projects: nothing to compare")
    record = {
        "at": clock(),
        "mapping": mapping,
        "decisions": decisions,
        "errors": errors,
        "summary": _count(decisions),
    }
    save_pass(out, record)
    _write(cache_file, cache)
    return record


def failed_pass(out: Path, why: str, *, clock: Callable[[], float] = time.time) -> Path:
    """Record a pass that could not run, so the summary sees it."""
    return save_pass(out, {"at": clock(), "mapping": {}, "decisions": [], "errors": [why[:500]], "summary": _count([])})


def save_pass(out: Path, record: Mapping[str, Any]) -> Path:
    stamp = datetime.datetime.fromtimestamp(float(record["at"]), datetime.UTC)
    day = out / stamp.strftime("%Y-%m-%d")
    day.mkdir(parents=True, exist_ok=True)
    path = day / f"{stamp.strftime('%H%M%S.%f')}.json"
    _write(path, record)
    return path


def _count(decisions: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    return {
        "decisions": len(decisions),
        "agree": sum(1 for d in decisions if d["agree"]),
        "explained": sum(1 for d in decisions if not d["agree"] and d["explained"]),
        "unexplained": sum(1 for d in decisions if not d["agree"] and not d["explained"]),
    }


def _write(path: Path, data: object) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1, sort_keys=True))
    tmp.replace(path)


def summary(out: Path) -> list[str]:
    """Per day: passes, how many could not read everything, and every distinct unexplained difference.
    A day counts as observed only with a pass that read everything and compared something."""
    lines: list[str] = []
    days = sorted(p for p in out.iterdir() if p.is_dir()) if out.is_dir() else []
    observed = 0
    unexplained: dict[str, dict[str, Any]] = {}
    latest: list[Mapping[str, Any]] = []  # the decisions of the latest complete pass
    since: set[str] = set()  # differences seen in passes after it, which no complete pass has checked yet
    for day in days:
        passes = []
        for path in sorted(day.glob("*.json")):
            try:
                passes.append(json.loads(path.read_text()))
            except ValueError:
                passes.append({"errors": [f"unreadable record {path.name}"], "decisions": []})
        if not passes:
            continue
        full = [p for p in passes if not p.get("errors") and p.get("decisions")]
        observed += bool(full)
        for p in passes:
            if p in full:
                latest, since = p["decisions"], set()
            else:
                since |= {_key(d) for d in p.get("decisions", []) if not d["agree"] and not d["explained"]}
        if full:
            s = _count(full[-1]["decisions"])
            lines.append(
                f"{day.name}: {len(passes)} passes ({len(passes) - len(full)} incomplete); last full pass:"
                f" {s['decisions']} decisions, {s['agree']} agree, {s['explained']} explained,"
                f" {s['unexplained']} unexplained"
            )
        else:
            lines.append(f"{day.name}: {len(passes)} passes, none complete: {_errors(passes[-1])}")
        for p in passes:
            for d in p.get("decisions", []):
                if d["agree"] or d["explained"]:
                    continue
                seen = unexplained.setdefault(_key(d), {"first": p.get("at"), "last": p.get("at")})
                seen["last"] = p.get("at")
    now = {_key(d) for d in latest if not d["agree"] and not d["explained"]}
    lines.append(f"days observed (a complete pass): {observed}; the switch needs at least 7")
    lines.append(f"unexplained differences in the latest complete pass: {len(now)}")
    for key in sorted(now):
        seen = unexplained[key]
        lines.append(f"- {key} (seen {_day(seen['first'])} .. {_day(seen['last'])})")
    since -= now
    if since:
        lines.append(f"seen after the latest complete pass, not yet confirmed by one: {len(since)}")
        lines += [f"- {key} (last seen {_day(unexplained[key]['last'])})" for key in sorted(since)]
    gone = sorted(set(unexplained) - now - since)
    if gone:
        lines.append(f"seen earlier, gone from the latest complete pass: {len(gone)}")
        lines += [f"- {key} (last seen {_day(unexplained[key]['last'])})" for key in gone]
    return lines


def _key(d: Mapping[str, Any]) -> str:
    key = f"{d['kind']} {d['ticket']}" + (f" pull {d['pull']}" if "pull" in d else "")
    return key + ": " + json.dumps({"v1": d["v1"], "v2": d["v2"]}, ensure_ascii=False, sort_keys=True)


def _errors(record: Mapping[str, Any]) -> str:
    return "; ".join(str(e) for e in record.get("errors", []))[:300]


def _day(at: object) -> str:
    if not isinstance(at, (int, float)):
        return "?"
    return datetime.datetime.fromtimestamp(at, datetime.UTC).strftime("%Y-%m-%d %H:%M")
