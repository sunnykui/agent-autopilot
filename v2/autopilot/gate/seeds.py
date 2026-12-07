"""The checklist entries v1's 102 pitfalls came down to (``docs/v2/V1_LESSONS_TRIAGE.md``), as report-only seeds.

v1 distilled seven rules (the triage's table, each with a trigger readable from the diff) and five candidates.
They start in v2 the way every new check does: ``report`` only. They never hold or pass a change; each later
ticket that triggers one records a hit, and only a batch the owner signs (SPEC §7) can make one block.

* Generic seeds are built in here and installed for every repository the first time one of its tickets is
  looked back on (``install``). Rule 3 (billing, charging, idempotent generation) is triggered by the
  repository's *declared* high-risk folders, not by keywords: the replay found its source changes in a module
  whose name says nothing about billing. A repository that declares none gets no rule 3.
* Rule 7 (regular expressions and prefix checks) is narrowed as the triage says: it fires only when a change
  *modifies* an existing line of that kind (one taken out and one added in the same file), not for every new
  regex (it fired on 37% of the replayed pull requests).
* Repo-specific seeds (the triage's two repository conventions) are not built in. The owner writes them in a
  seed file (see ``install/checklist.seeds.example.toml``) and installs it for that repository.

A seed's question is the gate's or the owner's own text. A seeded entry is written once; later installs never
touch it, so an entry the owner signed to block or to retire stays as signed. Only an unsigned entry follows a
change of the repository's declared folders.
"""

from __future__ import annotations

import re
import tomllib
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path

from autopilot.gate import checklist
from autopilot.gate.checklist import Entry, Features, Lines
from autopilot.gate.mirror import Change, Mirror
from autopilot.kernel.ledger import EventKind, Ledger

SOURCE = "v1-triage"
MAX_FEATURE_BYTES = 20 * 1024 * 1024
SKIP_MODES = ("160000", "120000")  # a submodule names a commit and a link names a path: no lines to read


@dataclass(frozen=True)
class Seed:
    slug: str
    category: str
    check: str  # the question, in the gate's or the owner's words
    scope: str = ""
    path_pattern: str = ""
    pattern: str = ""
    modifies: bool = False
    declared_dirs: bool = False  # triggered by the repository's declared high-risk folders
    source: str = SOURCE


GENERIC: tuple[Seed, ...] = (
    Seed(
        "auth-write-uses-read-permission", "security",
        "Does a write use a read permission to authorize it? After a permission change, is an old claim in a token"
        " still trusted? Is the permission check inside the transaction? Is an empty change log mistaken for an"
        " empty permission store?",
        pattern=r"(?i)\b(permissions?|authori[sz]e\w*|is_?admin|roles?|scopes?|grants?|acl)\b",
        source=f"{SOURCE}:1",
    ),
    Seed(
        "migration-state-at-run-time", "correctness",
        "Is the state a migration authorizes, backfills or selects by the same at the moment it runs as the design"
        " assumed (manual changes made between the split rollout and the migration run)? Do the foreign keys match"
        " the real writers?",
        path_pattern=r"(?i)(^|/)(migrat\w*|alembic|versions)/|migration",
        pattern=r"(?i)\b(update|insert|select|backfill|grant|status|state|current)\b",
        source=f"{SOURCE}:2",
    ),
    Seed(
        "billing-idempotent-generation", "correctness",
        "Would replaying an already completed idempotency key submit twice? Is a transient failure recorded as"
        " final? Is a reservation released on failure? Does a later update overwrite the attribution fields?",
        declared_dirs=True, source=f"{SOURCE}:3",
    ),
    Seed(
        "status-from-message-text", "correctness",
        "Is success or failure decided by comparing message text? Would normal content equal to that string be"
        " misjudged? Is there an explicit status field to use? When several versions share one status, does"
        " switching version misalign?",
        pattern=r"(?i)\b(message|msg|body|content|text|detail|reason)\b[^\n]{0,60}"
                r"(===?|\.includes\(|\.startswith\(|\.contains\(|\bin\b)[^\n]{0,60}"
                r"[\"'](success|succeeded|fail\w*|error|ok|done|complete\w*|cancel\w*)[\"']",
        source=f"{SOURCE}:4",
    ),
    Seed(
        "token-in-url-or-path-prefix", "security",
        "Is a login token written into an address that is stored for long? Is a path resolved the way a browser"
        " would (parent segments, backslashes, fragments) before it is checked, instead of one case at a time? When"
        " parameters are cleaned, is a third party's authorization parameter removed by mistake?",
        pattern=r"(?i)((https?://|\burl\b|\bhref\b|\buri\b)[^\n]{0,80}(token|signature|api_?key|secret)\s*[=:]"
                r"|(token|signature|api_?key|secret)=[^\n]{0,40}(https?://|\burl\b)"
                r"|\.startswith\([\"']/|\.startsWith\([\"']/)",
        source=f"{SOURCE}:5",
    ),
    Seed(
        "every-issue-item-present", "scope",
        "Is every item the issue asks for in the change (not only the writing without the reading, not only an"
        " analysis script without the feature, no referenced resource file missing from the change)?",
        source=f"{SOURCE}:6",
    ),
    Seed(
        "regex-or-prefix-narrowing", "edge_cases",
        "Was an existing regular expression or prefix check changed so that a value it used to match no longer"
        " matches? Check it against real values: prefixed, delimited and relative ones.",
        pattern=r"\bre\.(compile|match|search|fullmatch|sub|findall)\(|new RegExp\(|\.startswith\(|\.startsWith\("
                r"|\.endswith\(|\.endsWith\(|=~|/[^/\s]{2,}/[gimsuy]*\.test\(|\.match\(",
        modifies=True, source=f"{SOURCE}:7",
    ),
    # The triage's five candidates; the two repository conventions are left to a seed file.
    Seed(
        "locale-keys-in-step", "correctness",
        "When a key of a multi-language file is renamed or removed, are all languages changed and the old key"
        " deleted?",
        path_pattern=r"(?i)(^|/)(locales?|i18n|lang|translations?|messages)(/|\.)",
        source=f"{SOURCE}:candidate",
    ),
    Seed(
        "gate-registry-in-step", "correctness",
        "When a safety gate is deleted or retired, is the gate registry updated too?",
        path_pattern=r"(?i)(^|/)(gates?|guards?|safety)(/|[._-])",
        source=f"{SOURCE}:candidate",
    ),
    Seed(
        "new-environment-variable-default", "correctness",
        "Does a new environment variable have a default, or is the deployment configuration changed with it?",
        pattern=r"os\.environ\[[\"'][A-Z][A-Z0-9_]+[\"']\]|process\.env\.[A-Z][A-Z0-9_]+(?!\s*(\|\||\?\?))",
        source=f"{SOURCE}:candidate",
    ),
    Seed(
        "tolerant-model-output-parsing", "edge_cases",
        "Is the parsing of a model's output tolerant (no strict format required, a missing field not fatal)?",
        pattern=r"\b(json\.loads|JSON\.parse)\(",
        source=f"{SOURCE}:candidate",
    ),
)


def entry_of(seed: Seed, repo: str, dirs: Sequence[str] = ()) -> Entry:
    return Entry(
        checklist.entry_id(repo, f"seed:{seed.slug}"), repo, seed.category, seed.scope, (), (seed.source,),
        dir_names=tuple(dirs) if seed.declared_dirs else (), path_pattern=seed.path_pattern, pattern=seed.pattern,
        modifies=seed.modifies, check=seed.check,
    )  # fmt: skip


def install(
    ledger: Ledger, repo: str, *, high_risk_dirs: Sequence[str] = (), extra: Sequence[Seed] = ()
) -> list[Entry]:
    """Write the built-in seeds and ``extra`` (a repository's own) that are not there yet; returns the new ones.

    A seed that needs the repository's declared folders is left out while there are none. An entry already
    written is never changed, except that one still ``report`` follows the declared folders.
    """
    current = {e.id: e for e in checklist.entries(ledger, repo)}
    new = []
    for seed in (*GENERIC, *extra):
        if seed.declared_dirs and not high_risk_dirs:
            continue
        entry = entry_of(seed, repo, high_risk_dirs)
        old = current.get(entry.id)
        if old is not None and (old.status != checklist.REPORT or old.dir_names == entry.dir_names):
            continue
        ledger.record(EventKind.FACT, checklist.PREFIX + entry.id, {"entry": asdict(entry)})
        if old is None:
            new.append(entry)
    return new


def load_file(path: Path) -> list[Seed]:
    """The owner's seed file: ``[[seed]]`` tables with slug, category, check and optional triggers.

    Everything is checked here (a category the gate asks about, patterns that compile), so a bad file is
    refused whole instead of leaving some seeds in.
    """
    with path.open("rb") as handle:
        raw = tomllib.load(handle).get("seed", [])
    allowed = {"slug", "category", "check", "scope", "path_pattern", "pattern", "modifies"}
    out = []
    for item in raw if isinstance(raw, list) else []:
        if not isinstance(item, dict) or set(item) - allowed or not {"slug", "category", "check"} <= set(item):
            raise ValueError(f"{path}: a seed needs slug, category, check; only {', '.join(sorted(allowed))} are known")
        slug, category, check = str(item["slug"]), str(item["category"]), str(item["check"]).strip()
        if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", slug) or category not in checklist.QUESTIONS or not check:
            raise ValueError(f"{path}: seed {slug!r}: a kebab slug, a category of the gate's, and a check text")
        for key in ("path_pattern", "pattern"):
            try:
                re.compile(str(item.get(key, "")))
            except re.error as error:
                raise ValueError(f"{path}: seed {slug!r}: {key}: {error}") from error
        out.append(Seed(slug, category, check, str(item.get("scope", "")), str(item.get("path_pattern", "")),
                        str(item.get("pattern", "")), bool(item.get("modifies", False)), source="owner-seed-file"))
    if len({s.slug for s in out}) != len(out):
        raise ValueError(f"{path}: a slug is used twice")
    return out


def diff_features(mirror: Mirror, changes: Sequence[Change]) -> Features:
    """The lines each changed text file gains and loses, read from the blobs (a line the file had before and still
    has, once per copy, is neither)."""
    present = [c for c in changes if c.new_mode not in SKIP_MODES and c.old_mode not in SKIP_MODES]
    wanted = [c.new_blob for c in present if c.status != "D"] + [c.old_blob for c in present if c.status != "A"]
    blobs = mirror.blobs(wanted, max_total_bytes=MAX_FEATURE_BYTES)
    out: dict[str, Lines] = {}
    for change in present:
        new = Counter(_lines(blobs[change.new_blob])) if change.status != "D" else Counter()
        old = Counter(_lines(blobs[change.old_blob])) if change.status != "A" else Counter()
        out[change.path] = Lines(tuple((new - old).elements()), tuple((old - new).elements()))
    return out


def _lines(data: bytes) -> list[str]:
    return [line.rstrip("\r") for line in data.decode("utf-8", "replace").split("\n")]
