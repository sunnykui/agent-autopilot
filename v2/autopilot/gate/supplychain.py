"""Dependency files that change what runs on every machine that installs the project (SPEC §5 rule 14).

A change to a dependency manifest or lock file is a supply-chain risk when it:

* adds or changes an install-time script (``preinstall``, ``install``, ``postinstall``, ``prepare``; a build
  script in ``Cargo.toml``; a lock entry that runs code on install),
* takes a dependency from a git, http, file or link source instead of the registry,
* adds an override (``overrides``, ``resolutions``, a ``replace`` or ``[patch]`` entry) that swaps what a
  name means.

Each sign is returned as one line (``path: what``). The flow asks two review families for such a change and
tells the reviewers why. The scan fails closed: a dependency file whose change cannot be read, a manifest
that does not parse, or a link or submodule where a file should be, is itself the signal.
"""

from __future__ import annotations

import fnmatch
import json
import re
from collections import Counter
from collections.abc import Callable, Sequence

from autopilot.gate.mirror import SUBMODULE, SYMLINK, Change, GitError, Mirror

MAX_BYTES = 2_000_000  # the largest dependency file read; a larger one is itself a signal
MAX_SIGNALS = 20
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")
_NPM_MANIFEST = "package.json"
_NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
_REGISTRIES = r"registry\.(?:npmjs\.org|yarnpkg\.com)/"
_SOURCE = re.compile(r"(?:git\+|git://|github:|gitlab:|bitbucket:|https?://|file:|link:|portal:|ssh://)", re.I)
_SHORTHAND = re.compile(r"^[\w.-]+/[\w.-]+(?:#.*)?$")  # npm reads user/repo as a GitHub repository
_LOCK_SOURCE = re.compile(
    rf"git\+|git://|github:|ssh://|(?<!\w)file:|(?<!\w)link:|codeload\.github\.com"
    rf"|(?:resolved|tarball)\W{{1,4}}https?://(?!{_REGISTRIES})",
    re.I,
)
_LOCK_SCRIPT = re.compile(r'"hasInstallScript":\s*true|\brequiresBuild:\s*true', re.I)
_PIP_SOURCE = re.compile(r"git\+|://|@\s*file:", re.I)
_TOML_SOURCE = re.compile(r"git\+|@\s*(?:https?|file|git)|\bgit\s*=|\bpath\s*=|\bregistry\s*=", re.I)
_GO_REPLACE = re.compile(r"^\s*(?:replace\b|.*=>)")
_CARGO_SIGNS = (
    (re.compile(r"\bgit\s*=|\bpath\s*=|\bregistry\s*="), "a dependency from a git, path or other registry source"),
    (re.compile(r"^\s*\[(?:patch|replace)\b"), "a [patch] or [replace] entry"),
    (re.compile(r"^\s*build\s*="), "a build script"),
)


def manifest_kind(path: str) -> str | None:
    """Which dependency file ``path`` is, or ``None``."""
    name = path.rsplit("/", 1)[-1]
    if name == _NPM_MANIFEST:
        return "npm"
    if name in _NPM_LOCKS:
        return "npm-lock"
    if name == "pyproject.toml":
        return "pyproject"
    if fnmatch.fnmatchcase(name, "requirements*.txt"):
        return "requirements"
    if name == "go.mod":
        return "go"
    if name == "Cargo.toml":
        return "cargo"
    return None


def scan(mirror: Mirror, changes: Sequence[Change]) -> list[str]:
    """The signs of a risky dependency change among ``changes`` (at most ``MAX_SIGNALS``)."""
    found: list[str] = []
    for change in changes:
        kind = manifest_kind(change.path)
        if kind is None or change.status == "D":
            continue
        if change.new_mode in (SYMLINK, SUBMODULE):
            found.append(f"{change.path}: a link or submodule where a dependency file should be")
            continue
        try:
            new = _read(mirror, change.new_blob)
            had_text = change.status != "A" and change.old_mode not in (SYMLINK, SUBMODULE)
            old = _read(mirror, change.old_blob) if had_text else ""
        except (GitError, OSError, ValueError):
            found.append(f"{change.path}: the change to this dependency file could not be read")
            continue
        found += _SCANNERS[kind](change.path, old, new)
    return list(dict.fromkeys(found))[:MAX_SIGNALS]


def for_review(signals: Sequence[str]) -> str:
    """What the reviewers are told: the signs the gate found, and what to check."""
    return (
        "The gate found signs of a risky dependency change in this change (an install-time script, a dependency "
        "from a git, http or file source, or an override). Judge each with particular care: is it needed for this "
        "ticket, is the source trustworthy and pinned, can the script do more than the ticket asks?\n"
        + "\n".join(f"- {line}" for line in signals[:MAX_SIGNALS])
    )


def _read(mirror: Mirror, blob: str) -> str:
    return mirror.blob(blob, max_bytes=MAX_BYTES).decode("utf-8", "replace")


def _added(old: str, new: str) -> list[str]:
    """The lines ``new`` has that ``old`` does not (as a multiset), blank lines left out."""
    allowance = Counter(line.rstrip("\r") for line in old.split("\n"))
    out = []
    for raw in new.split("\n"):
        line = raw.rstrip("\r")
        if allowance[line] > 0:
            allowance[line] -= 1
        elif line.strip():
            out.append(line)
    return out


def _npm(path: str, old: str, new: str) -> list[str]:
    try:
        before = json.loads(old) if old.strip() else {}
        after = json.loads(new)
    except ValueError:
        return [f"{path}: package.json that does not parse"]
    if not isinstance(before, dict) or not isinstance(after, dict):
        return [f"{path}: package.json of an unexpected shape"]

    def section(doc: dict[str, object], name: str) -> dict[str, object]:
        value = doc.get(name)
        return value if isinstance(value, dict) else {}

    out: list[str] = []
    for name in INSTALL_SCRIPTS:
        now = section(after, "scripts").get(name)
        if now and now != section(before, "scripts").get(name):
            out.append(f"{path}: install-time script `{name}` added or changed")
    for kind in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name, spec in section(after, kind).items():
            if spec != section(before, kind).get(name) and _off_registry(str(spec)):
                out.append(f"{path}: `{name}` in {kind} comes from a git, http or file source")
    pnpm_before, pnpm_after = section(before, "pnpm"), section(after, "pnpm")
    pairs = (("overrides", after.get("overrides"), before.get("overrides")),
             ("resolutions", after.get("resolutions"), before.get("resolutions")),
             ("pnpm.overrides", pnpm_after.get("overrides"), pnpm_before.get("overrides")))  # fmt: skip
    for label, now, then in pairs:
        if now and now != then:
            out.append(f"{path}: `{label}` added or changed")
    return out


def _off_registry(spec: str) -> bool:
    return _SOURCE.search(spec) is not None or _SHORTHAND.match(spec) is not None


def _lines(pattern: re.Pattern[str], what: str, *, skip_comments: bool = False) -> Callable[[str, str, str], list[str]]:
    def scanner(path: str, old: str, new: str) -> list[str]:
        hits = [x for x in _added(old, new) if pattern.search(x) and not (skip_comments and x.lstrip().startswith("#"))]
        return [f"{path}: {what}: {hits[0].strip()[:120]}"] if hits else []

    return scanner


def _npm_lock(path: str, old: str, new: str) -> list[str]:
    added = _added(old, new)
    out = []
    source = next((x for x in added if _LOCK_SOURCE.search(x)), None)
    if source is not None:
        out.append(f"{path}: a locked package from a git, http or file source: {source.strip()[:120]}")
    if any(_LOCK_SCRIPT.search(x) for x in added):
        out.append(f"{path}: a locked package that runs an install script")
    return out


def _cargo(path: str, old: str, new: str) -> list[str]:
    added = _added(old, new)
    return [f"{path}: {what}: {hit.strip()[:120]}" for pattern, what in _CARGO_SIGNS
            for hit in [next((x for x in added if pattern.search(x)), None)] if hit is not None]  # fmt: skip


_SCANNERS: dict[str, Callable[[str, str, str], list[str]]] = {
    "npm": _npm,
    "npm-lock": _npm_lock,
    "pyproject": _lines(_TOML_SOURCE, "a dependency from a git, http, file or path source"),
    "requirements": _lines(_PIP_SOURCE, "a requirement from a git, http or file source", skip_comments=True),
    "go": _lines(_GO_REPLACE, "a replace directive"),
    "cargo": _cargo,
}
