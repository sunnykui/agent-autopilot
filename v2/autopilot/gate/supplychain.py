"""Dependency files that change what runs on every machine that installs the project (SPEC §5 rule 14).

A change to a dependency manifest or lock file is a supply-chain risk when it:

* adds or changes an install-time script (``preinstall``, ``install``, ``postinstall``, ``prepare``; a build
  script in ``Cargo.toml``; a lock entry that runs code on install),
* takes a dependency from a git, http, file or link source instead of the registry,
* adds an override (``overrides``, ``resolutions``, a ``replace`` or ``[patch]`` entry) that swaps what a
  name means,
* touches a file that runs code when the project is built or installed (``setup.py``, ``setup.cfg``, a Cargo
  ``build.rs``, a new Python build backend).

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
    rf"|(?:resolved|tarball)\W{{1,4}}https?://(?!{_REGISTRIES})"
    rf"|^\s*type:\s*git\b|^\s*repo:\s*\S",  # pnpm-lock: a git resolution
    re.I,
)
_LOCK_SCRIPT = re.compile(r'"hasInstallScript":\s*true|\brequiresBuild:\s*true', re.I)
_PIP_SOURCE = re.compile(r"git\+|://|@\s*file:", re.I)
_TOML_SOURCE = re.compile(
    r"git\+|@\s*(?:https?|file|git)|\bgit\s*=|\bpath\s*=|\bregistry\s*=|(?<![\w-])url\s*="
    r"|^\s*\[\[tool\.[\w.-]+\.(?:source|index)s?\]\]|(?:extra-)?index-url|find-links|^\s*build-backend\s*=",
    re.I,
)
_PY_LOCK_SOURCE = re.compile(
    r'\bgit\s*=|\btype\s*=\s*"(?:git|url|file|directory)"|"(?:git|file|path|url)"\s*:'
    r'|\burl\s*=\s*"https?://(?!files\.pythonhosted\.org|pypi\.org)',
    re.I,
)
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
    if name in ("pyproject.toml", "Pipfile"):
        return "pyproject"
    if name in ("setup.py", "setup.cfg"):
        return "pysetup"
    if name in ("Pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock"):
        return "pylock"
    if fnmatch.fnmatchcase(name, ("requirements*.txt")) or fnmatch.fnmatchcase(name, "requirements*.in"):
        return "requirements"
    if fnmatch.fnmatchcase(name, "constraints*.txt"):
        return "requirements"
    folders = (d.lower() for d in path.split("/")[:-1])
    if name.endswith((".txt", ".in")) and any(d.startswith(("requirements", "constraints")) for d in folders):
        return "requirements"  # requirements/base.txt
    if name == "go.mod":
        return "go"
    if name == "Cargo.toml":
        return "cargo"
    return None


def _build_script(path: str) -> bool:
    """A Cargo build script: ``build.rs`` next to a manifest is run by cargo without the manifest naming it."""
    return path.rsplit("/", 1)[-1] == "build.rs"


def scan(mirror: Mirror, changes: Sequence[Change]) -> list[str]:
    """The signs of a risky dependency change among ``changes`` (at most ``MAX_SIGNALS``)."""
    found: list[str] = []
    for change in changes:
        kind = manifest_kind(change.path)
        if kind is None and _build_script(change.path) and change.status != "D":
            found.append(f"{change.path}: a Cargo build script (cargo runs it on every build)")
            continue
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


def _setup_script(path: str, old: str, new: str) -> list[str]:
    """``setup.py`` and ``setup.cfg`` run code (or choose what does) when the project is installed: any change."""
    return [f"{path}: an install-time setup file changed"] if old != new else []


_SCANNERS: dict[str, Callable[[str, str, str], list[str]]] = {
    "npm": _npm,
    "npm-lock": _npm_lock,
    "pyproject": _lines(_TOML_SOURCE, "a dependency from a git, http, file or path source"),
    "pysetup": _setup_script,
    "pylock": _lines(_PY_LOCK_SOURCE, "a locked package from a git, url, file or path source"),
    "requirements": _lines(_PIP_SOURCE, "a requirement from a git, http or file source", skip_comments=True),
    "go": _lines(_GO_REPLACE, "a replace directive"),
    "cargo": _cargo,
}
