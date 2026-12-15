"""The write executor: turns a patch from the workspace into a candidate commit (SPEC §4.1, §4.3).

The workspace hands over patch text. The gate applies it in its own mirror,
checks what actually changed (as git sees it, not as the patch claims), and
only then creates the commit. The decision is recorded either way.
"""

from __future__ import annotations

import enum
import fnmatch
import posixpath
import re
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from autopilot.gate.approvals import RULES
from autopilot.gate.mirror import (
    EXECUTABLE,
    REGULAR,
    SUBMODULE,
    SYMLINK,
    Change,
    Identity,
    Mirror,
    PatchDoesNotApply,
    TooLarge,
)
from autopilot.gate.text import closing_keyword
from autopilot.kernel.ledger import EventKind, Ledger, Verdict
from autopilot.kernel.redact import SECRET_PATTERNS

PATCH_GATE = "patch_gate"
APPROVAL = "approval"  # evidence family = category: fail = the owner must approve this head, pass = approved


class Reason(enum.Enum):
    EMPTY = "empty"
    TOO_LARGE = "too_large"
    DOES_NOT_APPLY = "does_not_apply"
    PROTECTED_PATH = "protected_path"  # a "changing the rules" change: goes to the owner
    BAD_MODE = "bad_mode"
    SYMLINK_ESCAPE = "symlink_escape"
    SECRET = "secret"
    BAD_MESSAGE = "bad_message"
    BAD_PATH = "bad_path"


class PatchRejected(Exception):
    def __init__(self, reason: Reason, paths: Sequence[str] = (), detail: str = "") -> None:
        super().__init__(f"{reason.value}: {detail or ', '.join(printable(path) for path in paths)}")
        self.reason = reason
        self.paths = tuple(paths)
        self.detail = detail


@dataclass(frozen=True)
class PatchRules:
    """``protected`` patterns: ``dir/**`` covers everything below ``dir``; otherwise a glob on the path."""

    protected: tuple[str, ...]
    max_patch_bytes: int = 2_000_000
    max_files: int = 300
    max_file_bytes: int = 5_000_000
    max_symlink_bytes: int = 4096
    max_symlinks: int = 2000
    max_scan_bytes: int = 50_000_000


@dataclass(frozen=True)
class Candidate:
    ticket_id: str
    base_sha: str
    head_sha: str
    paths: tuple[str, ...]


# What a patch may not change without the owner's signed approval, in any repository (SPEC §3). A pattern
# starting with ``**/`` matches at any depth, the top level included. Matching ignores case.
BUILT_IN_PROTECTED: tuple[str, ...] = (
    # What decides how work is checked and who must look at it.
    ".github/**", ".autopilot/**", ".autopilot-memory/**", "**/.gitattributes", "**/CODEOWNERS", ".gitmodules",
    # Instructions and tools of the agents themselves.
    "**/CLAUDE.md", "**/AGENTS.md", "**/GEMINI.md", "**/.claude/**", "**/.codex/**", "**/.agents/**",
    "**/.agent/**", "**/_agent/**", "**/_agents/**", "**/.gemini/**", "**/.cursor/**", "**/.cursorrules",
    "**/.mcp.json",
    # Code that runs on a developer's or a build's machine at install time or on opening the project.
    "**/.npmrc", "**/.yarnrc*", "**/.yarn/**", "**/.pnpmfile.cjs", "**/.husky/**", "**/.cargo/**", "**/.envrc",
    "**/.devcontainer/**", "**/.vscode/**",
    # Credentials and the places they are kept.
    "**/.netrc", "**/.git-credentials", "**/.pypirc", ".ssh/**", ".aws/**", "certs/**", "certificates/**",
    "keys/**", "secrets/**", "**/secrets/**",
    "**/.env", "**/.env.*", "**/*.pem", "**/*.key", "**/*.pub", "**/*.p8", "**/*.p12", "**/*.pfx", "**/*.crt",
    "**/*.cer", "**/*.csr", "**/*.der", "**/*.jks", "**/*.keystore", "**/*.keychain-db", "**/*.ppk", "**/*.p7b",
    "**/*.p7c", "**/*.pkcs8", "**/*.jwk", "**/*.jwks", "**/id_rsa*", "**/id_ecdsa*", "**/id_ed25519*",
    "**/id_dsa*", "**/*private-key*", "**/*private_key*", "**/*signing-key*", "**/*signing_key*",
    "**/*api-key*", "**/*api_key*", "**/*credentials*", "**/secrets.*", "**/*.secrets.*",
)  # fmt: skip


_KEY_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")
_KEY_LINES = 80  # a key block with no end marker is read this far


def _suspicious(text: str) -> list[tuple[str, str]]:
    """Every credential-looking unit as (label, unit), in order of appearance. The unit is the line without its
    carriage return, once per line (a second secret on a line is the same unit: it changes the line); for a private
    key it is the block from the header to the end marker (or ``_KEY_LINES`` lines), once per block, so a second key
    or a real secret next to an old dummy key on one line is still seen."""
    found: dict[tuple[str, int], tuple[str, str]] = {}
    for label, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            start = text.rfind("\n", 0, match.start()) + 1
            if label == "private key":
                end = _KEY_END.search(text, match.end())
                if end is not None:
                    stop = end.end()
                else:  # no end marker: the next lines are the body
                    stop = match.end() + len("\n".join(text[match.end() :].split("\n")[:_KEY_LINES]))
                found[(label, match.start())] = (label, "\n".join(x.rstrip("\r") for x in text[start:stop].split("\n")))
            else:
                end_of_line = text.find("\n", start)
                line = text[start : end_of_line if end_of_line != -1 else len(text)].rstrip("\r")
                found.setdefault(("line", start), (label, line))
    return [found[k] for k in sorted(found, key=lambda k: k[1])]


def looks_secret(patch: bytes) -> bool:
    """Whether any line of a patch (added or not) looks like a credential. Stricter than the patch gate's own scan
    (which lets through what the file had before): used where a patch must not go on at all, such as an
    unfinished one that is kept or handed to another model."""
    return bool(_suspicious(patch.decode("utf-8", "replace")))


def _glob(want: Sequence[str], have: Sequence[str]) -> bool:
    """Path segments against pattern segments: ``*`` stays inside a segment, a ``**`` segment is zero or more."""
    if not want:
        return not have
    if want[0] == "**":
        return any(_glob(want[1:], have[skip:]) for skip in range(len(have) + 1))
    return bool(have) and fnmatch.fnmatchcase(have[0], want[0]) and _glob(want[1:], have[1:])


def is_protected(path: str, patterns: Sequence[str]) -> bool:
    folded = path.casefold()
    parts = folded.split("/")
    for pattern in patterns:
        rule = pattern.casefold()
        # "d/**" is the directory itself and everything under it (a trailing "**" may match nothing).
        if _glob(rule.split("/"), parts) or fnmatch.fnmatchcase(folded, rule):  # "*" in a whole-path form crosses "/"
            return True
    return False


def printable(path: str) -> str:
    """A path as it may be written to the ledger and to messages."""
    return path.encode("utf-8", "backslashreplace").decode("ascii", "backslashreplace")


def plain_path(path: str) -> bool:
    """Valid UTF-8 without control characters: what tools downstream can carry without surprises."""
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return not any(ord(char) < 32 or ord(char) == 127 for char in path)


def link_landing(path: str, target: str | None, links: Mapping[str, object]) -> str | None:
    """Where the link at ``path`` lands inside the repository, walked the way a file system would.

    ``links`` holds the paths of every symbolic link in the same tree. Returns
    ``None`` when the link leaves the repository, points into ``.git``, is
    absolute, or goes through or onto another link: a path that crosses a link cannot
    be judged from its text ("d/.." is not the parent when "d" is a link).
    """
    if not target or target.startswith("/") or "\x00" in target or "\\" in target:
        return None
    at = [part for part in posixpath.dirname(path).split("/") if part]
    for part in target.split("/"):
        if "/".join(at) in links:
            return None
        if part in ("", "."):
            continue
        if part == "..":
            if not at:
                return None
            at.pop()
        else:
            at.append(part)
    # Also where it ends: a link onto another link is only as good as that one, so it is not accepted.
    if "/".join(at) in links or (at and at[0].casefold() == ".git"):
        return None
    return "/".join(at) or "."


class WriteExecutor:
    def __init__(
        self,
        mirror: Mirror,
        ledger: Ledger,
        rules: PatchRules,
        identity: Identity,
        *,
        clock: Callable[[], float],
    ) -> None:
        self._mirror, self._ledger, self._rules, self._identity, self._clock = (
            mirror,
            ledger,
            rules,
            identity,
            clock,
        )

    def accept_patch(
        self, ticket_id: str, base_sha: str, patch: bytes, message: str, *, allow_protected: bool = False
    ) -> Candidate:
        """Check and commit a patch. Raises ``PatchRejected``; either outcome is logged.

        ``allow_protected``: a change to the rules (protected paths) is committed too, but marked as needing
        the owner's signed approval; the broker neither pushes nor merges it before that (SPEC §3)."""
        try:
            candidate = self._accept(ticket_id, base_sha, patch, message, allow_protected=allow_protected)
        except PatchRejected as rejected:
            self._ledger.record(
                EventKind.GATE_DECISION,
                ticket_id,
                {
                    "gate": PATCH_GATE,
                    "decision": "rejected",
                    "reason": rejected.reason.value,
                    "paths": [printable(path) for path in rejected.paths],
                    "detail": rejected.detail,
                    "base_sha": base_sha,
                },
            )
            raise
        self._ledger.record_evidence(
            ticket_id, PATCH_GATE, candidate.head_sha, Verdict.PASS, detail={"base_sha": base_sha}
        )
        protected = [path for path in candidate.paths if is_protected(path, self._rules.protected)]
        if protected:
            self._ledger.record_evidence(
                ticket_id, APPROVAL, candidate.head_sha, Verdict.FAIL, family=RULES,
                detail={"paths": [printable(path) for path in protected[:50]]},
            )  # fmt: skip
        return candidate

    def _accept(
        self, ticket_id: str, base_sha: str, patch: bytes, message: str, *, allow_protected: bool = False
    ) -> Candidate:
        rules = self._rules
        if not patch.strip():
            raise PatchRejected(Reason.EMPTY, detail="no changes")
        if len(patch) > rules.max_patch_bytes:
            raise PatchRejected(Reason.TOO_LARGE, detail=f"patch is {len(patch)} bytes")
        if not message.strip() or closing_keyword(message):
            raise PatchRejected(Reason.BAD_MESSAGE, detail="empty, or contains an issue-closing keyword")
        base = self._mirror.resolve(base_sha)
        try:
            tree = self._mirror.apply_patch(base, patch)
        except PatchDoesNotApply as error:
            raise PatchRejected(Reason.DOES_NOT_APPLY, detail=str(error)) from error

        changes = self._mirror.changes(base, tree)
        if not changes:
            raise PatchRejected(Reason.EMPTY, detail="patch changes nothing")
        if len(changes) > rules.max_files:
            raise PatchRejected(Reason.TOO_LARGE, detail=f"{len(changes)} files changed")
        odd = [c.path for c in changes if not plain_path(c.path)]
        if odd:
            raise PatchRejected(Reason.BAD_PATH, odd)
        # A small patch can unpack into very large files; sizes come from object headers, before any reading.
        sizes = self._mirror.sizes([c.new_blob for c in changes if c.status != "D" and c.new_mode != SUBMODULE])
        huge = [c.path for c in changes if sizes.get(c.new_blob, 0) > rules.max_file_bytes]
        if huge:
            raise PatchRejected(Reason.TOO_LARGE, huge, f"a file is larger than {rules.max_file_bytes} bytes")
        self._check_paths(changes, allow_protected=allow_protected)
        self._check_links(base, tree, changes)
        self._check_secrets(changes)
        head = self._mirror.commit(tree, base, message, self._identity, when=int(self._clock()))
        return Candidate(ticket_id, base, head, tuple(change.path for change in changes))

    def _check_paths(self, changes: Sequence[Change], *, allow_protected: bool = False) -> None:
        rules = self._rules
        protected = [c.path for c in changes if is_protected(c.path, rules.protected)]
        if protected and not allow_protected:
            raise PatchRejected(Reason.PROTECTED_PATH, protected)
        bad_mode = [c.path for c in changes if c.status != "D" and c.new_mode not in (REGULAR, EXECUTABLE, SYMLINK)]
        if bad_mode:
            raise PatchRejected(Reason.BAD_MODE, bad_mode, "only regular files, executables and symlinks are accepted")

    def _check_links(self, base: str, tree: str, changes: Sequence[Change]) -> None:
        """Every link must land inside the repository, outside protected areas, without crossing a link.

        Judged on the whole candidate tree, not only on the links the patch
        touches: turning a directory into a link changes where existing links
        that pass through it land.
        """
        if not any(c.status != "D" and c.new_mode == SYMLINK for c in changes):
            return
        rules = self._rules
        limits = {"max_links": rules.max_symlinks, "max_target_bytes": rules.max_symlink_bytes}
        try:
            after = self._mirror.symlinks(tree, **limits)
            before = self._mirror.symlinks(base, **limits)
        except TooLarge as error:
            raise PatchRejected(Reason.TOO_LARGE, detail=str(error)) from error

        def bad(path: str, links: Mapping[str, str | None]) -> bool:
            landing = link_landing(path, links[path], links)
            return landing is None or is_protected(landing, rules.protected)

        changed = {c.path for c in changes}
        # A link that was already bad before this patch and is not touched by it is not this patch's doing.
        inherited = {path for path in before if path not in changed and bad(path, before)}
        escaping = sorted(path for path in after if path not in inherited and bad(path, after))
        if escaping:
            raise PatchRejected(Reason.SYMLINK_ESCAPE, escaping)

    def _check_secrets(self, changes: Sequence[Change]) -> None:
        """Scan every line the patch adds, read from the files themselves.

        Not from diff text: there a content line starting with "++" looks like a
        file header, and a file git considers binary shows no lines at all.
        """
        present = [c for c in changes if c.status != "D"]
        wanted = [c.new_blob for c in present] + [c.old_blob for c in present if c.status != "A"]
        try:
            blobs = self._mirror.blobs(wanted, max_total_bytes=self._rules.max_scan_bytes)
        except TooLarge as error:
            raise PatchRejected(Reason.TOO_LARGE, detail=str(error)) from error
        hits: dict[str, str] = {}
        for change in present:
            text = blobs[change.new_blob].decode("utf-8", "replace")
            suspicious = _suspicious(text)  # start of the line -> (what it looks like, the unit that must be new)
            if not suspicious:
                continue
            # Units the previous version already had are not this patch's doing: once per copy it had. A line is
            # the unit, except for a private key, whose unit is the whole block: swapping the body under an
            # unchanged header line is a new key, not an old one.
            previous = blobs[change.old_blob].decode("utf-8", "replace") if change.status != "A" else ""
            lines = Counter(item.rstrip("\r") for item in previous.split("\n"))
            blocks = Counter(unit for label, unit in _suspicious(previous) if label == "private key")
            for label, unit in suspicious:
                allowance = blocks if label == "private key" else lines
                if allowance[unit] > 0:
                    allowance[unit] -= 1
                else:
                    hits.setdefault(change.path, label)
                    break
        if hits:
            kinds = ", ".join(sorted(set(hits.values())))
            raise PatchRejected(Reason.SECRET, sorted(hits), f"looks like: {kinds}")
