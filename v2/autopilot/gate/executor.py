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
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from autopilot.gate.mirror import EXECUTABLE, REGULAR, SYMLINK, Change, Identity, Mirror, PatchDoesNotApply
from autopilot.gate.text import closing_keyword
from autopilot.kernel.ledger import EventKind, Ledger, Verdict

PATCH_GATE = "patch_gate"


class Reason(enum.Enum):
    EMPTY = "empty"
    TOO_LARGE = "too_large"
    DOES_NOT_APPLY = "does_not_apply"
    PROTECTED_PATH = "protected_path"  # a "changing the rules" change: goes to the owner
    BAD_MODE = "bad_mode"
    SYMLINK_ESCAPE = "symlink_escape"
    SECRET = "secret"
    BAD_MESSAGE = "bad_message"


class PatchRejected(Exception):
    def __init__(self, reason: Reason, paths: Sequence[str] = (), detail: str = "") -> None:
        super().__init__(f"{reason.value}: {detail or ', '.join(paths)}")
        self.reason = reason
        self.paths = tuple(paths)
        self.detail = detail


@dataclass(frozen=True)
class PatchRules:
    """``protected`` patterns: ``dir/**`` covers everything below ``dir``; otherwise a glob on the path."""

    protected: tuple[str, ...]
    max_patch_bytes: int = 2_000_000
    max_files: int = 300
    max_symlink_bytes: int = 4096


@dataclass(frozen=True)
class Candidate:
    ticket_id: str
    base_sha: str
    head_sha: str
    paths: tuple[str, ...]


# Shapes of well-known credentials. A finding never echoes the matched text.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("cloud access key id", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("forge token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("chat token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
    ("model api key", re.compile(r"\bsk-(ant-)?[A-Za-z0-9_-]{40,}\b")),
    ("url with credentials", re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]{3,}@")),
)


def is_protected(path: str, patterns: Sequence[str]) -> bool:
    folded = path.casefold()
    for pattern in patterns:
        rule = pattern.casefold()
        if rule.endswith("/**"):
            prefix = rule[:-3]
            if folded == prefix or folded.startswith(prefix + "/"):
                return True
        elif fnmatch.fnmatchcase(folded, rule):
            return True
    return False


def symlink_stays_inside(path: str, target: str) -> bool:
    """A relative link that, resolved from its own directory, stays inside the repository."""
    if not target or target.startswith("/") or "\x00" in target or "\\" in target:
        return False
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
    if resolved == ".." or resolved.startswith("../") or resolved.startswith("/"):
        return False
    return resolved.split("/")[0] != ".git"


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

    def accept_patch(self, ticket_id: str, base_sha: str, patch: bytes, message: str) -> Candidate:
        """Check and commit a patch. Raises ``PatchRejected``; either outcome is logged."""
        try:
            candidate = self._accept(ticket_id, base_sha, patch, message)
        except PatchRejected as rejected:
            self._ledger.record(
                EventKind.GATE_DECISION,
                ticket_id,
                {
                    "gate": PATCH_GATE,
                    "decision": "rejected",
                    "reason": rejected.reason.value,
                    "paths": list(rejected.paths),
                    "detail": rejected.detail,
                    "base_sha": base_sha,
                },
            )
            raise
        self._ledger.record_evidence(
            ticket_id, PATCH_GATE, candidate.head_sha, Verdict.PASS, detail={"base_sha": base_sha}
        )
        return candidate

    def _accept(self, ticket_id: str, base_sha: str, patch: bytes, message: str) -> Candidate:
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
        self._check_paths(changes)
        self._check_secrets(base, tree)
        head = self._mirror.commit(tree, base, message, self._identity, when=int(self._clock()))
        return Candidate(ticket_id, base, head, tuple(change.path for change in changes))

    def _check_paths(self, changes: Sequence[Change]) -> None:
        rules = self._rules
        protected = [c.path for c in changes if is_protected(c.path, rules.protected)]
        if protected:
            raise PatchRejected(Reason.PROTECTED_PATH, protected)
        bad_mode = [c.path for c in changes if c.status != "D" and c.new_mode not in (REGULAR, EXECUTABLE, SYMLINK)]
        if bad_mode:
            raise PatchRejected(Reason.BAD_MODE, bad_mode, "only regular files, executables and symlinks are accepted")
        escaping = []
        for change in changes:
            if change.status == "D" or change.new_mode != SYMLINK:
                continue
            try:
                target = self._mirror.blob(change.new_blob, max_bytes=rules.max_symlink_bytes).decode("utf-8")
            except (UnicodeDecodeError, RuntimeError):
                escaping.append(change.path)
                continue
            # A link into a protected area would let later edits "through" it dodge the path gate.
            landing = posixpath.normpath(posixpath.join(posixpath.dirname(change.path), target))
            if not symlink_stays_inside(change.path, target) or is_protected(landing, rules.protected):
                escaping.append(change.path)
        if escaping:
            raise PatchRejected(Reason.SYMLINK_ESCAPE, escaping)

    def _check_secrets(self, base: str, tree: str) -> None:
        hits: dict[str, str] = {}
        for path, line in self._mirror.added_lines(base, tree):
            for label, pattern in _SECRET_PATTERNS:
                if pattern.search(line):
                    hits.setdefault(path, label)
        if hits:
            kinds = ", ".join(sorted(set(hits.values())))
            raise PatchRejected(Reason.SECRET, sorted(hits), f"looks like: {kinds}")
