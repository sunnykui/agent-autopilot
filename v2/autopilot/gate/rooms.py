"""Moving a change between the gate and the rooms — as streams, never by reading their files.

The gate sends a snapshot into a room as a tar on stdin and gets the writer's
work back as patch text on stdout. Both ends are commands run inside the room
under the room's own identity (SPEC §4.1).
"""

from __future__ import annotations

import re

from autopilot.kernel.interfaces import IsolationError, Sandbox

REPO_DIR = "repo"
_STAGE_SECONDS = 300

# Unpack the snapshot and make it the starting commit the writer's work is compared against.
_UNPACK = f"mkdir {REPO_DIR} && tar -x -C {REPO_DIR} --no-same-owner -f -"
_BASELINE = (
    f"cd {REPO_DIR} && git init -q && git add -A -f"
    " && git -c user.name=base -c user.email=base@invalid commit -q --allow-empty -m base"
    " && git rev-parse HEAD"
)
# Everything the writer changed, including new and deleted files, as one binary-safe patch.
# Compared against the baseline the gate remembers, not against whatever the writer's HEAD is now:
# commits the writer made on its own are part of the change. Files the repository ignores stay out, and
# interpreter caches stay out even when committed or not ignored (running the tests leaves them behind).
# Leaving a file out cannot smuggle anything in: the patch gate still checks everything the patch holds.
CACHE_PATTERNS = ("**/__pycache__/**", "**/*.py[cod]", "**/.pytest_cache/**", "**/.mypy_cache/**", "**/.ruff_cache/**")
_EXCLUDE = " ".join(f"':(glob,exclude){p}'" for p in CACHE_PATTERNS)
_PATCH = (
    f"cd {REPO_DIR} && git add -A && git diff --cached --binary --no-color --no-ext-diff \"$1\" -- . {_EXCLUDE}"
)
_COMMIT_ID = re.compile(r"^[0-9a-f]{40,64}$")


def _sh(sandbox: Sandbox, script: str, *, stdin: bytes = b"") -> bytes:
    outcome = sandbox.run(["sh", "-c", script], timeout_seconds=_STAGE_SECONDS, stdin=stdin)
    if outcome.exit_code != 0:
        raise IsolationError(f"room command failed ({outcome.exit_code}): {outcome.stderr[-300:]!r}")
    return outcome.stdout


def stage_snapshot(sandbox: Sandbox, snapshot: bytes) -> None:
    """Unpack a snapshot into ``repo/`` inside the room (for judging rooms: no git state)."""
    _sh(sandbox, _UNPACK, stdin=snapshot)


def stage_workspace(sandbox: Sandbox, snapshot: bytes) -> str:
    """Unpack a snapshot, commit it as the baseline and return the baseline's id.

    The caller keeps the id and passes it to ``collect_patch``.
    """
    _sh(sandbox, _UNPACK, stdin=snapshot)
    baseline = _sh(sandbox, _BASELINE).decode("ascii", "replace").strip()
    if not _COMMIT_ID.match(baseline):
        raise IsolationError("the room did not report a baseline commit")
    return baseline


def collect_patch(sandbox: Sandbox, baseline: str) -> bytes:
    """Everything that differs from the baseline, as patch text. Untrusted: goes to the patch gate."""
    if not _COMMIT_ID.match(baseline):
        raise IsolationError("bad baseline id")
    outcome = sandbox.run(["sh", "-c", _PATCH, "sh", baseline], timeout_seconds=_STAGE_SECONDS)
    if outcome.exit_code != 0:
        raise IsolationError(f"could not collect the patch ({outcome.exit_code}): {outcome.stderr[-300:]!r}")
    return outcome.stdout
