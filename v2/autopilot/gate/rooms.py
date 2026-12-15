"""Moving a change between the gate and the rooms — as streams, never by reading their files.

The gate sends a snapshot into a room as a tar on stdin and gets the writer's
work back as patch text on stdout. Both ends are commands run inside the room
under the room's own identity (SPEC §4.1).
"""

from __future__ import annotations

import contextlib
import io
import re
import shlex
import tarfile
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from pathlib import Path
from typing import Any

from autopilot.kernel import locks
from autopilot.kernel.interfaces import Budget, IsolationBackend, IsolationError, Role, RunOutcome, Sandbox, SandboxBusy

REPO_DIR = "repo"
# Inside the repository directory, where a read-only agent CLI may read (plan mode, read-only sandboxes and agy
# refuse paths outside the working directory), and kept out of every patch twice: ``.git/info/exclude`` and the
# patch's own path filter below.
FILES_DIR = ".ticket-files"
MEMORY_DIR = ".autopilot-memory"
_STAGE_SECONDS = 300

# Unpack the snapshot and make it the starting commit the writer's work is compared against.
_UNPACK = f"mkdir {REPO_DIR} && tar -x -C {REPO_DIR} --no-same-owner -f -"
_BASELINE = (
    f"cd {REPO_DIR} && git init -q && git add -A -f"
    " && git -c user.name=base -c user.email=base@invalid commit -q --allow-empty -m base"
    " && git tag -f autopilot-base"
    " && git rev-parse HEAD"
)
_APPLY_BASE_PATCH = (
    f"cd {REPO_DIR} && git apply --index --whitespace=nowarn --binary -"
    " && git -c user.name=base -c user.email=base@invalid commit -q --allow-empty -m start"
    " && git rev-parse HEAD"
)
# Everything the writer changed, including new and deleted files, as one binary-safe patch.
# Compared against the baseline the gate remembers, not against whatever the writer's HEAD is now:
# commits the writer made on its own are part of the change. Files the repository ignores stay out, and
# interpreter caches stay out even when committed or not ignored (running the tests leaves them behind).
# Leaving a file out cannot smuggle anything in: the patch gate still checks everything the patch holds.
CACHE_PATTERNS = ("**/__pycache__/**", "**/*.py[cod]", "**/.pytest_cache/**", "**/.mypy_cache/**", "**/.ruff_cache/**")
# Installed dependencies stay out too (the writer's room gets a copy of them: jsprojects.WORK_DEPS).
DEPS_PATTERNS = ("**/node_modules/**",)
# ``.ap2-task.md``: where ap2-agy puts a prompt too long for one argument; a run killed at its time limit leaves it
# behind (2026-12-09 review), and it is never part of a change.
_EXCLUDE = " ".join(
    f"':(glob,exclude){p}'"
    for p in (*CACHE_PATTERNS, *DEPS_PATTERNS, f"{FILES_DIR}/**", f"{MEMORY_DIR}/**", ".ap2-task.md")
)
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


def overlay_files(sandbox: Sandbox, files: Mapping[str, bytes], removed: Sequence[str] = ()) -> None:
    """Write ``files`` over ``repo/`` in the room (new contents) and remove ``removed``: a small change on top
    of a staged snapshot, so a second run in the same room does not stage and install everything again."""
    # Every path must stay inside repo/ once links in the staged tree are followed: a base tree with a linked
    # directory must not let the candidate's files be written, or removed, somewhere else.
    names = " ".join(shlex.quote(p) for p in [*files, *removed])
    if names:
        _sh(sandbox, (
            f'top="$(realpath {REPO_DIR})"; for p in {names}; do r="$(realpath -m "{REPO_DIR}/$p")";'
            ' case "$r" in "$top"/*) ;; *) echo "outside the repository: $p" >&2; exit 9;; esac; done'
        ))  # fmt: skip
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        for path, content in sorted(files.items()):
            info = tarfile.TarInfo(path)
            info.size, info.mode = len(content), 0o644
            archive.addfile(info, io.BytesIO(content))
    _sh(sandbox, f"tar -x -C {REPO_DIR} --no-same-owner -f -", stdin=data.getvalue())
    if removed:
        _sh(sandbox, f"cd {REPO_DIR} && rm -f -- " + " ".join(shlex.quote(p) for p in removed))


def stage_ticket_files(sandbox: Sandbox, files: Mapping[str, bytes]) -> None:
    """Put the ticket's attachments (images the gate saved) in ``repo/.ticket-files/``, where a read-only model can
    open them (its working directory is ``repo/``). Never part of a patch: git ignores the folder in the room and
    the patch collection leaves it out even when it was added by force. File names are the gate's own (a hash and
    an extension); anything else is refused."""
    if not files:
        return
    for name in files:
        if not re.fullmatch(r"[0-9a-f]{16}\.(png|jpg|gif|webp)", name):
            raise IsolationError(f"not a ticket file name: {name!r}")
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        for name, content in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(content), 0o644
            archive.addfile(info, io.BytesIO(content))
    target = f"{REPO_DIR}/{FILES_DIR}"
    ignore = f"{REPO_DIR}/.git/info"
    _sh(sandbox, f"mkdir -p {target} && tar -x -C {target} --no-same-owner -f -"
                 f' && {{ [ ! -d {ignore} ] || echo "/{FILES_DIR}/" >> {ignore}/exclude; }}', stdin=data.getvalue())


_MEMORY_FILE = re.compile(r"(?:index|[a-z0-9]+(?:-[a-z0-9]+)*)\.md")


def stage_memory_files(sandbox: Sandbox, files: Mapping[str, bytes]) -> None:
    """Put consolidated repository memory notes in ``repo/.autopilot-memory/`` as read-only files.

    Never part of a patch: git ignores the folder inside the room, ``collect_patch`` excludes it, and the patch
    gate protects the path as defense in depth. Only ``index.md`` and kebab-case ``<topic>.md`` names are accepted.
    """
    if not files:
        return
    for name in files:
        if len(name) > 48 or not _MEMORY_FILE.fullmatch(name):
            raise IsolationError(f"not a memory file name: {name!r}")
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        for name, content in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(content), 0o444
            archive.addfile(info, io.BytesIO(content))
    target = f"{REPO_DIR}/{MEMORY_DIR}"
    ignore = f"{REPO_DIR}/.git/info"
    _sh(
        sandbox,
        f"mkdir -p {target} && tar -x -C {target} --no-same-owner -f -"
        f' && {{ [ ! -d {ignore} ] || echo "/{MEMORY_DIR}/" >> {ignore}/exclude; }}',
        stdin=data.getvalue(),
    )


def stage_workspace(sandbox: Sandbox, snapshot: bytes, *, base_patch: bytes = b"") -> str:
    """Unpack a snapshot, commit and tag it ``autopilot-base``, optionally apply ``base_patch`` on top as the
    rework round's starting commit, and return the starting commit's id.

    The caller keeps the id and passes it to ``collect_patch``, while the writer inside the room can always
    compare against or restore files from ``autopilot-base``.
    """
    _sh(sandbox, _UNPACK, stdin=snapshot)
    baseline = _sh(sandbox, _BASELINE).decode("ascii", "replace").strip()
    if base_patch:
        baseline = _sh(sandbox, _APPLY_BASE_PATCH, stdin=base_patch).decode("ascii", "replace").strip()
    if not _COMMIT_ID.match(baseline):
        raise IsolationError("the room did not report a baseline commit")
    return baseline


def apply_seed(sandbox: Sandbox, patch: bytes) -> bool:
    """Put an earlier, unfinished run's edits (patch text) into the working tree after ``stage_workspace``,
    so a new writer run goes on from them. Applied on top of the baseline commit, they stay part of the
    change collected later. ``False``: they did not apply (the run then starts from the plain snapshot)."""
    outcome = sandbox.run(
        ["sh", "-c", f"cd {REPO_DIR} && git apply --whitespace=nowarn --binary -"], timeout_seconds=_STAGE_SECONDS,
        stdin=patch,
    )  # fmt: skip
    return outcome.exit_code == 0


def collect_patch(sandbox: Sandbox, baseline: str) -> bytes:
    """Everything that differs from the baseline, as patch text. Untrusted: goes to the patch gate."""
    if not _COMMIT_ID.match(baseline):
        raise IsolationError("bad baseline id")
    outcome = sandbox.run(["sh", "-c", _PATCH, "sh", baseline], timeout_seconds=_STAGE_SECONDS)
    if outcome.exit_code != 0:
        raise IsolationError(f"could not collect the patch ({outcome.exit_code}): {outcome.stderr[-300:]!r}")
    return outcome.stdout


def precheck_login(rooms: object, role: Role, agent: object, budget: Budget) -> None:
    """Ask, before a room is opened and staged, whether the agent's login will be there. The launcher still
    decides when the room is asked for the login (it may change in between); this only spares the staging of a
    room that would be turned away. Backends or agents that cannot say are not asked. Raises ``LoginUnavailable``."""
    need = getattr(agent, "login_need", None)
    check = getattr(rooms, "check_login", None)
    wanted = need(budget) if need is not None else None
    if check is not None and wanted is not None:
        check(role, wanted[0], min_valid_seconds=wanted[1])


class QueuedRooms:
    """Rooms of an exclusive role (the launcher refuses a second one) are taken in turn by the gate's
    processes, waiting up to ``wait_seconds`` instead of being refused at once; others pass straight on.
    The launcher stays the authority: this only spares a worker the long wait after a refusal."""

    def __init__(
        self, inner: IsolationBackend, lock_of: Callable[[Role], Path], roles: Collection[Role], wait_seconds: float,
        poll: float = 1.0,
    ) -> None:  # fmt: skip
        self.inner, self.name = inner, inner.name
        self._lock_of, self._roles, self._wait, self._poll = lock_of, frozenset(roles), wait_seconds, poll

    def _turns(self, role: Role) -> list[Path]:
        """One turn per room the backend allows at once (``capacity``, when it has lanes); the first keeps the
        old lock name, so a gate updated while an old worker holds it still waits for that worker."""
        capacity = getattr(self.inner, "capacity", None)
        lanes = max(1, int(capacity(role))) if capacity is not None else 1
        first = self._lock_of(role)
        return [first] + [first.with_name(f"{first.name}-{i}") for i in range(1, lanes)]

    def _take(self, role: Role) -> contextlib.AbstractContextManager[None]:
        turns, deadline = self._turns(role), time.monotonic() + self._wait
        while True:
            for path in turns:
                turn = locks.held(path, wait=0)
                try:
                    turn.__enter__()
                    return turn
                except locks.Busy:
                    continue
            if time.monotonic() >= deadline:
                raise SandboxBusy(f"{role.value}: still taken after {self._wait:.0f}s")
            time.sleep(self._poll)

    def open(self, role: Role) -> Sandbox:
        if role not in self._roles:
            return self.inner.open(role)
        turn = self._take(role)
        try:
            return _InTurn(self.inner.open(role), turn)
        except BaseException:
            turn.__exit__(None, None, None)
            raise

    def __getattr__(self, name: str) -> Any:  # stale_runs, adopt: the plugin's own extras
        return getattr(self.inner, name)


class _InTurn:
    def __init__(self, sandbox: Sandbox, turn: contextlib.AbstractContextManager[None]) -> None:
        self._sandbox, self._turn = sandbox, turn

    def run(
        self, argv: Sequence[str], *, timeout_seconds: int, env: Mapping[str, str] | None = None, stdin: bytes = b""
    ) -> RunOutcome:
        return self._sandbox.run(argv, timeout_seconds=timeout_seconds, env=env, stdin=stdin)

    def login(self, name: str, *, min_valid_seconds: int) -> None:
        self._sandbox.login(name, min_valid_seconds=min_valid_seconds)

    def keep(self, key: str) -> None:
        keep = getattr(self._sandbox, "keep", None)
        if keep is None:
            raise IsolationError("this backend keeps no dependency cache")
        keep(key)

    def close(self) -> None:
        try:
            self._sandbox.close()
        finally:
            self._turn.__exit__(None, None, None)
