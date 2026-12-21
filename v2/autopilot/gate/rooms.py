"""Moving a change between the gate and the rooms — as streams, never by reading their files."""

from __future__ import annotations

import contextlib
import io
import json
import re
import tarfile
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from pathlib import Path
from typing import Any

from autopilot.kernel import locks
from autopilot.kernel.interfaces import Budget, IsolationBackend, IsolationError, Role, RunOutcome, Sandbox, SandboxBusy

REPO_DIR = "repo"
FILES_DIR = ".ticket-files"
MEMORY_DIR = ".autopilot-memory"
_STAGE_SECONDS = 300

_PY_UNTAR = (
    "import os, sys, tarfile; dest = sys.argv[1]; excl = sys.argv[2] if len(sys.argv) > 2 else ''; "
    "os.makedirs(dest, exist_ok=True); "
    "tf = tarfile.open(fileobj=sys.stdin.buffer, mode='r|'); "
    "tf.extractall(dest, filter='fully_trusted'); tf.close(); "
    "ig = os.path.join('repo', '.git', 'info'); "
    "excl and os.path.isdir(ig) and open(os.path.join(ig, 'exclude'), 'a', encoding='utf-8').write(f'/{excl}/\\n')"
)
_PY_OVERLAY = (
    "import io, json, os, sys, tarfile; "
    "meta = json.loads(sys.argv[1]); top = os.path.realpath(meta['repo']); "
    "all_paths = [*meta['files'], *meta['removed']]; "
    "check = lambda p: os.path.realpath(os.path.join(top, p)); "
    "bad = [p for p in all_paths if not p or os.path.isabs(p) "
    "or not check(p).startswith(top + os.sep)]; "
    "bad and (sys.stderr.write(f'outside the repository: {bad[0]}\\n'), sys.exit(9)); "
    "raw = sys.stdin.buffer.read(); "
    "raw and tarfile.open(fileobj=io.BytesIO(raw), mode='r:').extractall(top, filter='data'); "
    "[os.path.lexists(os.path.join(top, p)) and not os.path.isdir(os.path.join(top, p)) "
    "and os.unlink(os.path.join(top, p)) for p in meta['removed']]"
)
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
CACHE_PATTERNS = ("**/__pycache__/**", "**/*.py[cod]", "**/.pytest_cache/**", "**/.mypy_cache/**", "**/.ruff_cache/**")
DEPS_PATTERNS = ("**/node_modules/**",)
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


def _py(sandbox: Sandbox, code: str, *args: str, stdin: bytes = b"") -> bytes:
    outcome = sandbox.run(["python3", "-I", "-c", code, *args], timeout_seconds=_STAGE_SECONDS, stdin=stdin)
    if outcome.exit_code != 0:
        raise IsolationError(f"room command failed ({outcome.exit_code}): {outcome.stderr[-300:]!r}")
    return outcome.stdout


def stage_snapshot(sandbox: Sandbox, snapshot: bytes) -> None:
    """Unpack a snapshot into ``repo/`` inside the room (for judging rooms: no git state)."""
    _py(sandbox, _PY_UNTAR, REPO_DIR, stdin=snapshot)


def overlay_files(sandbox: Sandbox, files: Mapping[str, bytes], removed: Sequence[str] = ()) -> None:
    """Write ``files`` over ``repo/`` in the room (new contents) and remove ``removed``: a small change..."""
    if not files and not removed:
        return
    tar_bytes = b""
    if files:
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w") as archive:
            for path, content in sorted(files.items()):
                info = tarfile.TarInfo(path)
                info.size, info.mode = len(content), 0o644
                archive.addfile(info, io.BytesIO(content))
        tar_bytes = data.getvalue()
    meta = json.dumps({"repo": REPO_DIR, "files": sorted(files), "removed": list(removed)})
    _py(sandbox, _PY_OVERLAY, meta, stdin=tar_bytes)


def stage_ticket_files(sandbox: Sandbox, files: Mapping[str, bytes]) -> None:
    """Put the ticket's attachments (images the gate saved) in ``repo/.ticket-files/``, where a read-on..."""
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
    _py(sandbox, _PY_UNTAR, f"{REPO_DIR}/{FILES_DIR}", FILES_DIR, stdin=data.getvalue())


_MEMORY_FILE = re.compile(r"(?:index|[a-z0-9]+(?:-[a-z0-9]+)*)\.md")


def stage_memory_files(sandbox: Sandbox, files: Mapping[str, bytes]) -> None:
    """Put consolidated repository memory notes in ``repo/.autopilot-memory/`` as read-only files."""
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
    _py(sandbox, _PY_UNTAR, f"{REPO_DIR}/{MEMORY_DIR}", MEMORY_DIR, stdin=data.getvalue())


def stage_workspace(sandbox: Sandbox, snapshot: bytes, *, base_patch: bytes = b"") -> str:
    """Unpack a snapshot, commit and tag it ``autopilot-base``, optionally apply ``base_patch`` on top..."""
    _py(sandbox, _PY_UNTAR, REPO_DIR, stdin=snapshot)
    baseline = _sh(sandbox, _BASELINE).decode("ascii", "replace").strip()
    if base_patch:
        baseline = _sh(sandbox, _APPLY_BASE_PATCH, stdin=base_patch).decode("ascii", "replace").strip()
    if not _COMMIT_ID.match(baseline):
        raise IsolationError("the room did not report a baseline commit")
    return baseline


def apply_seed(sandbox: Sandbox, patch: bytes) -> bool:
    """Put an earlier, unfinished run's edits (patch text) into the working tree after ``stage_workspac..."""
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
    """Ask, before a room is opened and staged, whether the agent's login will be there."""
    need = getattr(agent, "login_need", None)
    check = getattr(rooms, "check_login", None)
    wanted = need(budget) if need is not None else None
    if check is not None and wanted is not None:
        check(role, wanted[0], min_valid_seconds=wanted[1])


class QueuedRooms:
    """Rooms of an exclusive role (the launcher refuses a second one) are taken in turn by the gate's p..."""

    def __init__(
        self, inner: IsolationBackend, lock_of: Callable[[Role], Path], roles: Collection[Role], wait_seconds: float,
        poll: float = 1.0,
    ) -> None:  # fmt: skip
        self.inner, self.name = inner, inner.name
        self._lock_of, self._roles, self._wait, self._poll = lock_of, frozenset(roles), wait_seconds, poll

    def _turns(self, role: Role) -> list[Path]:
        """One turn per room the backend allows at once (``capacity``, when it has lanes); the first keeps..."""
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
