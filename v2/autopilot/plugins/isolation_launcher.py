"""Isolation backend that talks to the root-side launcher (``install/launch.py``).

The gate's only elevated right is running that launcher. ``command`` is how to
invoke it, for example ``("sudo", "-n", "/usr/local/libexec/autopilot-launch")``;
it comes from host configuration.
"""

from __future__ import annotations

import contextlib
import re
import subprocess
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import IO

from autopilot.kernel.interfaces import IsolationError, LoginUnavailable, Role, RunOutcome, SandboxBusy

# Exit statuses of the launcher itself (see install/launch.py). A command that exits with
# one of these on its own is read the same way, which only ever errs towards "not passed".
_EX_USAGE, _EX_SOFTWARE, _EX_TEMPFAIL, _EX_TIMEOUT = 64, 70, 75, 124
_RUN_ID = re.compile(r"^[0-9a-f]{16}$")
# Slack for the launcher to enforce the timeout itself before the gate gives up on it.
_GRACE_SECONDS = 30

_ROLE_NAMES: Mapping[Role, str] = {
    Role.WORK: "work",
    Role.EXEC: "exec",
    Role.REVIEW: "review",
    Role.VERIFY_DEV: "verify-dev",
    Role.VERIFY_PROD: "verify-prod",
    Role.CUSTODIAN: "custodian",
}


@dataclass
class LauncherSandbox:
    command: tuple[str, ...]
    role_name: str
    run_id: str
    max_output_bytes: int
    closed: bool = False

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout_seconds: int,
        env: Mapping[str, str] | None = None,
        stdin: bytes = b"",
    ) -> RunOutcome:
        """``env`` values are not secret (visible on the host); pass secrets through ``stdin``."""
        if self.closed:
            raise IsolationError("sandbox is closed")
        if not argv:
            raise IsolationError("empty command")
        call = [*self.command, "run", self.role_name, self.run_id, "--timeout", str(timeout_seconds)]
        for name, value in (env or {}).items():
            call += ["--env", f"{name}={value}"]
        call += ["--", *argv]
        # Always pipes, never the gate's own terminal or files.
        proc = subprocess.Popen(call, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        stop = _StopOnce(proc)
        out = _Collector(proc.stdout, self.max_output_bytes, stop)
        err = _Collector(proc.stderr, self.max_output_bytes, stop)
        feeder = threading.Thread(target=_feed, args=(proc.stdin, stdin), daemon=True)
        for thread in (out, err, feeder):
            thread.start()
        try:
            code = proc.wait(timeout=timeout_seconds + _GRACE_SECONDS)
        except subprocess.TimeoutExpired as error:
            stop()
            raise IsolationError("the launcher did not return in time") from error
        except BaseException:
            stop()
            with contextlib.suppress(IsolationError):
                self.close()
            raise
        finally:
            if stop.requested:
                # Give the launcher time to kill the run; ``close`` verifies nothing is left.
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=_GRACE_SECONDS)
            for thread in (out, err):
                thread.join(timeout=_GRACE_SECONDS)
        if out.overflowed or err.overflowed:
            # An untrusted run must not be able to exhaust the gate's memory.
            raise IsolationError(f"run produced more than {self.max_output_bytes} bytes of output")
        if code in (_EX_USAGE, _EX_SOFTWARE):
            raise IsolationError(_tail(err.data()))
        return RunOutcome(exit_code=code, timed_out=code == _EX_TIMEOUT, stdout=out.data(), stderr=err.data())

    def login(self, name: str, *, min_valid_seconds: int) -> None:
        if self.closed:
            raise IsolationError("sandbox is closed")
        call = [*self.command, "login", self.role_name, self.run_id, name, "--min-valid", str(min_valid_seconds)]
        done = subprocess.run(call, capture_output=True, check=False, stdin=subprocess.DEVNULL)
        if done.returncode == _EX_TEMPFAIL:
            raise LoginUnavailable(_tail(done.stderr) or name)
        if done.returncode == _EX_USAGE:
            # Not configured, or not meant for this role: no amount of retrying inside this run helps.
            raise LoginUnavailable(_tail(done.stderr) or f"login {name!r} is not available to {self.role_name}")
        if done.returncode != 0:
            raise IsolationError(f"could not hand over login {name!r}: {_tail(done.stderr)}")

    def keep(self, key: str) -> None:
        """Hand ``$HOME/.gate-deps/<key>`` to the host's read-only dependency cache (only after a run that
        installed reviewed code and nothing else)."""
        if self.closed:
            raise IsolationError("sandbox is closed")
        done = subprocess.run([*self.command, "keep", self.role_name, self.run_id, key], capture_output=True,
                              check=False, stdin=subprocess.DEVNULL)  # fmt: skip
        if done.returncode != 0:
            raise IsolationError(f"could not keep dependencies: {_tail(done.stderr)}")

    def close(self) -> None:
        if self.closed:
            return
        done = subprocess.run([*self.command, "destroy", self.role_name, self.run_id], capture_output=True, check=False)
        if done.returncode != 0:
            raise IsolationError(f"could not destroy run {self.run_id}: {_tail(done.stderr)}")
        self.closed = True


class _StopOnce:
    """Asks the launcher to stop, exactly once however many parties want it."""

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self._proc = proc
        self._lock = threading.Lock()
        self.requested = False

    def __call__(self) -> None:
        with self._lock:
            if not self.requested:
                self.requested = True
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    self._proc.terminate()


class _Collector(threading.Thread):
    """Reads a stream up to a limit; past it, stops the launcher (which kills the run)."""

    def __init__(self, stream: IO[bytes], limit: int, stop: _StopOnce) -> None:
        super().__init__(daemon=True)
        self._stream, self._limit, self._stop = stream, limit, stop
        self._chunks: list[bytes] = []
        self.overflowed = False

    def run(self) -> None:
        size = 0
        while chunk := self._stream.read(65536):
            size += len(chunk)
            if size > self._limit:
                self.overflowed = True
                self._stop()
                break
            self._chunks.append(chunk)
        self._stream.close()

    def data(self) -> bytes:
        return b"".join(self._chunks)


def _feed(stream: IO[bytes], data: bytes) -> None:
    with contextlib.suppress(BrokenPipeError, ValueError):
        stream.write(data)
    with contextlib.suppress(BrokenPipeError, ValueError):
        stream.close()


MAX_LANES = 8  # as install/launcher.sh allows


@dataclass
class LauncherIsolation:
    command: tuple[str, ...]
    name: str = "launcher"
    max_output_bytes: int = 64 * 1024 * 1024
    # Test rooms side by side: one launcher role (its own system user, exclusive) per lane, so two
    # candidates never share a user and cannot reach each other's runs. Each must exist in the launcher.
    # "auto": every lane the launcher has (exec, exec2, ... up to exec8), so more lanes installed with
    # EXEC_LANES=N need no change here.
    exec_lanes: tuple[str, ...] | str = ("exec",)

    def __post_init__(self) -> None:
        if self.exec_lanes == "auto":
            self.exec_lanes = ("exec", *(f"exec{n}" for n in range(2, MAX_LANES + 1) if self._knows(f"exec{n}")))
        elif isinstance(self.exec_lanes, str):
            raise IsolationError('exec_lanes: a list of launcher roles, or "auto"')
        self.exec_lanes = tuple(self.exec_lanes)
        if not self.exec_lanes or self.exec_lanes[0] != "exec" or len(set(self.exec_lanes)) != len(self.exec_lanes):
            raise IsolationError("exec_lanes: distinct launcher roles, the first one exec")
        for lane in self.exec_lanes[1:]:
            self._list(lane)  # a lane the launcher does not know fails here, at start, not under load

    def _names(self, role: Role) -> tuple[str, ...]:
        lanes = self.exec_lanes
        assert isinstance(lanes, tuple)  # resolved at start
        return lanes if role is Role.EXEC else (_ROLE_NAMES[role],)

    def capacity(self, role: Role) -> int:
        """Rooms of ``role`` that may exist at once (the exclusive test role: one per lane)."""
        return len(self._names(role))

    def _knows(self, role_name: str) -> bool:
        """Whether the launcher has this role. Only its own "not allowed" answer means no: any other failure
        stops the start, so a passing fault never quietly leaves a lane out."""
        done = subprocess.run([*self.command, "list", role_name], capture_output=True, check=False)
        if done.returncode == 0:
            return True
        if done.returncode == 64 and b"role not allowed" in done.stderr:
            return False
        raise IsolationError(f"could not ask the launcher for {role_name}: {_tail(done.stderr)}")

    def _list(self, role_name: str) -> list[str]:
        done = subprocess.run([*self.command, "list", role_name], capture_output=True, check=False)
        if done.returncode != 0:
            raise IsolationError(f"could not list runs: {_tail(done.stderr)}")
        return [line for line in done.stdout.decode("ascii", "replace").split() if _RUN_ID.match(line)]

    def stale_runs(self, role: Role) -> list[str]:
        """Run ids that exist for the role (every lane); after a restart the gate destroys those it does not know."""
        return [run_id for name in self._names(role) for run_id in self._list(name)]

    def adopt(self, role: Role, run_id: str) -> LauncherSandbox:
        """A handle on an existing run, to destroy it."""
        if not _RUN_ID.match(run_id):
            raise IsolationError("bad run id")
        names = self._names(role)
        owner = next((name for name in names if len(names) == 1 or run_id in self._list(name)), names[0])
        return LauncherSandbox(self.command, owner, run_id, self.max_output_bytes)

    def check_login(self, role: Role, name: str, *, min_valid_seconds: int) -> None:
        """Ask whether ``login`` would succeed, before any room exists (read-only on the host: nothing is placed).
        Raises ``LoginUnavailable`` exactly when :meth:`LauncherSandbox.login` would."""
        call = [*self.command, "login-check", _ROLE_NAMES[role], name, "--min-valid", str(min_valid_seconds)]
        done = subprocess.run(call, capture_output=True, check=False, stdin=subprocess.DEVNULL)
        if done.returncode in (_EX_TEMPFAIL, _EX_USAGE):
            raise LoginUnavailable(_tail(done.stderr) or name)
        if done.returncode != 0:
            raise IsolationError(f"could not check login {name!r}: {_tail(done.stderr)}")

    def open(self, role: Role) -> LauncherSandbox:
        for role_name in self._names(role):
            done = subprocess.run([*self.command, "create", role_name], capture_output=True, check=False)
            if done.returncode == _EX_TEMPFAIL:
                continue  # this lane is taken: the next one
            run_id = done.stdout.decode("ascii", "replace").strip()
            if done.returncode != 0 or not _RUN_ID.match(run_id):
                raise IsolationError(f"could not create a run for {role_name}: {_tail(done.stderr)}")
            return LauncherSandbox(self.command, role_name, run_id, self.max_output_bytes)
        raise SandboxBusy(_ROLE_NAMES[role])


def _tail(data: bytes) -> str:
    return data.decode("utf-8", "replace").strip()[-500:]
