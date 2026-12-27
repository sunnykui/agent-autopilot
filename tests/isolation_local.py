"""Isolation backend WITHOUT isolation: runs commands as the current user in a temporary directory.

For tests and for trying the system out on a laptop. It gives none of the
guarantees of SPEC §4.1 — the command can read everything the caller can — so
it must never be used with real credentials around.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from autopilot.kernel.interfaces import IsolationError, LoginUnavailable, Role, RunOutcome, SandboxBusy

_EX_TIMEOUT = 124


@dataclass
class LocalSandbox:
    role: Role
    home: Path
    on_close: list[Role]
    logins: Mapping[str, tuple[str, bytes]] = field(default_factory=dict)
    closed: bool = False

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout_seconds: int,
        env: Mapping[str, str] | None = None,
        stdin: bytes = b"",
    ) -> RunOutcome:
        if self.closed:
            raise IsolationError("sandbox is closed")
        full_env = {"HOME": str(self.home), "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8"}
        full_env.update(env or {})
        try:
            done = subprocess.run(
                list(argv),
                cwd=self.home,
                env=full_env,
                input=stdin,
                capture_output=True,
                timeout=timeout_seconds,
                check=False,
                start_new_session=True,
            )
        except subprocess.TimeoutExpired as expired:
            return RunOutcome(_EX_TIMEOUT, True, expired.stdout or b"", expired.stderr or b"")
        except OSError as error:
            raise IsolationError(str(error)) from error
        return RunOutcome(done.returncode, False, done.stdout, done.stderr)

    def login(self, name: str, *, min_valid_seconds: int) -> None:
        if name not in self.logins:
            raise LoginUnavailable(name)
        relative, content = self.logins[name]
        target = self.home / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)

    def close(self) -> None:
        if not self.closed:
            shutil.rmtree(self.home, ignore_errors=True)
            if self.role in self.on_close:
                self.on_close.remove(self.role)
            self.closed = True


@dataclass
class LocalIsolation:
    name: str = "local-unsafe"
    exclusive: frozenset[Role] = frozenset({Role.EXEC})
    logins: Mapping[str, tuple[str, bytes]] = field(default_factory=dict)  # name -> (path in the home, content)
    _busy: list[Role] = field(default_factory=list)

    def open(self, role: Role) -> LocalSandbox:
        if role in self.exclusive:
            if role in self._busy:
                raise SandboxBusy(role.value)
            self._busy.append(role)
        return LocalSandbox(role, Path(tempfile.mkdtemp(prefix=f"run-{role.value}-")), self._busy, self.logins)
