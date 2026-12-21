"""The gate's side of the owner's allow-listed commands (install/owner_run.py runs them as the owner)."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from autopilot.kernel.interfaces import OwnerRunError, RunState


@dataclass
class OwnerRunner:
    command: Sequence[str] = ("sudo", "-n", "/usr/local/libexec/autopilot-owner-run")

    def _call(self, *args: str) -> dict[str, Any]:
        if any("\x00" in str(a) for a in (*self.command, *args)):
            raise OwnerRunError("NUL byte not permitted in owner command arguments")
        try:
            done = subprocess.run([*self.command, *args], capture_output=True, text=True, timeout=90, check=False)
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            raise OwnerRunError(f"helper not reachable: {error}") from error
        if done.returncode != 0:
            raise OwnerRunError((done.stderr or done.stdout).strip()[-300:] or f"exit {done.returncode}")
        try:
            out = json.loads(done.stdout)
        except ValueError as error:
            raise OwnerRunError(f"unreadable answer: {done.stdout[-200:]!r}") from error
        if not isinstance(out, dict):
            raise OwnerRunError("unreadable answer")
        return out

    def start(self, name: str, run_id: str, env: Mapping[str, str] | None = None) -> None:
        self._call("start", name, run_id, *(f"{k}={v}" for k, v in (env or {}).items()))

    def status(self, name: str, run_id: str) -> RunState:
        out = self._call("status", name, run_id)
        files = out.get("files") if isinstance(out.get("files"), dict) else {}
        exit_code = out.get("exit")
        return RunState(str(out.get("state", "lost")), exit_code if isinstance(exit_code, int) else None,
                        str(out.get("tail", "")), {str(k): str(v) for k, v in (files or {}).items()})  # fmt: skip

    def stop(self, name: str, run_id: str) -> None:
        self._call("stop", name, run_id)
