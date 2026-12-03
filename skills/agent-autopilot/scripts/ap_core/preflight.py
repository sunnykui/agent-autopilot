"""Zero-token preflight: make sure the environment can finish a unit BEFORE one is claimed.

Why: a unit that starts on a broken host (no GitHub login, a referee family without credentials, a stale checkout, a polluted
acceptance account) burns a whole writer/verify cycle, ends "without a result", counts against the autonomy brake and finally parks
for the owner with a cause nobody wrote down. That made the owner the missing "environment doctor". The preflight runs the cheap
checks first, repairs what has a known repair (bounded), and otherwise turns the situation into an ORDINARY WAIT (`hold_reason`, like
the host-capacity gate), never into a needs-human block.

Project hook (WORKFLOW `extra.preflight`): a list of `{ "name", "check_cmd", "fix_cmd"?, "timeout_sec"? }`. `check_cmd` exits 0 when
the resource is fine. If it does not and `fix_cmd` exists it runs (at most `MAX_FIX_ATTEMPTS` per hour per check) and the check is
re-run. Built-in: `gh_auth` (switch off with `extra.preflight_gh_auth: false`).
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from .sandbox import AGY_TOKEN_LOCATIONS

MAX_FIX_ATTEMPTS = 3
FIX_WINDOW_SEC = 3600
PASS_TTL_SEC = 120
DEFAULT_TIMEOUT_SEC = 30
STATE_NAME = "preflight.json"

Runner = Callable[[str, int], int]


def _shell(cmd: str, timeout: int) -> int:
    try:
        p = subprocess.run(
            ["/bin/bash", "-lc", cmd], stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=False
        )
        return p.returncode
    except (subprocess.SubprocessError, OSError):
        return 124


# ---- referee credentials: which model families can actually answer on this host ----
def _regular_file(path: Path) -> bool:
    try:
        return path.is_file() and not path.is_symlink()
    except OSError:
        return False


def referee_family_available(family: str, home: Path | None = None, env: Mapping[str, str] | None = None) -> bool:
    """True when the host holds a credential for `family` (zero-token file check; the sandbox reads the same files)."""
    home = home or Path.home()
    env = os.environ if env is None else env
    if family == "agy":
        # Same two locations the sandbox reader accepts (agy 1.5.x writes the first, older builds the second).
        return any(_regular_file(home.joinpath(*parts, name)) for parts, name in AGY_TOKEN_LOCATIONS)
    if family == "codex":
        return _regular_file(home / ".codex" / "auth.json") or bool(env.get("OPENAI_API_KEY"))
    if family == "claude":
        return (
            _regular_file(home / ".claude" / ".credentials.json")
            or bool(env.get("ANTHROPIC_API_KEY"))
            or bool(env.get("CLAUDE_CODE_OAUTH_TOKEN"))
        )
    return True  # unknown families are not judged here


def unavailable_referee_families(
    families: tuple[str, ...] = ("claude", "codex", "agy"), home: Path | None = None, env: Mapping[str, str] | None = None
) -> frozenset[str]:
    return frozenset(f for f in families if not referee_family_available(f, home, env))


# ---- generic checks with bounded repair ----
@dataclass
class CheckResult:
    name: str
    ok: bool
    fixed: bool = False
    detail: str = ""


@dataclass
class PreflightVerdict:
    ok: bool
    hold_reason: str = ""
    results: list[CheckResult] = field(default_factory=list)


def _load_state(state_root: Path) -> dict[str, Any]:
    try:
        data = json.loads((state_root / STATE_NAME).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_state(state_root: Path, state: dict[str, Any]) -> None:
    tmp = state_root / f".{STATE_NAME}.{os.getpid()}.tmp"
    try:
        tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, state_root / STATE_NAME)
    except OSError:
        pass  # best effort: the preflight must never break dispatch


def _checks_from(extra: Mapping[str, Any]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    if extra.get("preflight_gh_auth", True) is not False:
        checks.append({"name": "gh_auth", "check_cmd": "gh auth status >/dev/null 2>&1", "timeout_sec": 15})
    raw = extra.get("preflight") or []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and str(item.get("name") or "").strip() and str(item.get("check_cmd") or "").strip():
                checks.append(item)
    return checks


def run_preflight(
    extra: Mapping[str, Any],
    *,
    project_id: str,
    state_root: Path,
    now: float | None = None,
    runner: Runner = _shell,
) -> PreflightVerdict:
    now = time.time() if now is None else now
    checks = _checks_from(extra)
    if not checks:
        return PreflightVerdict(ok=True)
    state = _load_state(state_root)
    proj = state.setdefault(project_id, {})
    if proj.get("all_ok_ts") and now - float(proj["all_ok_ts"]) < PASS_TTL_SEC and proj.get("sig") == [c["name"] for c in checks]:
        return PreflightVerdict(ok=True)
    results: list[CheckResult] = []
    hold = ""
    for chk in checks:
        name = str(chk["name"])
        timeout = int(chk.get("timeout_sec") or DEFAULT_TIMEOUT_SEC)
        ok = runner(str(chk["check_cmd"]), timeout) == 0
        fixed = False
        fix_cmd = str(chk.get("fix_cmd") or "").strip()
        if not ok and fix_cmd:
            tries = [t for t in (proj.get("fix_attempts", {}).get(name) or []) if now - float(t) < FIX_WINDOW_SEC]
            if len(tries) < MAX_FIX_ATTEMPTS:
                tries.append(now)
                proj.setdefault("fix_attempts", {})[name] = tries
                runner(fix_cmd, int(chk.get("fix_timeout_sec") or max(timeout, 120)))
                ok = runner(str(chk["check_cmd"]), timeout) == 0
                fixed = ok
            else:
                proj.setdefault("fix_attempts", {})[name] = tries
        results.append(CheckResult(name=name, ok=ok, fixed=fixed, detail="" if ok else "check failed"))
        if not ok and not hold:
            hold = f"waiting_resource:{name}"
    if hold:
        proj.pop("all_ok_ts", None)
    else:
        proj["all_ok_ts"] = now
        proj["sig"] = [c["name"] for c in checks]
    _save_state(state_root, state)
    return PreflightVerdict(ok=not hold, hold_reason=hold, results=results)
