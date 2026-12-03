"""Zero-token preflight: make sure the environment can finish a unit BEFORE one is claimed.

Why: a unit that starts on a broken host (no GitHub login, a referee family whose login expired, a stale checkout, a polluted
acceptance account) burns a whole writer/verify cycle, ends "without a result", counts against the autonomy brake and finally parks
for the owner with a cause nobody wrote down. That made the owner the missing "environment doctor". The preflight runs the cheap
checks first, repairs what has a known repair (bounded), and otherwise turns the situation into an ORDINARY WAIT (`hold_reason`, like
the host-capacity gate), never into a needs-human block. A hold is recorded (reason, since, last output) so it is visible, not silent.

Project hook (WORKFLOW `extra.preflight`, owner-written only): a list of `{ "name", "check_cmd", "fix_cmd"?, "timeout_sec"? }`.
`check_cmd` exits 0 when the resource is fine. If it does not and `fix_cmd` exists it runs (at most `MAX_FIX_ATTEMPTS` per hour per
check; the attempt is recorded BEFORE it runs) and the check is re-run. Built-ins: `gh_auth` (skipped when the project authenticates
with its own token; off with `extra.preflight_gh_auth: false`) and one `referee_<family>` check per base referee family: the host login
must be USABLE BY THE SANDBOX (same readers as the sandbox, with remaining lifetime), and if it is not the host refreshes it.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from .sandbox import AGY_TOKEN_LOCATIONS, family_credentials_usable  # noqa: F401  (AGY_TOKEN_LOCATIONS re-exported for tests)

MAX_FIX_ATTEMPTS = 3
FIX_WINDOW_SEC = 3600
PASS_TTL_SEC = 120
DEFAULT_TIMEOUT_SEC = 30
MAX_TIMEOUT_SEC = 300
REFEREE_MIN_VALID_SEC = 900  # a review turn can run for many minutes: do not start one on a login that is about to expire
STATE_NAME = "preflight.json"

Runner = Callable[[str, int], tuple[int, str]]


def _int(raw: Any, default: int, lo: int = 1, hi: int = MAX_TIMEOUT_SEC) -> int:
    """Owner-written config must never crash the dispatcher: coerce or fall back."""
    try:
        val = int(raw)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, val))


def _shell(cmd: str, timeout: int) -> tuple[int, str]:
    """Run `cmd` in its own process group and kill the WHOLE group on timeout (no orphaned grandchildren)."""
    try:
        proc = subprocess.Popen(
            ["/bin/bash", "-lc", cmd], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except OSError as exc:
        return 127, str(exc)[:200]
    try:
        out, _ = proc.communicate(timeout=timeout)
        return proc.returncode, out.decode("utf-8", "replace")[-300:]
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
        try:
            proc.communicate(timeout=5)
        except (subprocess.SubprocessError, OSError):
            pass
        return 124, "timed out"


# ---- referee credentials: can the SANDBOX actually use this family's login right now? ----
def referee_family_available(
    family: str, home: Path | None = None, env: Mapping[str, str] | None = None, *, min_valid_sec: int = 0
) -> bool:
    """True when the sandbox would accept a working login for `family` (it ignores env vars, and it refuses an expired token).
    `env` is accepted for backwards compatibility and deliberately ignored: the sandbox never passes env credentials."""
    return family_credentials_usable(family, home, min_valid_sec=min_valid_sec)[0]


def _find_agy_binary(home: Path | None = None) -> str:
    base = (home or Path.home()) / ".orca" / "agent-runtimes" / "agy"
    try:
        cands = sorted((p for p in base.glob("*/agy") if p.is_file() and os.access(p, os.X_OK)), key=lambda p: p.parent.name)
    except OSError:
        return ""
    return str(cands[-1]) if cands else ""


def refresh_cmd_for_family(family: str, home: Path | None = None) -> str:
    """Host-side command that makes the family's CLI rewrite a fresh login file (the sandbox has no refresh token, so the host must)."""
    if family == "agy":
        agy = _find_agy_binary(home)
        return f"'{agy}' --print 'Reply with exactly the word OK' --print-timeout 60s --output-format text" if agy else ""
    # claude/codex: a one-word prompt through the host CLI makes it refresh its own login file when it has expired (a few tokens).
    exe = shutil.which("claude" if family == "claude" else "codex") if family in ("claude", "codex") else None
    if not exe:
        return ""
    if family == "claude":
        return f"'{exe}' -p 'Reply with exactly the word OK' </dev/null"
    return f"'{exe}' exec 'Reply with exactly the word OK' </dev/null"


def unavailable_referee_families(
    families: tuple[str, ...] = ("claude", "codex", "agy"),
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
    *,
    min_valid_sec: int = REFEREE_MIN_VALID_SEC,
    state_root: Path | None = None,
    runner: Runner = _shell,
    now: float | None = None,
) -> frozenset[str]:
    """Families the sandbox cannot use right now. For an unusable family that has a host-side refresh command the refresh runs first
    (bounded: MAX_FIX_ATTEMPTS per hour per family, attempt recorded before it runs) and the family is re-judged."""
    now = time.time() if now is None else now
    bad: set[str] = set()
    for fam in families:
        if family_credentials_usable(fam, home, min_valid_sec=min_valid_sec)[0]:
            continue
        cmd = refresh_cmd_for_family(fam, home)
        if cmd and state_root is not None and _spend_fix_attempt(state_root, "_referees", f"referee_{fam}", now):
            runner(cmd, 120)
            if family_credentials_usable(fam, home, min_valid_sec=min_valid_sec)[0]:
                continue
        bad.add(fam)
    return frozenset(bad)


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


def _proj(state: dict[str, Any], project_id: str) -> dict[str, Any]:
    cur = state.get(project_id)
    if not isinstance(cur, dict):
        cur = {}
        state[project_id] = cur
    return cur


def _spend_fix_attempt(state_root: Path, project_id: str, name: str, now: float) -> bool:
    """Record a repair attempt BEFORE it runs (a tick killed mid-repair must still count). False when the hourly budget is used up."""
    state = _load_state(state_root)
    proj = _proj(state, project_id)
    attempts = proj.get("fix_attempts")
    attempts = attempts if isinstance(attempts, dict) else {}
    proj["fix_attempts"] = attempts
    raw = attempts.get(name)
    tries = [float(t) for t in (raw if isinstance(raw, list) else []) if isinstance(t, (int, float)) and now - float(t) < FIX_WINDOW_SEC]
    if len(tries) >= MAX_FIX_ATTEMPTS:
        attempts[name] = tries
        _save_state(state_root, state)
        return False
    tries.append(now)
    attempts[name] = tries
    _save_state(state_root, state)
    return True


def _checks_from(extra: Mapping[str, Any], *, skip_gh_auth: bool, referee_families: tuple[str, ...]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    if not skip_gh_auth and extra.get("preflight_gh_auth", True) is not False:
        checks.append({"name": "gh_auth", "check_cmd": "gh auth status >/dev/null 2>&1", "timeout_sec": 15})
    for fam in referee_families:
        checks.append({"name": f"referee_{fam}", "family": fam})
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
    skip_gh_auth: bool = False,
    referee_families: tuple[str, ...] = (),
    deadline: float | None = None,
    home: Path | None = None,
) -> PreflightVerdict:
    """Never raises: a broken config/state file turns into a recorded hold or is ignored, it cannot stop the dispatch tick."""
    now = time.time() if now is None else now
    try:
        return _run_preflight(extra, project_id, state_root, now, runner, skip_gh_auth, referee_families, deadline, home)
    except Exception as exc:  # noqa: BLE001 - the dispatcher must survive any preflight bug
        return PreflightVerdict(ok=False, hold_reason="waiting_resource:preflight_error", results=[
            CheckResult(name="preflight_error", ok=False, detail=f"{type(exc).__name__}: {str(exc)[:160]}")
        ])


def _run_preflight(extra, project_id, state_root, now, runner, skip_gh_auth, referee_families, deadline, home) -> PreflightVerdict:
    checks = _checks_from(extra or {}, skip_gh_auth=bool(skip_gh_auth), referee_families=tuple(referee_families or ()))
    if not checks:
        return PreflightVerdict(ok=True)
    sig = [str(c["name"]) + "|" + str(c.get("check_cmd") or c.get("family") or "") for c in checks]
    state = _load_state(state_root)
    proj = _proj(state, project_id)
    ok_ts = proj.get("all_ok_ts")
    if isinstance(ok_ts, (int, float)) and now - float(ok_ts) < PASS_TTL_SEC and proj.get("sig") == sig:
        return PreflightVerdict(ok=True)
    results: list[CheckResult] = []
    hold, last_out = "", ""
    for chk in checks:
        name = str(chk["name"])
        if deadline is not None and time.time() > deadline:
            results.append(CheckResult(name=name, ok=False, detail="tick preflight budget used up"))
            hold = hold or "waiting_resource:preflight_deferred"
            break
        timeout = _int(chk.get("timeout_sec"), DEFAULT_TIMEOUT_SEC)
        fam = str(chk.get("family") or "")
        if fam:  # in-process credential check, with a host-side refresh when the family has one
            usable = lambda f=fam: family_credentials_usable(f, home, min_valid_sec=REFEREE_MIN_VALID_SEC)  # noqa: E731
            ok, why = usable()
            fixed = False
            cmd = refresh_cmd_for_family(fam, home)
            if not ok and cmd and _spend_fix_attempt(state_root, project_id, name, now):
                runner(cmd, 120)
                ok, why = usable()
                fixed = ok
            results.append(CheckResult(name=name, ok=ok, fixed=fixed, detail="" if ok else why))
            if not ok:
                hold, last_out = hold or f"waiting_resource:{name}", last_out or why
            continue
        rc, out = runner(str(chk["check_cmd"]), timeout)
        ok, fixed = rc == 0, False
        fix_cmd = str(chk.get("fix_cmd") or "").strip()
        if not ok and fix_cmd and _spend_fix_attempt(state_root, project_id, name, now):
            runner(fix_cmd, _int(chk.get("fix_timeout_sec"), max(timeout, 120)))
            rc, out = runner(str(chk["check_cmd"]), timeout)
            ok = fixed = rc == 0
        results.append(CheckResult(name=name, ok=ok, fixed=fixed, detail="" if ok else (out.strip()[-200:] or "check failed")))
        if not ok:
            hold, last_out = hold or f"waiting_resource:{name}", last_out or out.strip()[-200:]
    state = _load_state(state_root)  # re-read: _spend_fix_attempt saved its attempts meanwhile
    proj = _proj(state, project_id)
    if hold:
        proj.pop("all_ok_ts", None)
        held = proj.get("hold") if isinstance(proj.get("hold"), dict) else {}
        proj["hold"] = {
            "reason": hold,
            "since": held.get("since") if held.get("reason") == hold and isinstance(held.get("since"), (int, float)) else now,
            "last_output": last_out[:200],
            "checked_at": now,
        }
    else:
        proj["all_ok_ts"] = now
        proj["sig"] = sig
        proj.pop("hold", None)
    _save_state(state_root, state)
    return PreflightVerdict(ok=not hold, hold_reason=hold, results=results)


def active_holds(state_root: Path, now: float | None = None) -> list[dict[str, Any]]:
    """Projects currently held by the preflight: [{project_id, reason, since, hours, last_output}], oldest first."""
    now = time.time() if now is None else now
    out: list[dict[str, Any]] = []
    for pid, proj in _load_state(state_root).items():
        hold = proj.get("hold") if isinstance(proj, dict) else None
        if isinstance(hold, dict) and isinstance(hold.get("since"), (int, float)):
            out.append({"project_id": pid, "reason": str(hold.get("reason") or ""), "since": float(hold["since"]),
                        "hours": max(0.0, (now - float(hold["since"])) / 3600.0), "last_output": str(hold.get("last_output") or "")})
    return sorted(out, key=lambda h: h["since"])
