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

import contextlib
import datetime as dt
import fcntl
import json
import os
import re
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from .sandbox import AGY_TOKEN_LOCATIONS, family_credentials_usable, login_expiry_ts  # noqa: F401  (AGY_TOKEN_LOCATIONS re-exported for tests)

MAX_FIX_ATTEMPTS = 3
FIX_WINDOW_SEC = 3600
PASS_TTL_SEC = 120
DEFAULT_TIMEOUT_SEC = 30
MAX_TIMEOUT_SEC = 300
REFEREE_MIN_VALID_SEC = 900  # a review turn can run for many minutes: do not start one on a login that is about to expire
STATE_NAME = "preflight.json"
EARLY_REFRESH_WINDOW_SEC = 270
SINGLE_FLIGHT_WAIT_SEC = 150.0  # how long a caller waits for another refresh of the same family before just re-checking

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
def find_family_binary(family: str, home: Path | None = None) -> str:
    """Where the family's CLI lives on this host ('' when it is not installed). The single lookup shared by the sandbox launcher
    (host binary slots), the availability check and the refresh command, so they can never disagree."""
    if family == "agy":
        return shutil.which("agy") or _find_agy_binary(home)
    if family in ("claude", "codex"):
        return shutil.which(family) or ""
    return ""


def referee_family_available(
    family: str, home: Path | None = None, env: Mapping[str, str] | None = None, *, min_valid_sec: int = 0
) -> bool:
    """True when the sandbox would accept a working login for `family` (it ignores env vars, and it refuses an expired token).
    `env` is accepted for backwards compatibility and deliberately ignored: the sandbox never passes env credentials."""
    return family_usable(family, home, min_valid_sec=min_valid_sec)[0]


def _regular_file(path: Path) -> bool:
    try:
        return path.is_file() and not path.is_symlink()
    except OSError:
        return False


def _login_present(family: str, home: Path | None = None, env: Mapping[str, str] | None = None) -> bool:
    h = home or Path.home()
    eff_env = env if env is not None else os.environ
    if family == "agy":
        if any(_regular_file(h.joinpath(*parts, name)) for parts, name in AGY_TOKEN_LOCATIONS):
            return True
        return bool(str(eff_env.get("GEMINI_API_KEY") or eff_env.get("GOOGLE_API_KEY") or "").strip())
    if family == "codex":
        if (h / ".codex" / "auth.json").is_file():
            return True
        return bool(str(eff_env.get("OPENAI_API_KEY") or "").strip())
    if family == "claude":
        if (h / ".claude" / ".credentials.json").is_file():
            return True
        if str(eff_env.get("ANTHROPIC_API_KEY") or "").strip():
            return True
        if os.uname().sysname == "Darwin" and home is None:
            rc, _ = _run("security find-generic-password -s 'Claude Code-credentials' >/dev/null 2>&1", 5)
            return rc == 0
        return False
    return True


def family_usable(
    family: str, home: Path | None = None, *, min_valid_sec: int = 0, self_refreshing: bool = False
) -> tuple[bool, str]:
    """A family can do a turn only if its CLI is installed AND it has a login it can use.

    Full sandbox: the login is a projected access token without a refresh token, so it must still be valid for `min_valid_sec`.
    Thin guardrail (`self_refreshing=True`): the CLI runs with the real login and renews it itself, so a login that is merely expired
    is fine; only a missing CLI or a missing login makes the family unusable."""
    if family in ("agy", "claude", "codex") and not find_family_binary(family, home):
        return False, f"{family} CLI not found on this host"
    if self_refreshing:
        return (True, "") if _login_present(family, home) else (False, f"{family} is not logged in on this host")
    return family_credentials_usable(family, home, min_valid_sec=min_valid_sec)


def _find_agy_binary(home: Path | None = None) -> str:
    base = (home or Path.home()) / ".orca" / "agent-runtimes" / "agy"
    try:
        cands = sorted((p for p in base.glob("*/agy") if p.is_file() and os.access(p, os.X_OK)), key=lambda p: [int(x) if x.isdigit() else 0 for x in re.split(r"[.\-]", p.parent.name)])
    except OSError:
        return ""
    return str(cands[-1]) if cands else ""


def _private_cwd(home: Path | None = None) -> str:
    """An empty 0700 directory the host-privileged CLIs run from, so they never load project settings/hooks/AGENTS.md from whatever the
    caller's cwd happens to be (a repo checkout, or a world-writable /tmp)."""
    d = (home or Path.home()) / ".cache" / "agent-work" / "preflight-cwd"
    try:
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)
    except OSError:
        pass
    return str(d)


def refresh_cmd_for_family(family: str, home: Path | None = None) -> str:
    """Host-side command that makes the family's CLI rewrite a fresh login file (the sandbox has no refresh token, so the host must)."""
    cwd = _private_cwd(home)
    if family == "agy":
        agy = find_family_binary("agy", home)
        return f"cd '{cwd}' && '{agy}' --print 'Reply with exactly the word OK' --print-timeout 60s --output-format text" if agy else ""
    # claude/codex: a one-word prompt through the host CLI makes it refresh its own login file when it has expired (a few tokens).
    exe = find_family_binary(family, home) if family in ("claude", "codex") else ""
    if not exe:
        return ""
    if family == "claude":
        return f"cd '{cwd}' && '{exe}' -p 'Reply with exactly the word OK' </dev/null"
    return f"cd '{cwd}' && '{exe}' exec --skip-git-repo-check 'Reply with exactly the word OK' </dev/null"


@contextlib.contextmanager
def _family_single_flight(state_root: Path, family: str, timeout_sec: float | None = None):
    """One refresh of a family at a time across the dispatcher and every worker (rotating refresh tokens must not be raced).
    Yields True when the lock was obtained; False when another refresh outlasted the timeout (the caller then just re-checks)."""
    fd, got = None, False
    try:
        fd = os.open(str(state_root / f".refresh-{family}.lock"), os.O_CREAT | os.O_RDWR, 0o600)
        deadline = time.monotonic() + (SINGLE_FLIGHT_WAIT_SEC if timeout_sec is None else timeout_sec)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                got = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.2)
    except OSError:
        pass
    try:
        yield got
    finally:
        if fd is not None:
            if got:
                with contextlib.suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(fd)


def _deferred_until(state_root: Path, family: str, expiry: float | None) -> float:
    """When the next refresh attempt is worth making for THIS login (identified by its expiry); 0 when nothing is deferred. A deferral
    recorded for an older login never applies to a newer one."""
    d = _load_state(state_root).get("_hostrefresh")
    v = (d.get("defer") if isinstance(d, dict) else None) or {}
    raw = v.get(family) if isinstance(v, dict) else None
    if not isinstance(raw, dict) or expiry is None:
        return 0.0
    exp, until = raw.get("expiry"), raw.get("until")
    if not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (exp, until)) or abs(float(exp) - float(expiry)) > 1.0:
        return 0.0
    return float(until)


def _set_deferred(state_root: Path, family: str, expiry: float, until: float) -> None:
    with _state_lock(state_root):
        state = _load_state(state_root)
        proj = _proj(state, "_hostrefresh")
        defer = proj.get("defer") if isinstance(proj.get("defer"), dict) else {}
        defer[family] = {"expiry": expiry, "until": until}
        proj["defer"] = defer
        _save_state(state_root, state)


def refresh_family_login(
    family: str, home: Path | None, state_root: Path, runner: Runner, now: float, *, min_valid_sec: int = REFEREE_MIN_VALID_SEC,
    deadline: float | None = None,
) -> tuple[bool, str]:
    """Make the host CLI renew a family's login so the sandbox can use it. Returns (usable now, reason).

    One refresh per family at a time (lock), ONE budget per family for the whole host (not per project / per caller), and no wasted tries:
    if a refresh leaves the login still valid but under the margin (the CLI refuses to renew early), further attempts wait until that
    login has actually expired instead of burning the hourly budget while it is still ticking down."""
    def usable() -> tuple[bool, str]:
        return family_usable(family, home, min_valid_sec=min_valid_sec)

    ok, why = usable()
    if ok:
        return True, ""
    cmd = refresh_cmd_for_family(family, home)
    if not cmd:
        return False, why or "no host refresh command"
    # The wait for another refresh plus our own refresh can take ~250s: never start that when the tick has less budget than that.
    if deadline is not None and deadline - time.time() < 2 * 125:
        return False, f"preflight tick budget too small for a refresh ({why})" if why else "preflight tick budget too small for a refresh"
    with _family_single_flight(state_root, family) as got:
        ok, why = usable()  # someone else may have refreshed while we waited
        if ok:
            return True, ""
        if not got:
            return False, why or "another refresh is running or the refresh lock is unavailable"
        exp = login_expiry_ts(family, home)
        if exp is not None and time.time() < _deferred_until(state_root, family, exp):
            return False, why or "login about to expire; waiting for it to lapse before refreshing"
        if not _spend_fix_attempt(state_root, "_hostrefresh", f"refresh_{family}", now):
            return False, why or "refresh budget used up"
        runner(cmd, 120)
        ok, why = usable()
        if not ok:
            exp2 = login_expiry_ts(family, home)
            if exp2 is not None and exp2 > time.time():
                # Valid but under the margin and the CLI would not renew it yet. Measured 2026-12-03: agy renews only within ~5 minutes of
                # expiry, so the next attempt is worth making from EARLY_REFRESH_WINDOW_SEC before expiry, not only after it has lapsed.
                _set_deferred(state_root, family, exp2, exp2 - EARLY_REFRESH_WINDOW_SEC)
        return ok, why


BROKEN_FAMILY_TTL_SEC = 6 * 3600


def mark_family_broken(state_root: Path, family: str, reason: str, now: float | None = None) -> None:
    """An extra referee family failed at run time for a reason a login refresh cannot fix (e.g. the sandbox may not reach an endpoint its
    CLI needs). Until the TTL passes it is treated as unavailable, so the next review is planned without it (and becomes Draft-only)
    instead of failing the whole round again."""
    now = time.time() if now is None else now
    with _state_lock(state_root):
        state = _load_state(state_root)
        proj = _proj(state, "_hostrefresh")
        broken = proj.get("broken") if isinstance(proj.get("broken"), dict) else {}
        broken[str(family)] = {"until": now + BROKEN_FAMILY_TTL_SEC, "reason": str(reason)[:300], "since": now}
        proj["broken"] = broken
        _save_state(state_root, state)


def broken_families(state_root: Path, now: float | None = None) -> dict[str, str]:
    """{family: reason} for families currently marked broken."""
    now = time.time() if now is None else now
    d = _load_state(state_root).get("_hostrefresh")
    broken = (d.get("broken") if isinstance(d, dict) else None) or {}
    out: dict[str, str] = {}
    for fam, rec in broken.items() if isinstance(broken, dict) else []:
        until = rec.get("until") if isinstance(rec, dict) else None
        if isinstance(until, (int, float)) and not isinstance(until, bool) and now < float(until):
            out[str(fam)] = str(rec.get("reason") or "")
    return out


def unavailable_referee_families(
    families: tuple[str, ...] = ("claude", "codex", "agy"),
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
    *,
    min_valid_sec: int = REFEREE_MIN_VALID_SEC,
    state_root: Path | None = None,
    runner: Runner = _shell,
    now: float | None = None,
    self_refreshing: bool = False,
) -> frozenset[str]:
    """Families that cannot do a turn right now, after a bounded host-side refresh attempt for each unusable one."""
    now = time.time() if now is None else now
    bad: set[str] = set(f for f in (broken_families(state_root, now) if state_root is not None else {}) if f in families)
    if state_root is not None:
        now_iso_str = dt.datetime.fromtimestamp(now, dt.timezone.utc).replace(microsecond=0).isoformat()
        fq = _load_state(state_root).get("_family_quota")
        if isinstance(fq, dict):
            for fam_k, rec in fq.items():
                if fam_k in families and isinstance(rec, dict) and str(rec.get("until") or "") > now_iso_str:
                    bad.add(str(fam_k))
    for fam in families:
        if fam in bad:
            continue
        if self_refreshing:
            if not family_usable(fam, home, self_refreshing=True)[0]:
                bad.add(fam)
            continue
        if family_usable(fam, home, min_valid_sec=min_valid_sec)[0]:
            continue
        if state_root is not None and refresh_family_login(fam, home, state_root, runner, now, min_valid_sec=min_valid_sec)[0]:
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


@contextlib.contextmanager
def _state_lock(state_root: Path, timeout_sec: float = 5.0):
    """Serialize read-modify-write of preflight.json between the dispatcher and the workers (best effort: after the timeout we proceed)."""
    fd = None
    try:
        fd = os.open(str(state_root / f".{STATE_NAME}.lock"), os.O_CREAT | os.O_RDWR, 0o600)
        deadline = time.monotonic() + timeout_sec
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.02)
    except OSError:
        pass
    try:
        yield
    finally:
        if fd is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(fd)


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
    with _state_lock(state_root):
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
    for fam in dict.fromkeys(referee_families):  # base referees AND the writer: a unit cannot finish without either login
        checks.append({"name": f"login_{fam}", "family": fam})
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
    self_refreshing: bool = False,
) -> PreflightVerdict:
    """Never raises: a broken config/state file turns into a recorded hold or is ignored, it cannot stop the dispatch tick."""
    now = time.time() if now is None else now
    try:
        return _run_preflight(extra, project_id, state_root, now, runner, skip_gh_auth, referee_families, deadline, home, self_refreshing)
    except Exception as exc:  # noqa: BLE001 - the dispatcher must survive any preflight bug
        return PreflightVerdict(ok=False, hold_reason="waiting_resource:preflight_error", results=[
            CheckResult(name="preflight_error", ok=False, detail=f"{type(exc).__name__}: {str(exc)[:160]}")
        ])


def _run_preflight(extra, project_id, state_root, now, runner, skip_gh_auth, referee_families, deadline, home, self_refreshing=False) -> PreflightVerdict:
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
        if fam:  # in-process credential check, with a host-side refresh (single-flight, one budget per family for the whole host)
            if self_refreshing:  # thin guardrail: the CLI renews its own login; only "not installed / not logged in" can hold
                ok0, why0 = family_usable(fam, home, self_refreshing=True)
                results.append(CheckResult(name=name, ok=ok0, detail="" if ok0 else why0))
                if not ok0:
                    hold, last_out = hold or f"waiting_resource:{name}", last_out or why0
                continue
            ok0, _ = family_usable(fam, home, min_valid_sec=REFEREE_MIN_VALID_SEC)
            ok, why = (True, "") if ok0 else refresh_family_login(fam, home, state_root, runner, now, deadline=deadline)
            results.append(CheckResult(name=name, ok=ok, fixed=ok and not ok0, detail="" if ok else why))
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
    with _state_lock(state_root):
        state = _load_state(state_root)  # re-read: _spend_fix_attempt saved its attempts meanwhile
        proj = _proj(state, project_id)
        if hold:
            proj.pop("all_ok_ts", None)
            held = proj.get("hold") if isinstance(proj.get("hold"), dict) else {}
            prev_checked = held.get("checked_at")
            # The same hold keeps its first moment only while it was being re-confirmed; after a gap (nothing actionable for hours) it is
            # a NEW hold, so the digest never claims "held for 10 hours" about something that just came back.
            continuing = (
                held.get("reason") == hold
                and isinstance(held.get("since"), (int, float))
                and isinstance(prev_checked, (int, float))
                and now - float(prev_checked) <= HOLD_FRESH_SEC
            )
            proj["hold"] = {
                "reason": hold,
                "since": held["since"] if continuing else now,
                "last_output": last_out[:200],
                "checked_at": now,
            }
        else:
            proj["all_ok_ts"] = now
            proj["sig"] = sig
            proj.pop("hold", None)
        _save_state(state_root, state)
    return PreflightVerdict(ok=not hold, hold_reason=hold, results=results)


HOLD_FRESH_SEC = 900  # the preflight re-runs on every actionable tick; a hold nobody re-confirmed lately is no longer news


def active_holds(state_root: Path, now: float | None = None) -> list[dict[str, Any]]:
    """Projects the preflight is CURRENTLY holding: [{project_id, reason, since, hours, last_output}], oldest first. A hold that has not
    been re-confirmed for HOLD_FRESH_SEC (nothing actionable, project disabled, issue closed) is ignored, never a false alarm."""
    now = time.time() if now is None else now
    out: list[dict[str, Any]] = []
    for pid, proj in _load_state(state_root).items():
        hold = proj.get("hold") if isinstance(proj, dict) else None
        if not (isinstance(hold, dict) and isinstance(hold.get("since"), (int, float))):
            continue
        checked = hold.get("checked_at")
        if not isinstance(checked, (int, float)) or now - float(checked) > HOLD_FRESH_SEC:
            continue
        if str(hold.get("reason") or "") == "waiting_resource:preflight_deferred":
            continue  # the tick budget ran out: nothing is actually wrong with the project
        out.append({"project_id": pid, "reason": str(hold.get("reason") or ""), "since": float(hold["since"]),
                    "hours": max(0.0, (now - float(hold["since"])) / 3600.0), "last_output": str(hold.get("last_output") or "")})
    return sorted(out, key=lambda h: h["since"])



# ---- writer quota & fallback: track host-wide family quota windows so primary -> fallback never ping-pongs when both are exhausted ----
def record_writer_quota(state_root: Path, project_id: str, family: str, until_iso: str, reason: str = "") -> None:
    with _state_lock(state_root):
        state = _load_state(state_root)
        entry = {"until": str(until_iso), "reason": str(reason)[:200]}
        wq = state.get("_writer_quota") if isinstance(state.get("_writer_quota"), dict) else {}
        proj_q = wq.get(str(project_id)) if isinstance(wq.get(str(project_id)), dict) else {}
        proj_q[str(family)] = entry
        wq[str(project_id)] = proj_q
        state["_writer_quota"] = wq
        fq = state.get("_family_quota") if isinstance(state.get("_family_quota"), dict) else {}
        fq[str(family)] = entry
        state["_family_quota"] = fq
        _save_state(state_root, state)


def choose_writer_family(
    state_root: Path,
    project_id: str,
    primary_family: str,
    fallback_families: tuple[str, ...] | list[str],
    now_iso: str,
) -> tuple[str, str]:
    """Return `(usable_family, '')` for the first non-quota-exhausted writer in `[primary, *fallbacks]`, or `('', earliest_until)`
    when every configured writer family is currently waiting on quota."""
    state = _load_state(state_root)
    wq = state.get("_writer_quota")
    proj_q = wq.get(str(project_id)) if isinstance(wq, dict) else None
    proj_q = proj_q if isinstance(proj_q, dict) else {}
    fq = state.get("_family_quota")
    fq = fq if isinstance(fq, dict) else {}
    candidates: list[str] = []
    for raw_f in (primary_family, *(fallback_families or ())):
        f = str(raw_f or "").strip()
        if f in ("claude", "codex", "agy") and f not in candidates:
            candidates.append(f)
    active_untils: list[str] = []
    for fam in candidates:
        rec_f = fq.get(fam) if isinstance(fq.get(fam), dict) else None
        rec_p = proj_q.get(fam) if isinstance(proj_q.get(fam), dict) else None
        until_f = str(rec_f.get("until") or "") if rec_f else ""
        until_p = str(rec_p.get("until") or "") if rec_p else ""
        until = max(until_f, until_p)
        if until and str(now_iso) < until:
            active_untils.append(until)
            continue
        return fam, ""
    return "", (min(active_untils) if active_untils else "")
