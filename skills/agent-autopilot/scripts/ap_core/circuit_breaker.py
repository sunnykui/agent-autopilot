"""Automatic autonomy brake + the numbers a daily digest needs.

Why: with `human_gate: high_risk_only` + auto-merge, autopilot makes most decisions itself. The owner cannot (and should not)
watch each ticket, so quality is watched mechanically instead. When recent quality drops, auto-MERGE is paused host-wide (PRs
are still produced and stay open for a human), the digest says so, and the brake releases by itself once the rolling window is
clean again. Nothing here edits WORKFLOW.md or any project setting: the brake is one runtime flag file.

Signals (all zero-token, rolling `window_days`, counted only from the moment the brake was armed):
  * reverts          - autopilot PRs whose merge commit was reverted on the base branch inside the window
                       (found by scanning REVERT commits in the window and mapping each back to its PR - old PRs count too)
  * acceptance fails - post-merge Dev acceptances that failed for good (recorded as events, so a later resume cannot erase them)
  * no-result rate   - heavy claims that ended without any result (crash / killed) over all heavy claims
Cost caps are intentionally NOT a signal yet: Codex/agy token cost is not recorded, so a cap could not be enforced honestly.

Safety rules: an UNKNOWN revert count (gh down, timeout) never trips the brake and never releases an open one; the state file is
read-modify-written under a cross-process lock with a revision counter, so a slow evaluation can never overwrite an owner's
`hold`/`reset`; an unreadable state file fails closed (no auto-merge).
"""
from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import json
import os
import re
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from .models import default_state_root

DEFAULTS: dict[str, Any] = {
    "enabled": True,
    "window_days": 7,
    "max_reverts": 2,
    "max_acceptance_failures": 2,
    "max_no_result_rate": 0.2,
    "min_claims": 5,  # below this many heavy claims the rate is statistical noise and is not a signal
    "eval_interval_sec": 1800,
    "eval_budget_sec": 90,  # total wall-clock for the network part of one evaluation
}
_REVERT_RE = re.compile(r"This reverts commit ([0-9a-f]{40})")
# A squash-merged GitHub-UI revert PR carries no commit sha: its title is `Revert "<orig title> (#N)"` and its body `Reverts org/repo#N`.
_REVERT_PR_RES = (re.compile(r'^Revert "[^\n]*\(#(\d+)\)"', re.M), re.compile(r"\bReverts\s+[\w.-]+/[\w.-]+#(\d+)"))
_NO_RESULT_EXC_RE = re.compile(r"^failed:[A-Z][A-Za-z]*(Error|Exception)$")


def config_from(global_cfg: Mapping[str, Any] | None) -> dict[str, Any]:
    """Defaults overridden by `global.json["circuit_breaker"]`; wrong-typed values are ignored (safe defaults win)."""
    cfg = dict(DEFAULTS)
    raw = (global_cfg or {}).get("circuit_breaker")
    if not isinstance(raw, Mapping):
        return cfg
    for key, default in DEFAULTS.items():
        val = raw.get(key)
        if isinstance(default, bool):
            if isinstance(val, bool):
                cfg[key] = val
        elif isinstance(val, (int, float)) and not isinstance(val, bool) and val >= (0 if key == "max_no_result_rate" else 1):
            cfg[key] = type(default)(val)  # a 0 threshold would be 'always open'; only the rate may legitimately be 0
    return cfg


def _state_path(sroot: Path | None = None) -> Path:
    return (sroot or default_state_root()) / "circuit_breaker.json"


@contextlib.contextmanager
def _state_lock(sroot: Path | None = None) -> Iterator[None]:
    """Cross-process lock for every read-modify-write of the breaker state (dispatcher tick vs CLI)."""
    p = _state_path(sroot)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(p.with_suffix(".json.lock")), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def read_state(sroot: Path | None = None) -> dict[str, Any]:
    p = _state_path(sroot)
    if not p.is_file():
        return {"open": False}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {"open": True, "reasons": ["corrupt breaker state"]}
    except (OSError, ValueError):
        return {"open": True, "reasons": ["unreadable breaker state"]}  # fail closed: never merge on a broken brake


def is_open(sroot: Path | None = None) -> bool:
    return bool(read_state(sroot).get("open"))


def _write_state(state: dict[str, Any], sroot: Path | None = None) -> None:
    """Caller holds `_state_lock`. Unique temp name per writer so two writers can never clobber one temp file."""
    p = _state_path(sroot)
    tmp = p.with_name(f"{p.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, p)


def extract_reverted_shas(commit_messages: list[str]) -> set[str]:
    out: set[str] = set()
    for msg in commit_messages:
        out.update(_REVERT_RE.findall(msg or ""))
    return out


def extract_reverted_prs(commit_messages: list[str]) -> set[int]:
    out: set[int] = set()
    for msg in commit_messages:
        for rx in _REVERT_PR_RES:
            out.update(int(n) for n in rx.findall(msg or ""))
    return out


def window_start(now: dt.datetime, window_days: int, armed_at: str | None) -> str:
    """Start of the rolling window, but never earlier than the moment the brake was armed: history from before the brake
    existed (e.g. crashes of an already-fixed bug) must not trip it on its very first evaluation."""
    start = now - dt.timedelta(days=window_days)
    if armed_at:
        try:
            armed = dt.datetime.fromisoformat(str(armed_at))
            if armed.tzinfo is None:
                armed = armed.replace(tzinfo=dt.timezone.utc)
            start = max(start, armed)
        except ValueError:
            pass
    return start.isoformat()


def _has_table(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def compute_metrics(conn: sqlite3.Connection, now: dt.datetime, window_days: int, armed_at: str | None = None) -> dict[str, Any]:
    since = window_start(now, window_days, armed_at)
    # julianday() normalises 'Z' / '+00:00' / fractional seconds; plain string comparison does not.
    heavy = [
        r["outcome"]
        for r in conn.execute(
            "SELECT outcome FROM run_claims WHERE state = 'released' AND julianday(created_at) >= julianday(?) "
            "AND unit_key NOT LIKE '%:routine' AND unit_key NOT LIKE '%:delegated%'",
            (since,),
        ).fetchall()
    ]
    no_result = sum(1 for o in heavy if o is None or str(o) == "failed:killed" or _NO_RESULT_EXC_RE.match(str(o)))
    acceptance_failed = 0
    if _has_table(conn, "autopilot_events"):
        acceptance_failed = conn.execute(
            "SELECT COUNT(*) AS c FROM autopilot_events WHERE kind = 'acceptance_failed' AND julianday(ts) >= julianday(?)", (since,)
        ).fetchone()["c"]
    return {
        "window_days": window_days,
        "heavy_claims": len(heavy),
        "no_result_claims": no_result,
        "no_result_rate": (no_result / len(heavy)) if heavy else 0.0,
        "acceptance_failures": int(acceptance_failed),
    }


def evaluate(metrics: Mapping[str, Any], reverts: int | None, cfg: Mapping[str, Any]) -> list[str]:
    reasons: list[str] = []
    if reverts is not None and reverts >= int(cfg["max_reverts"]):
        reasons.append(f"{reverts} autopilot PR(s) reverted in {metrics['window_days']}d (limit {cfg['max_reverts']})")
    if int(metrics["acceptance_failures"]) >= int(cfg["max_acceptance_failures"]):
        reasons.append(f"{metrics['acceptance_failures']} post-merge Dev acceptance failure(s) in {metrics['window_days']}d (limit {cfg['max_acceptance_failures']})")
    if int(metrics["heavy_claims"]) >= int(cfg["min_claims"]) and float(metrics["no_result_rate"]) > float(cfg["max_no_result_rate"]):
        reasons.append(f"{metrics['no_result_rate']:.0%} of {metrics['heavy_claims']} runs ended without a result (limit {float(cfg['max_no_result_rate']):.0%})")
    return reasons


def count_recent_reverts(
    repos: list[dict[str, Any]],
    fetch_reverts: Callable[[str, str, str], tuple[set[str], set[int]]],
    prs_for_commit: Callable[[str, str], set[int]],
    since_iso: str,
    *,
    deadline: float | None = None,
) -> int | None:
    """Reverts, inside the window, of PRs autopilot opened. `repos` = [{repo, base_ref, pr_numbers: set[int]}] where pr_numbers are
    ALL autopilot PRs of that repo (any age). Scans REVERT commits since `since_iso` (few) and maps each reverted sha back to its PR.
    None = could not be determined (any lookup failed or the time budget ran out): never a verdict either way."""
    try:
        reverted: set[tuple[str, int]] = set()
        for r in repos:
            if deadline is not None and time.monotonic() > deadline:
                return None
            ours = set(r["pr_numbers"])
            shas, direct_prs = fetch_reverts(str(r["repo"]), str(r["base_ref"]), since_iso)
            reverted.update((str(r["repo"]), n) for n in direct_prs & ours)  # GitHub-UI revert PRs name the PR number directly
            for sha in shas:
                if deadline is not None and time.monotonic() > deadline:
                    return None
                reverted.update((str(r["repo"]), n) for n in prs_for_commit(str(r["repo"]), sha) & ours)
        return len(reverted)  # distinct reverted autopilot PRs
    except Exception:
        return None


def begin_evaluation(sroot: Path, cfg: Mapping[str, Any], now: dt.datetime | None = None, *, force: bool = False) -> dict[str, Any] | None:
    """Arm the brake (persist `armed_at` BEFORE any history is read) and decide whether an evaluation is due."""
    now = now or dt.datetime.now(dt.timezone.utc)
    with _state_lock(sroot):
        state = read_state(sroot)
        if not force and state.get("last_eval_at"):
            try:
                if (now - dt.datetime.fromisoformat(str(state["last_eval_at"]))).total_seconds() < int(cfg["eval_interval_sec"]):
                    return None
            except ValueError:
                pass
        if "armed_at" not in state:
            state["armed_at"] = now.isoformat()
            _write_state(state, sroot)
        return {"rev": int(state.get("rev", 0)), "armed_at": state["armed_at"]}


def commit_evaluation(
    sroot: Path, conn: sqlite3.Connection, cfg: Mapping[str, Any], ctx: Mapping[str, Any], *, reverts: int | None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Persist the verdict of an evaluation started with `begin_evaluation`; discarded if an owner `hold`/`reset` happened meanwhile."""
    now = now or dt.datetime.now(dt.timezone.utc)
    metrics = compute_metrics(conn, now, int(cfg["window_days"]), ctx["armed_at"])
    reasons = evaluate(metrics, reverts, cfg) if cfg.get("enabled", True) else []
    with _state_lock(sroot):
        state = read_state(sroot)
        if int(state.get("rev", 0)) != int(ctx["rev"]):
            return {"transition": None, "state": state, "discarded": True}
        transition = None
        was_open = bool(state.get("open"))
        if reasons and not was_open:
            state = {**state, "open": True, "opened_at": now.isoformat(), "reasons": reasons, "manual_hold": False}
            transition = "opened"
        elif reasons and was_open:
            state["reasons"] = reasons
        elif not reasons and was_open and not state.get("manual_hold"):
            if cfg.get("enabled", True) and reverts is None:
                # Cannot tell whether the reverts that opened the brake are still inside the window: stay open (owner can `reset`).
                state["release_blocked"] = "revert history unreadable"
            else:
                state = {**state, "open": False, "closed_at": now.isoformat(), "reasons": []}
                state.pop("release_blocked", None)
                transition = "closed"
        state["last_eval_at"] = now.isoformat()
        state["metrics"] = metrics
        state["reverts"] = reverts
        _write_state(state, sroot)
        return {"transition": transition, "state": state, "discarded": False}


def evaluate_and_update(
    sroot: Path, conn: sqlite3.Connection, cfg: Mapping[str, Any], *, reverts: int | None, now: dt.datetime | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Convenience wrapper (no network): begin + commit with a revert count the caller already has."""
    now = now or dt.datetime.now(dt.timezone.utc)
    ctx = begin_evaluation(sroot, cfg, now, force=force)
    if ctx is None:
        return {"transition": None, "state": read_state(sroot), "skipped": True}
    res = commit_evaluation(sroot, conn, cfg, ctx, reverts=reverts, now=now)
    res["skipped"] = False
    return res


def disable_automatic_state(sroot: Path) -> None:
    """The brake was switched off in config: drop an AUTOMATIC open state (an owner `hold` stays)."""
    with _state_lock(sroot):
        state = read_state(sroot)
        if state.get("open") and not state.get("manual_hold"):
            state.update({"open": False, "reasons": [], "closed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                          "rev": int(state.get("rev", 0)) + 1})
            _write_state(state, sroot)


def manual_reset(sroot: Path | None = None) -> dict[str, Any]:
    with _state_lock(sroot):
        state = read_state(sroot)
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        state.update({"open": False, "closed_at": now, "reasons": [], "manual_hold": False, "last_eval_at": None, "armed_at": now,
                      "rev": int(state.get("rev", 0)) + 1})  # a reset also forgets the old history
        state.pop("release_blocked", None)
        _write_state(state, sroot)
        return state


def manual_hold(reason: str, sroot: Path | None = None) -> dict[str, Any]:
    """Owner-requested pause of auto-merge that the rolling window will NOT release by itself."""
    with _state_lock(sroot):
        state = read_state(sroot)
        state.update({"open": True, "opened_at": dt.datetime.now(dt.timezone.utc).isoformat(), "reasons": [reason or "manual hold"],
                      "manual_hold": True, "rev": int(state.get("rev", 0)) + 1})
        _write_state(state, sroot)
        return state


def iso_z(iso: str) -> str:
    """GitHub `since=` wants `...Z`; a `+00:00` offset would be mangled by URL query parsing."""
    d = dt.datetime.fromisoformat(iso)
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def gh_helpers(env_for_repo: Callable[[str], Mapping[str, str]] | None = None) -> tuple[
    Callable[[str, str, str], tuple[set[str], set[int]]], Callable[[str, str], set[int]]
]:
    """Real read-only GitHub readers for `count_recent_reverts`, authenticated per repo (the project's own credential)."""
    def env(repo: str) -> dict[str, str]:
        e = dict(env_for_repo(repo) if env_for_repo else os.environ)
        e["GH_PROMPT_DISABLED"] = "1"
        return e

    def reverts(repo: str, base_ref: str, since_iso: str) -> tuple[set[str], set[int]]:
        p = subprocess.run(
            ["gh", "api", "--paginate", f"repos/{repo}/commits?sha={base_ref}&since={iso_z(since_iso)}&per_page=100",
             "--jq", ".[].commit.message | @json"],
            env=env(repo), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45, check=False,
        )
        if p.returncode != 0:
            raise RuntimeError("could not list commits")
        msgs = [json.loads(ln) for ln in p.stdout.split("\n") if ln.strip()]  # not splitlines(): U+2028/U+0085 are not record separators
        return extract_reverted_shas(msgs), extract_reverted_prs(msgs)

    def prs_for_commit(repo: str, sha: str) -> set[int]:
        p = subprocess.run(["gh", "api", f"repos/{repo}/commits/{sha}/pulls", "--jq", ".[].number"],
                           env=env(repo), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20, check=False)
        if p.returncode != 0:
            raise RuntimeError("could not map commit to PR")
        return {int(x) for x in p.stdout.split() if x.strip().isdigit()}

    return reverts, prs_for_commit
