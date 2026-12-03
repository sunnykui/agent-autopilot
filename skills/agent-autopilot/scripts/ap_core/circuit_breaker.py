"""Automatic autonomy brake + the numbers a daily digest needs.

Why: with `human_gate: high_risk_only` + auto-merge, autopilot makes most decisions itself. The owner cannot (and should not)
watch each ticket, so quality is watched mechanically instead. When recent quality drops, auto-MERGE is paused host-wide (PRs
are still produced and stay open for a human), the digest says so, and the brake releases by itself once the rolling window is
clean again. Nothing here edits WORKFLOW.md or any project setting: the brake is one runtime flag file.

Signals (all zero-token, rolling `window_days`):
  * reverts          - merged autopilot PRs whose merge commit was later reverted on the base branch
  * acceptance fails - units whose post-merge Dev acceptance failed for good
  * no-result rate   - heavy claims that ended without any result (crash / killed) over all heavy claims
Cost caps are intentionally NOT a signal yet: Codex/agy token cost is not recorded, so a cap could not be enforced honestly.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import sqlite3
import subprocess
from pathlib import Path
from typing import Any, Callable, Mapping

from .models import default_state_root

DEFAULTS: dict[str, Any] = {
    "enabled": True,
    "window_days": 7,
    "max_reverts": 2,
    "max_acceptance_failures": 2,
    "max_no_result_rate": 0.2,
    "min_claims": 5,  # below this many heavy claims the rate is statistical noise and is not a signal
    "eval_interval_sec": 1800,
}
_REVERT_RE = re.compile(r"This reverts commit ([0-9a-f]{40})")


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
        elif isinstance(val, (int, float)) and not isinstance(val, bool) and val >= 0:
            cfg[key] = type(default)(val)
    return cfg


def _state_path(sroot: Path | None = None) -> Path:
    return (sroot or default_state_root()) / "circuit_breaker.json"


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
    p = _state_path(sroot)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, p)


def extract_reverted_shas(commit_messages: list[str]) -> set[str]:
    out: set[str] = set()
    for msg in commit_messages:
        out.update(_REVERT_RE.findall(msg or ""))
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


def compute_metrics(conn: sqlite3.Connection, now: dt.datetime, window_days: int, armed_at: str | None = None) -> dict[str, Any]:
    since = window_start(now, window_days, armed_at)
    heavy = [
        r["outcome"]
        for r in conn.execute(
            "SELECT outcome FROM run_claims WHERE state = 'released' AND created_at >= ? AND unit_key NOT LIKE '%:routine' "
            "AND unit_key NOT LIKE '%:delegated%'",
            (since,),
        ).fetchall()
    ]
    no_result = sum(1 for o in heavy if o is None or str(o) == "failed:killed")
    acceptance_failed = conn.execute(
        "SELECT COUNT(*) AS c FROM work_units WHERE last_error LIKE 'Dev acceptance failed after%' AND updated_at >= ?", (since,)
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
    merged_units: list[dict[str, Any]],
    fetch_merge_commit: Callable[[str, int], str | None],
    fetch_revert_messages: Callable[[str, str], list[str]],
    since_iso: str,
) -> int | None:
    """How many of the given merged autopilot PRs had their merge commit reverted since `since_iso`. None = could not be determined."""
    try:
        reverted = 0
        msgs_by_repo: dict[str, set[str]] = {}
        for u in merged_units:
            repo, num = str(u.get("repo") or ""), u.get("pr_number")
            if not repo or not num:
                continue
            if repo not in msgs_by_repo:
                msgs_by_repo[repo] = extract_reverted_shas(fetch_revert_messages(repo, since_iso))
            sha = fetch_merge_commit(repo, int(num))
            if sha and sha in msgs_by_repo[repo]:
                reverted += 1
        return reverted
    except Exception:
        return None


def evaluate_and_update(
    sroot: Path,
    conn: sqlite3.Connection,
    cfg: Mapping[str, Any],
    *,
    reverts: int | None,
    now: dt.datetime | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Re-evaluate the brake, persist it, and report a transition ('opened' | 'closed' | None)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    state = read_state(sroot)
    if not force and state.get("last_eval_at"):
        try:
            last = dt.datetime.fromisoformat(str(state["last_eval_at"]))
            if (now - last).total_seconds() < int(cfg["eval_interval_sec"]):
                return {"transition": None, "state": state, "skipped": True}
        except ValueError:
            pass
    state.setdefault("armed_at", now.isoformat())
    metrics = compute_metrics(conn, now, int(cfg["window_days"]), state["armed_at"])
    reasons = evaluate(metrics, reverts, cfg) if cfg.get("enabled", True) else []
    transition = None
    was_open = bool(state.get("open"))
    if reasons and not was_open:
        state = {**state, "open": True, "opened_at": now.isoformat(), "reasons": reasons, "manual_hold": False}
        transition = "opened"
    elif reasons and was_open:
        state["reasons"] = reasons
    elif not reasons and was_open and not state.get("manual_hold"):
        state = {**state, "open": False, "closed_at": now.isoformat(), "reasons": []}
        transition = "closed"
    state["last_eval_at"] = now.isoformat()
    state["metrics"] = metrics
    state["reverts"] = reverts
    _write_state(state, sroot)
    return {"transition": transition, "state": state, "skipped": False}


def is_due(sroot: Path, cfg: Mapping[str, Any], now: dt.datetime | None = None) -> bool:
    now = now or dt.datetime.now(dt.timezone.utc)
    last = read_state(sroot).get("last_eval_at")
    if not last:
        return True
    try:
        return (now - dt.datetime.fromisoformat(str(last))).total_seconds() >= int(cfg["eval_interval_sec"])
    except ValueError:
        return True


def manual_reset(sroot: Path | None = None) -> dict[str, Any]:
    state = read_state(sroot)
    state.update({"open": False, "closed_at": dt.datetime.now(dt.timezone.utc).isoformat(), "reasons": [], "manual_hold": False,
                  "last_eval_at": None, "armed_at": dt.datetime.now(dt.timezone.utc).isoformat()})  # a reset also forgets the old history
    _write_state(state, sroot)
    return state


def manual_hold(reason: str, sroot: Path | None = None) -> dict[str, Any]:
    """Owner-requested pause of auto-merge that the rolling window will NOT release by itself."""
    state = read_state(sroot)
    state.update({"open": True, "opened_at": dt.datetime.now(dt.timezone.utc).isoformat(), "reasons": [reason or "manual hold"],
                  "manual_hold": True})
    _write_state(state, sroot)
    return state


def gh_helpers(env: Mapping[str, str] | None = None) -> tuple[Callable[[str, int], str | None], Callable[[str, str], list[str]]]:
    """Real GitHub readers for `count_recent_reverts` (read-only `gh` calls)."""
    e = dict(os.environ if env is None else env)
    e["GH_PROMPT_DISABLED"] = "1"

    def merge_commit(repo: str, num: int) -> str | None:
        p = subprocess.run(["gh", "pr", "view", str(num), "--repo", repo, "--json", "mergeCommit", "--jq", ".mergeCommit.oid"],
                           env=e, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20, check=False)
        return (p.stdout or "").strip() or None if p.returncode == 0 else None

    def revert_messages(repo: str, since_iso: str) -> list[str]:
        p = subprocess.run(
            ["gh", "api", "--paginate", f"repos/{repo}/commits?since={since_iso}&per_page=100", "--jq", ".[].commit.message | @json"],
            env=e, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45, check=False,
        )
        if p.returncode != 0:
            raise RuntimeError("could not list commits")
        return [json.loads(ln) for ln in p.stdout.splitlines() if ln.strip()]

    return merge_commit, revert_messages
