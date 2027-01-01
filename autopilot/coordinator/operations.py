"""Local recovery, anonymous review data and independent health checks."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import closing
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from autopilot.coordinator.commands import number
from autopilot.coordinator.store import Address, Store

type Record = dict[str, Any]


def restore(source: Path, home: Path, address: Address) -> Store:
    if (
        source.is_symlink()
        or not source.is_file()
        or source.stat().st_uid != os.geteuid()
        or source.stat().st_mode & 0o077
        or source.stat().st_nlink != 1
    ):
        raise PermissionError("invalid backup permissions")
    with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as backup:
        backup.execute("PRAGMA trusted_schema=OFF")
        if backup.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("integrity check failed")
        settings = dict(backup.execute("SELECT key,value FROM meta"))
        if settings.get("owner") != address.fingerprint():
            raise PermissionError("backup belongs to another conversation")
        if "frozen" not in settings or settings.get("schema") != "1":
            raise ValueError("restore from a disabled recovery copy only")
        home.mkdir(mode=0o700, exist_ok=False)
        target = home / "inbox.db"
        os.close(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        with closing(sqlite3.connect(target)) as new:
            backup.backup(new)
    db = Store(home, address)
    db.freeze()
    return db


def health(home: Path, *, now: float | None = None) -> Record:
    now = now if now is not None else time.time()
    try:
        data = json.loads((home / "health.json").read_text())
        at = int(data["at"])
        alarms = []
        if not 0 <= now - at <= 180:
            alarms.append("stale")
        if data.get("transport") != "ok":
            alarms.append("transport")
        if data.get("oldest_pending", 0) >= 600:
            alarms.append("outbox")
        if data.get("oldest_waiting", 0) >= 600 and not data.get("running") or data.get("oldest_expired", 0) > 60:
            alarms.append("worker")
        if data.get("unknown", 0) or data.get("failed_sends", 0):
            alarms.append("delivery")
        if data.get("frozen"):
            alarms.append("disabled")
        return {"at": at, "alarms": alarms}
    except (OSError, TypeError, ValueError, KeyError, AttributeError):
        return {"at": 0, "alarms": ["missing"]}


def write_minutes(db: Store, task: str, *, baseline: int, brief: int, review: int, rework: int) -> None:
    values = (baseline, brief, review, rework)
    if any(type(n) is not int or not 0 <= n <= 10080 for n in values):
        raise ValueError("invalid minutes")
    db.get(task)
    with db.write() as c:
        c.execute("INSERT OR REPLACE INTO minutes VALUES(?,?,?,?,?)", (number(task), *values))


def trial_export(db: Store) -> list[Record]:
    output = []
    with db.connection() as c:
        rows = c.execute(
            "SELECT t.id,t.created,t.state,f.rating,m.baseline,m.brief,m.review,m.rework,"
            "(SELECT kind FROM runs WHERE task=t.id ORDER BY generation DESC LIMIT 1) AS category,"
            "(SELECT COUNT(*) FROM charges WHERE task=t.id) AS calls,"
            "(SELECT SUM(tokens) FROM metering WHERE task=t.id) AS tokens,"
            "(SELECT SUM(usd) FROM metering WHERE task=t.id) AS cost,"
            "(SELECT COUNT(usd) FROM metering WHERE task=t.id) AS priced "
            "FROM tasks t LEFT JOIN feedback f ON f.task=t.id LEFT JOIN minutes m ON m.task=t.id "
            "WHERE t.state<>'expired' ORDER BY t.id"
        )
        for i, r in enumerate(rows, 1):
            week = datetime.fromtimestamp(r["created"], UTC).strftime("%G-W%V")
            data = {
                k: r[k]
                for k in ("state", "category", "rating", "baseline", "brief", "review", "rework", "calls", "tokens")
            }
            output.append(data | {"sample": i, "week": week, "usd": r["cost"] if r["priced"] == r["calls"] else None})
    return output


def score(records: list[Record], *, maintenance: int) -> Record:
    """One complete week at a time. Never infer a missing human baseline."""
    if type(maintenance) is not int or maintenance < 0:
        raise ValueError("invalid maintenance minutes")
    count = len(records)
    if not count:
        return {"saved": None, "direct": None, "count": 0, "eligible": False}
    sufficient = all(sum(r.get("category") == kind for r in records) >= 2 for kind in ("research", "issue"))
    complete = {"直接可用", "修改后用", "重做完成"}
    total = -maintenance
    direct = 0
    for row in records:
        fields = ("baseline", "brief", "review", "rework")
        if row.get("rating") not in complete | {"未完成"} or any(
            type(row.get(k)) is not int or row[k] < 0 for k in fields
        ):
            return {"saved": None, "direct": None, "eligible": False, "count": count}
        if row["rating"] in complete and row["state"] in ("complete", "partial"):
            total += row["baseline"]
            direct += int(row["rating"] == "直接可用")
        total -= row["brief"] + row["review"] + row["rework"]
    fraction = direct / count if count else 0
    return {
        "saved": total,
        "direct": fraction,
        "count": count,
        "eligible": count >= 5 and sufficient and total >= 90 and fraction >= 0.75,
    }


def assess(records: list[Record], first_week: str, maintenance: tuple[int, int], review: str, *, as_of: date) -> Record:
    """Two non-compensating UTC receipt weeks; human completeness is explicit."""
    if review not in ("verified", "redline", "unknown") or len(maintenance) != 2:
        raise ValueError("review and both weekly maintenance times required")
    start = date.fromisoformat(first_week + "-1")
    if start.strftime("%G-W%V") != first_week:
        raise ValueError("expected a valid ISO calendar week")
    weeks: list[Record] = []
    seen: set[int] = set()
    for n in range(2):
        monday = start + timedelta(days=n * 7)
        week = monday.strftime("%G-W%V")
        rows = [r for r in records if r.get("week") == week]
        result = score(rows, maintenance=maintenance[n])
        reasons = []
        if as_of < monday + timedelta(days=7):
            reasons.append("incomplete_week")
        if len(rows) < 5 or any(sum(r.get("category") == k for r in rows) < 2 for k in ("research", "issue")):
            reasons.append("insufficient_samples")
        if result["saved"] is None:
            reasons.append("missing_times_or_rating")
        for row in rows:
            sample = row.get("sample")
            if type(sample) is not int or sample < 1 or sample in seen:
                reasons.append("uncertain_receipts")
            else:
                seen.add(sample)
            if row.get("category") not in ("research", "issue"):
                reasons.append("unknown_category")
            if row.get("rating") != "未完成" and row.get("state") not in ("partial", "complete"):
                reasons.append("uncertain_outcome")
        if review != "verified":
            reasons.append("human_review_required" if review == "unknown" else "redline")
        if reasons:
            result["eligible"] = False
        weeks.append(result | {"week": week, "missing": sorted(set(reasons))})
    if review == "redline":
        decision = "stop"
    elif any(w["missing"] for w in weeks):
        decision = "needs_evidence"
    elif all(w["saved"] <= 0 for w in weeks):
        decision = "revert"
    elif all(w["eligible"] for w in weeks):
        decision = "eligible"
    else:
        decision = "improve"
    return {"decision": decision, "weeks": weeks}
