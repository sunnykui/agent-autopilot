#!/usr/bin/env python3
"""One-time, read-only export of v1 baseline numbers for docs/v2/METRICS.md.

Opens the v1 ledger with SQLite ``mode=ro`` and never writes to it.
Prints only aggregates (safe for a public repo). With ``--private-out DIR`` it
also writes the per-unit rows to ``DIR/baseline_units.json`` (mode 0600); that
file contains private repository data and must stay on the host.

Usage:
    python3 tools/v1_baseline_export.py [--db PATH] [--private-out DIR]
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import statistics
from datetime import datetime

DEFAULT_DB = "~/.local/state/agent-autopilot/autopilot.db"


def _ts(value):
    return datetime.fromisoformat(value) if value else None


def _hours(start, end):
    if not start or not end:
        return None
    return (_ts(end) - _ts(start)).total_seconds() / 3600


def _dist(values):
    values = sorted(v for v in values if v is not None)
    if not values:
        return {"n": 0}
    p90 = values[min(len(values) - 1, int(round(0.9 * (len(values) - 1))))]
    return {
        "n": len(values),
        "median": round(statistics.median(values), 2),
        "p90": round(p90, 2),
        "min": round(values[0], 2),
        "max": round(values[-1], 2),
    }


def export(db_path):
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    q = lambda sql, *a: con.execute(sql, a).fetchall()  # noqa: E731

    units = q("select * from work_units")
    first_claim = dict(
        q("select unit_key, min(created_at) from run_claims where unit_kind='issue' group by 1")
    )
    claims_per_unit = dict(
        q("select unit_key, count(*) from run_claims where unit_kind='issue' group by 1")
    )
    cost_per_unit = {
        r[0]: (r[1], r[2])
        for r in q(
            "select unit_key, sum(coalesce(cost_usd,0)), sum(cost_known=0) "
            "from turn_usage_ledger group by 1"
        )
    }

    rows = []
    for u in units:
        key = u["unit_key"]
        rows.append(
            {
                "unit_key": key,
                "status": u["status"],
                "terminal_state": u["terminal_state"],
                "pause_reason_kind": u["pause_reason_kind"],
                "has_pr": u["pr_number"] is not None,
                "merged": u["merged_at"] is not None,
                "ever_paused": u["paused_at"] is not None,
                "review_rounds_used": u["review_rounds_used"],
                "pr_followup_cycles": u["pr_followup_cycles"],
                "claims": claims_per_unit.get(key, 0),
                "hours_seen_to_merged": _hours(u["created_at"], u["merged_at"]),
                "hours_first_claim_to_merged": _hours(first_claim.get(key), u["merged_at"]),
                "known_cost_usd": cost_per_unit.get(key, (None, None))[0],
                "turns_with_unknown_cost": cost_per_unit.get(key, (None, None))[1],
            }
        )

    span = q("select min(created_at), max(created_at) from run_claims where unit_kind='issue'")[0]
    weeks = max(_hours(span[0], span[1]) / 168, 1e-9)
    active_days = q(
        "select count(distinct substr(created_at,1,10)) from run_claims where unit_kind='issue'"
    )[0][0]

    merged = [r for r in rows if r["merged"]]
    handled = [r for r in rows if r["status"] in ("done", "paused")]
    auto_merges = q(
        "select count(*) from external_ops where op_type='merge_pr' and status like 'succeeded%'"
    )[0][0]
    needs_human_units = sum(1 for r in rows if r["pause_reason_kind"])
    waivers = q("select count(*) from review_waivers")[0][0]
    reclaims = q("select count(*) from autopilot_events where kind='operator_reclaim'")[0][0]

    usage = [
        dict(r)
        for r in q(
            "select role, family, count(*) turns, sum(input_tokens) input_tokens, "
            "sum(output_tokens) output_tokens, sum(cache_read_tokens) cache_read_tokens, "
            "round(sum(coalesce(cost_usd,0)),2) known_cost_usd, sum(cost_known) cost_known_turns "
            "from turn_usage_ledger group by 1,2 order by 1,2"
        )
    ]
    known_cost = sum(u["known_cost_usd"] or 0 for u in usage)

    aggregates = {
        "window": {"first_issue_claim": span[0], "last_issue_claim": span[1],
                   "weeks": round(weeks, 2), "active_days": active_days},
        "units": {
            "total": len(rows),
            "by_status": {s: sum(1 for r in rows if r["status"] == s)
                          for s in sorted({r["status"] for r in rows})},
            "with_pr": sum(1 for r in rows if r["has_pr"]),
            "merged": len(merged),
            "done_without_pr": sum(1 for r in rows if r["status"] == "done" and not r["has_pr"]),
        },
        "delivery_hours": {
            "seen_to_merged": _dist(r["hours_seen_to_merged"] for r in merged),
            "first_claim_to_merged": _dist(r["hours_first_claim_to_merged"] for r in merged),
        },
        "issue_claims": {
            "total": sum(claims_per_unit.values()),
            "per_unit": _dist(claims_per_unit.values()),
            "by_outcome": {
                (r[0] or "none").split(":2026")[0]: r[1]
                for r in q(
                    "select case when outcome like 'waiting_quota%' then 'waiting_quota' "
                    "else outcome end o, count(*) from run_claims where unit_kind='issue' group by 1"
                )
            },
        },
        "review": {
            "attempts_by_state": dict(q("select state, count(*) from review_attempts group by 1")),
            "receipts_by_verdict": dict(q("select verdict, count(*) from review_receipts group by 1")),
            "rounds_used_on_units_with_pr": _dist(
                r["review_rounds_used"] for r in rows if r["has_pr"]
            ),
            "published_without_converging": waivers,
        },
        "owner_actions": {
            "manual_merges": len(merged) - auto_merges,
            "auto_merges": auto_merges,
            "units_escalated_to_owner": needs_human_units,
            "units_ever_paused": sum(1 for r in rows if r["ever_paused"]),
            "drafts_left_for_owner_to_finish": waivers,
            "operator_reclaims": reclaims,
        },
        "cost": {
            "known_cost_usd_total": round(known_cost, 2),
            "known_cost_usd_per_merged_unit": round(known_cost / len(merged), 2) if merged else None,
            "by_role_family": usage,
        },
    }
    oa = aggregates["owner_actions"]
    total_actions = (oa["manual_merges"] + oa["units_escalated_to_owner"]
                     + oa["drafts_left_for_owner_to_finish"] + oa["operator_reclaims"])
    oa["total"] = total_actions
    oa["per_week"] = round(total_actions / weeks, 1)
    oa["per_handled_unit"] = round(total_actions / len(handled), 2) if handled else None
    return aggregates, rows


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--db", default=DEFAULT_DB)
    ap.add_argument("--private-out", help="host-only directory for per-unit rows")
    args = ap.parse_args()
    aggregates, rows = export(os.path.expanduser(args.db))
    print(json.dumps(aggregates, ensure_ascii=False, indent=2))
    if args.private_out:
        out = os.path.expanduser(args.private_out)
        os.makedirs(out, mode=0o700, exist_ok=True)
        path = os.path.join(out, "baseline_units.json")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"aggregates": aggregates, "units": rows}, fh, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
