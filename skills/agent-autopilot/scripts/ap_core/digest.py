"""Daily digest: one page instead of checking every ticket. Pure read of the state DB + breaker state (zero tokens)."""
from __future__ import annotations

import datetime as dt
import json
import sqlite3
import statistics
from typing import Any, Callable, Mapping


# The stored detail is "<pause kind>|<reason>". Classes are matched on ANCHORED reason prefixes (never on substrings of free text such
# as file names), first match wins. Plumbing classes are faults of the system, not requests for the owner's judgement: the target is
# that only "needs your approval" and "needs your decision" ever show up here.
_INTERVENTION_CLASSES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("运行反复失败（已诊断）", ("【诊断】", "max_retries_exceeded", "worker_exec_")),
    ("评审不收敛", ("Exhausted max_review_rounds", "Persistent review_rounds_used", "Decision loop did not converge")),
    ("读不到链接/凭据", ("Context intake failed", "UNREACHABLE_LINKED_CONTEXT")),
    ("环境/基线", ("environment:", "baseline_red", "DoD failed", "Refusing to reclaim", "preflight", "waiting_resource")),
    ("写手没产出/越界", ("Writer produced no code change", "Out-of-scope edits")),
    ("验收", ("Dev live acceptance", "Dev acceptance failed", "NO_MERGED_PR", "DEPLOYMENT_NOT_VERIFIED")),
    ("系统完整性异常", ("reconcile_op", "pre-network scope conflict", "pre_send_pr_conflict", "lease", "OID mismatch")),
    ("需要你批准的改动", ("Change needs protected paths", "Lockfile change requires", "PR exceeds size limit")),
    ("需要你拍板的需求", ("NEEDS_HUMAN_DECISION", "Clarify requirement")),
)
PLUMBING_CLASSES = frozenset({"运行反复失败（已诊断）", "评审不收敛", "读不到链接/凭据", "环境/基线", "写手没产出/越界", "验收", "系统完整性异常"})


def classify_intervention(detail: str) -> str:
    kind, _, reason = str(detail or "").partition("|")
    reason = reason or kind  # tolerate details stored without a kind prefix
    for label, prefixes in _INTERVENTION_CLASSES:
        if any(reason.startswith(p) for p in prefixes):
            return label
    # A veto that none of the system classes explains is the owner pausing a unit on purpose.
    return "你主动暂停" if kind == "veto" else "其他"


def _pr_link(repo: str, num: Any) -> str:
    return f"https://github.com/{repo}/pull/{num}" if repo and num else "-"


def _short(text: Any, n: int = 110) -> str:
    return " ".join(str(text or "").split())[:n]


def build_digest(
    conn: sqlite3.Connection,
    now: dt.datetime,
    breaker_state: Mapping[str, Any],
    breaker_cfg: Mapping[str, Any],
    *,
    hours: int = 24,
    keep_parked: Callable[[dict[str, Any]], bool] | None = None,
    holds: list[dict[str, Any]] | None = None,
) -> str:
    since = (now - dt.timedelta(hours=hours)).isoformat()
    local = now.astimezone()
    out: list[str] = [f"# Autopilot 日报 · {local:%Y-%m-%d %H:%M %Z}", ""]

    # ---- needs the owner ----
    risky = [
        dict(r)
        for r in conn.execute(
            "SELECT unit_key, repo, pr_number, risk_classes_json FROM work_units WHERE status = 'published' "
            "AND COALESCE(risk_classes_json, '{}') NOT IN ('{}', '') ORDER BY published_at"
        ).fetchall()
    ]
    parked = [
        dict(r)
        for r in conn.execute(
            "SELECT unit_key, project_id, repo, issue_number, pause_reason_kind, last_error FROM work_units "
            "WHERE status = 'paused' AND terminal_state = 'needs-human' AND COALESCE(pause_reason_kind, 'x') <> 'auto_exhausted' "
            "AND issue_number IS NOT NULL ORDER BY updated_at DESC LIMIT 200"
        ).fetchall()
    ]
    if keep_parked is not None:  # e.g. drop issues that are closed or belong to someone else: they are not the owner's to handle
        parked = [u for u in parked if keep_parked(u)]
    parked = parked[:15]  # cap AFTER filtering, so closed/foreign rows can never push the owner's own units out
    needs: list[str] = []
    if breaker_state.get("open"):
        why = "；".join(breaker_state.get("reasons") or ["原因未知"])
        if breaker_state.get("manual_hold"):
            how = "这是你主动暂停的，不会自动解除；恢复请运行 `agent-autopilot breaker reset`。"
        elif breaker_state.get("release_blocked"):
            how = f"现在读不到回滚数据（{breaker_state['release_blocked']}），所以保持暂停；确认没问题后运行 `agent-autopilot breaker reset`。"
        else:
            how = "窗口恢复干净后会自动解除；想立刻恢复运行 `agent-autopilot breaker reset`。"
        needs.append(f"- 🛑 **自动合并已暂停**：{why}。{how}")
    for u in risky:
        try:
            classes = ", ".join(json.loads(u["risk_classes_json"]).keys())
        except (ValueError, AttributeError):
            classes = "scan_failed"
        needs.append(f"- ⚠️ 高危 PR 等你合并：{_pr_link(u['repo'], u['pr_number'])} （{u['unit_key']}；{classes}）")
    for u in parked:
        needs.append(f"- ⏸ 停下等你：{u['unit_key']} — {_short(u['last_error'])}")
    # A project the environment preflight is holding (no GitHub login, a referee login that cannot be refreshed ...) is idle, and nothing
    # else would say so: show what, since when, and the last output. Short holds are normal (a refresh in progress) and stay hidden.
    for h in holds or []:
        if float(h.get("hours", 0)) >= 2.0:
            needs.append(
                f"- ⏳ 环境自检拦住了 {h.get('project_id')}：{h.get('reason')}，已 {float(h['hours']):.1f} 小时"
                + (f"（最后输出：{_short(h.get('last_output'), 80)}）" if h.get("last_output") else "")
            )
    out.append(f"## 需要你（{len(needs)}）")
    out.extend(needs or ["没有需要你处理的事。"])
    out.append("")

    # ---- what happened ----
    published = [dict(r) for r in conn.execute(
        "SELECT unit_key, repo, pr_number FROM work_units WHERE julianday(published_at) >= julianday(?) ORDER BY published_at", (since,)).fetchall()]
    merged = [dict(r) for r in conn.execute(
        "SELECT unit_key, repo, pr_number FROM work_units WHERE julianday(merged_at) >= julianday(?) ORDER BY merged_at", (since,)).fetchall()]
    has_events = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='autopilot_events'").fetchone() is not None
    accept_fail = (
        conn.execute("SELECT COUNT(*) AS c FROM autopilot_events WHERE kind = 'acceptance_failed' AND julianday(ts) >= julianday(?)", (since,)).fetchone()["c"]
        if has_events else 0
    )
    self_stopped = [dict(r) for r in conn.execute(
        "SELECT unit_key, last_error FROM work_units WHERE pause_reason_kind = 'auto_exhausted' AND status = 'paused' AND julianday(updated_at) >= julianday(?)",
        (since,)).fetchall()]
    out.append(f"## 过去 {hours} 小时")
    out.append(f"- 新发布 PR：{len(published)}" + ("".join(f"\n  - {_pr_link(u['repo'], u['pr_number'])} ({u['unit_key']})" for u in published[:10])))
    out.append(f"- 已合并：{len(merged)}" + ("".join(f"\n  - {_pr_link(u['repo'], u['pr_number'])} ({u['unit_key']})" for u in merged[:10])))
    out.append(f"- Dev 验收最终失败（已记录、issue 保持打开）：{accept_fail}")
    if has_events and accept_fail:
        for r in conn.execute(
            "SELECT unit_key, detail FROM autopilot_events WHERE kind = 'acceptance_failed' AND julianday(ts) >= julianday(?) ORDER BY ts DESC LIMIT 5",
            (since,),
        ).fetchall():
            out.append(f"  - {r['unit_key']} — {_short(r['detail'], 90)}")
    out.append(f"- agent 自己判断停下：{len(self_stopped)}" + ("".join(f"\n  - {u['unit_key']} — {_short(u['last_error'], 90)}" for u in self_stopped[:5])))
    out.append("")

    # ---- how often the owner was needed, and why (the data that decides whether to loosen the leash) ----
    if has_events:
        week = (now - dt.timedelta(days=7)).isoformat()
        touches = [dict(r) for r in conn.execute(
            "SELECT unit_key, detail FROM autopilot_events WHERE kind = 'needs_human' AND julianday(ts) >= julianday(?)", (week,)).fetchall()]
        counts: dict[str, int] = {}
        for t in touches:
            counts[classify_intervention(t["detail"])] = counts.get(classify_intervention(t["detail"]), 0) + 1
        unconverged = conn.execute(
            "SELECT COUNT(*) AS c FROM autopilot_events WHERE kind = 'published_unconverged' AND julianday(ts) >= julianday(?)", (week,)
        ).fetchone()["c"]
        out.append("## 人工介入（过去 7 天）")
        if not touches:
            out.append("- 0 次叫你。")
        else:
            plumbing = sum(n for k, n in counts.items() if k in PLUMBING_CLASSES)
            out.append(f"- 共 {len(touches)} 次叫你，其中 {plumbing} 次是系统自己的毛病（应该趋近 0）：")
            for k, n in sorted(counts.items(), key=lambda kv: -kv[1]):
                out.append(f"  - {k}：{n}" + ("（系统毛病）" if k in PLUMBING_CLASSES else ""))
        if unconverged:
            out.append(f"- 评审没收敛但已发 Draft（没停下等你）：{unconverged}")
        out.append("")

    # ---- efficiency ----
    runs = [dict(r) for r in conn.execute(
        "SELECT status, duration_ms, cost_usd, cost_known FROM run_history WHERE julianday(completed_at) >= julianday(?)", (since,)).fetchall()]
    ok = sum(1 for r in runs if str(r["status"]) in ("succeeded", "published"))
    durs = [int(r["duration_ms"]) for r in runs if r["duration_ms"]]
    known = [float(r["cost_usd"]) for r in runs if r["cost_known"] and r["cost_usd"] is not None]
    out.append("## 效率")
    out.append(f"- 运行 {len(runs)} 次，成功 {ok} 次" + (f"，耗时中位 {statistics.median(durs) / 60000:.1f} 分钟" if durs else ""))
    out.append(f"- 已知费用 ${sum(known):.2f}（只含有成本记录的模型；Codex 写手的费用目前没有记录）")
    out.append("")

    # ---- breaker ----
    m = breaker_state.get("metrics") or {}
    out.append("## 熔断器")
    out.append(f"- 状态：{'🛑 已打开（自动合并暂停）' if breaker_state.get('open') else '🟢 正常'}")
    if m:
        out.append(
            f"- 最近 {m.get('window_days', breaker_cfg.get('window_days'))} 天：回滚 {breaker_state.get('reverts', '未知')}"
            f"（上限 {breaker_cfg.get('max_reverts')}）；验收最终失败 {m.get('acceptance_failures', 0)}（上限 {breaker_cfg.get('max_acceptance_failures')}）；"
            f"无结果运行 {m.get('no_result_claims', 0)}/{m.get('heavy_claims', 0)}（比例上限 {float(breaker_cfg.get('max_no_result_rate', 0)):.0%}，"
            f"样本不足 {breaker_cfg.get('min_claims')} 次时不判定）"
        )
    from .human_gate import describe_trust_tiers

    out.append("")
    out.append(describe_trust_tiers())
    return "\n".join(out) + "\n"
