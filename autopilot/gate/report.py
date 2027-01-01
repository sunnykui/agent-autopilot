"""The owner's view: one daily report, a weekly global patrol, and notices merged into the report."""

from __future__ import annotations

import datetime
import posixpath
import statistics
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any

from autopilot.gate import checklist
from autopilot.gate.approvals import GIVE_COMMAND, SIGN_COMMAND, approve_command
from autopilot.gate.autonomy import shadow_lines
from autopilot.gate.brake import KEY as BRAKE
from autopilot.gate.claims import CLAIMED, UNKNOWN
from autopilot.gate.costs import costly as costly_calls
from autopilot.gate.doctor import HOST as DOCTOR_HOST
from autopilot.gate.doctor import KEY as DOCTOR
from autopilot.gate.flow import TicketFlow
from autopilot.gate.live import report_lines as live_lines
from autopilot.gate.report_render import (
    ALERT,
    NO_DATA,
    OK,
    PLAIN,
    WARN,
    Metric,
    Module,
    Page,
    Section,
    Table,
    render_html,
    render_text,
    section,
)  # fmt: skip
from autopilot.gate.retro import GIVEN, LESSON, RETRO, numbers, stored_lesson
from autopilot.gate.routines import KEY as ROUTINE
from autopilot.kernel import locks
from autopilot.kernel.interfaces import Notice, Notifier
from autopilot.kernel.ledger import Event, EventKind, Ledger
from autopilot.kernel.redact import redact
from autopilot.kernel.states import State

NOTICE = "notice"
REPORTS = "reports"
WEEK = 7 * 86400
DAY = 86400
EXPECTED_GAIN = 0.25  # a proposal says it cuts its number by a quarter; below that it did not help
MIN_TICKETS = 3  # fewer finished tickets than this: no conclusion either way
STREAK = 10
NORMAL_REWORK = 1  # a ticket sent back this often or less did what review is for: it says nothing
STUCK_KINDS = (("failed acceptance", "failed acceptance"), ("does not converge", "review does not converge"))
STUCK_PATHS = 8  # touched paths listed per stuck ticket
LONG_WAIT_HOURS = 4  # a wait for a resource (a login, a tool) longer than this is news in the daily report
COST_FACTOR, COST_MIN_TICKETS = 5.0, 5  # a ticket costing this many times its repository's median is flagged,
COST_FLOOR_USD = 1.0  # ... and only above this much: a cheap ticket doubling its price is no finding
_FAULT_PREFIXES = (
    "unexpected ", "code host", "could not publish", "the outcome of merging", "the code host refused",
    "merge refused", "work room failed", "test runs failed", "reviewer ", "cannot be withdrawn", "needs ",
    "pull request #",
)  # fmt: skip
TOP = 3  # tickets in each "most rework" and "slowest" list
MAX_LESSONS_SHOWN = 8
MAX_DEFERRED = 6  # tickets with deferred follow-ups
MAX_DEFERRED_ITEMS = 3  # follow-ups shown per ticket
MAX_NOTICE_SUBJECTS = 15
MAX_NOTICE_ITEMS = 3  # notices shown per subject
LEAK_DAYS, LEAK_WEEKS = 7, 4  # a merge is judged once it is this many days old; merges of this many weeks count
MAX_LEAKS = 6  # leaked tickets named in the patrol
MAX_BURNING = 5  # tickets listed that spent money and never opened a pull request
MAX_FINISHED = 40  # tickets listed as finished in the last day
DEFERRED = "deferred_followups"  # a ticket's follow-ups the review let wait (a list of strings; absent: none)
FOLLOWUPS = "followups"  # a ticket's follow-ups its merged pull request left (a list of short strings; absent: none)
STUCK_DEFERRED = "stuck_deferred_followup"  # the gate's decision when deferred follow-ups did not converge
BENCHED = "agent_benched"  # the gate's decision when it stops using a model for a while
MAX_BENCHED = 8
HEALTH_WAIT_HOURS = 12  # a ticket waiting for a resource this long
STALE_CLAIM_HOURS = 2  # another host's claim without a heartbeat this long
MAX_HEALTH = 20
MAX_GIVEN = 10  # lesson ids read from one writer round's record

SEGMENTS = {"write": "写手", "tests": "测试", "review": "审查", "ci": "CI", "waiting": "等待（人/资源）",
            "deliver": "合并到线上验收"}  # fmt: skip
SENT_BACK = {"review": "审查", "tests": "测试", "ci": "CI", "main_flow": "主流程", "patch_gate": "补丁闸门"}
CATEGORIES = {"correctness": "正确性", "tests": "测试", "scope": "范围", "edge_cases": "边界情况",
              "complexity": "复杂度", "security": "安全"}  # fmt: skip
ASK_NAMES = {"approval": "审批", "system fault": "系统故障", "stuck work": "未收敛"}
STUCK_NAMES = {"failed acceptance": "线上验收失败", "review does not converge": "审查不收敛"}
OUTCOMES = {"closed": "已交付", "released": "已释放（不再处理）", "exhausted": "轮次用尽，等你"}
OWNER_HEADERS = ("工单/批次", "为什么需要你", "等待时长", "处理命令")
SIGN_NOTE = f"签名方法：运行处理命令，在你自己的设备上签名它打印的文本（{SIGN_COMMAND}），再运行 {GIVE_COMMAND}"
_STAGES = {
    State.CLAIMED: "writing", State.RUNNING: "writing", State.PUBLISHED: "ci", State.ENQUEUED: "ci",
    State.MERGED: "verify", State.DEPLOYED: "verify", State.VERIFIED: "verify", State.ROLLED_BACK: "verify",
    State.REVERTING: "verify", State.ELIGIBLE: "queued", State.WAITING_RESOURCE: "queued",
    State.WAITING_HUMAN: "owner", State.EXHAUSTED: "owner",
}  # fmt: skip

Row = tuple[str, ...]


@dataclass
class Digest:
    """A notifier that keeps every notice once in the ledger and sends only urgent ones right away."""

    ledger: Ledger
    inner: Notifier
    name: str = "digest"
    _seen: set[str] | None = field(default=None, repr=False)

    def notify(self, notice: Notice) -> None:
        if self._seen is not None and notice.dedupe_key in self._seen:
            return
        notice = Notice(notice.dedupe_key, redact(notice.title), redact(notice.body), notice.urgent,
                        html=redact(notice.html))  # fmt: skip
        with locks.held(self.ledger.lock_path("notice")):
            self._seen = {str(e.payload.get("key")) for e in _notices(self.ledger)}
            if notice.dedupe_key in self._seen:
                return
            if notice.urgent:
                self.inner.notify(notice)  # sent before it is recorded: a crash between repeats it, never loses it
            self.ledger.record(
                EventKind.GATE_DECISION, None,
                {"gate": NOTICE, "key": notice.dedupe_key, "title": notice.title, "body": notice.body[:2000],
                 "urgent": notice.urgent},
            )  # fmt: skip
            self._seen.add(notice.dedupe_key)


@dataclass
class Fanout:
    """Several channels as one: every channel gets the notice, and a failing one does not keep it from..."""

    channels: tuple[Notifier, ...]
    name: str = "fanout"

    def notify(self, notice: Notice) -> None:
        failure: Exception | None = None
        for channel in self.channels:
            try:
                channel.notify(notice)
            except Exception as error:  # noqa: BLE001 - the other channels still get it
                failure = failure or error
        if failure is not None:
            raise failure


def _notices(ledger: Ledger) -> list[Event]:
    return [e for e in ledger.events(kind=EventKind.GATE_DECISION) if e.payload.get("gate") == NOTICE]


@dataclass
class Reports:
    ledger: Ledger
    flow: TicketFlow
    channel: Notifier  # the real channel, not the digest
    clock: Callable[[], float] = time.time
    pin_days: int = 3
    hour: int = 9  # local hour after which the day's report goes out
    weekday: int = 0  # the patrol runs with the report of this day (0 = Monday)
    # repo, since -> its tickets whose merge was reverted since then (None: the history could not be read)
    reverts: Callable[[str, float], set[str] | None] | None = None

    def run_once(self) -> None:
        """Send the daily report (and on the patrol day the weekly patrol) once, after ``hour``."""
        now = self.clock()
        local = time.localtime(now)
        if local.tm_hour < self.hour:
            return
        day = time.strftime("%Y-%m-%d", local)
        sent = self.ledger.facts(REPORTS)
        if sent.get("daily") != day:
            if sent.get("due_day") != day:
                self.ledger.record(EventKind.FACT, REPORTS, {"due_day": day, "due_upto": self._last_seq()})
                sent = self.ledger.facts(REPORTS)
            upto = _int(sent.get("due_upto"))
            page = self.daily_page(upto=upto)
            self.channel.notify(Notice(f"daily:{day}", page.title, render_text(page), False, html=render_html(page)))
            self.ledger.record(EventKind.FACT, REPORTS, {"daily": day, "daily_seq": upto})
        patrol_day = (datetime.date.fromisoformat(day) - datetime.timedelta((local.tm_wday - self.weekday) % 7))
        if str(sent.get("weekly") or "") < patrol_day.isoformat():
            page = self.weekly_page(record=True, period=day)
            self.channel.notify(Notice(f"weekly:{day}", page.title, render_text(page), False, html=render_html(page)))
            self.ledger.record(EventKind.FACT, REPORTS, {"weekly": day, "weekly_at": now})

    # -- the daily report ----------------------------------------------------

    def daily(self, *, upto: int | None = None) -> str:
        """The report as of now, as text; notices after the last report (up to ``upto``)."""
        return render_text(self.daily_page(upto=upto))

    def daily_page(self, *, upto: int | None = None) -> Page:
        """The report as of now: what waits for the owner, the numbers, delivery, self-evolution and anomalies."""
        now = self.clock()
        since_seq = _int(self.ledger.facts(REPORTS).get("daily_seq"))
        window = (since_seq, upto if upto is not None else self._last_seq())
        pinned, waiting = self._waiting(now)
        waiting += self._checklist_due(now)
        waiting += self._brakes(now)
        asks = len(pinned) + len(waiting)
        health = self._health(now)
        date = time.strftime("%Y-%m-%d", time.localtime(now))
        delivered = len(self._closed_within(now - DAY, now))
        handed_off = len(self._handed_off_within(now - DAY, now))
        parts = (
            [f"交接验收 {handed_off} 单"] * bool(handed_off)
            + [f"待你处理 {asks} 项"] * bool(asks)
            + [f"系统异常 {len(health)} 项"] * bool(health)
        )
        title = f"{date} · 24h 交付 {delivered} 单 · " + (" · ".join(parts) or "无需你介入")
        if not asks and health:
            banner, tone = f"⚠️ 有 {len(health)} 项系统异常需要你看一下（不用签名），见 ①", WARN
        elif not asks:
            banner, tone = "✅ 今日系统全自动平稳运行，无需你介入", OK
        elif pinned:
            banner = (f"⛔ 有 {asks} 项等你处理，其中 {len(pinned)} 项已等超过 {self.pin_days} 天"
                      "（保持安全，不会默认批准）")  # fmt: skip
            tone = ALERT
        else:
            banner, tone = f"⚠️ 有 {asks} 项等你处理，见下表", WARN
        mine: list[Section] = []
        if pinned:
            mine.append(section(f"等你超过 {self.pin_days} 天（保持安全，不会默认批准）", table=_owner_table(pinned)))
        signs = any("approve ask" in row[-1] for row in pinned + waiting)
        note = SIGN_NOTE if signs else ""
        mine.append(section(f"等你处理（{len(waiting)} 项）", table=_owner_table(waiting), note=note))
        if health:
            mine.append(section("系统异常（不用签名，需要你看一下）", health))
        stopped = self._intake_stopped()
        if stopped:
            mine.append(section("暂停接新单", stopped))
        lesson_lines = self._lessons(now - DAY) or ["近 24h 没有新教训"]
        modules = (
            Module("① 需你处理的事项", tuple(mine)),
            Module("② 各仓库交付与流转", (
                section("各仓库明细", table=Table(
                    ("仓库", "24h 关闭", "7d 关闭", "编写中", "等 CI/合并", "等上线验收", "排队/等资源", "等你",
                     "7d 花费 USD"), tuple(self._repo_rows(now)))),
                section("过去 24h 结束的工单", table=Table(
                    ("工单", "标题", "结果", "PR", "耗时", "写手轮数", "花费 USD"), tuple(self._finished(now)))),
                section("站点行为验证（近 7 日，合并后在真实浏览器里按工单用例检查）",
                        live_lines(self.ledger, now - WEEK), empty="近 7 日没有做过（仓库未配置 acceptance.live）"),
            )),  # fmt: skip
            Module("③ 自进化与流程优化", (
                section("新增实战教训（近 24h）", [*lesson_lines, self._reuse(now)]),
                section("Checklist 规则演进", self._checklist_state(now)),
                section("自动收敛的延后项（近 7 日）", self._deferred(now), empty="近 7 日没有自动延后的事项"),
                section("已合并 PR 留下的后续项（近 7 日）", self._followups(now), empty="近 7 日没有记录"),
                section("近 7 日瓶颈与优化建议", self._bottlenecks(now)),
                section("自动处置影子（近 24h，只记录不执行）", shadow_lines(self.ledger, now),
                        empty="近 24h 没有影子判定（autonomy.rules_auto / autonomy.owner_waits 为 off）"),
            )),  # fmt: skip
            Module("④ 异常、返工热点与成本预警", (
                section("烧钱无产出预警（近 7 日）", self._burning(now)),
                section(f"近 7 日返工最多 Top {TOP}", self._rework_top(now, slowest=False),
                        empty="没有写手超过 1 轮的工单"),
                section(f"近 7 日最慢 Top {TOP}", self._rework_top(now, slowest=True), empty=NO_DATA),
                section("近 7 日因线上验收失败或审查不收敛而交给你的工单", self._stuck(now)),
                section("等待与夹具故障", self._waits_and_faults(now)),
                section("被停用的模型（近 7 日）", self._benched(now), empty="近 7 日没有模型被停用"),
                section("近 7 日打扰归因与花费", self._numbers(now)),
                section("自上次日报以来的通知", self._notices_since(window)),
            )),  # fmt: skip
        )
        heading = f"Autopilot 日报 · {time.strftime('%Y-%m-%d %H:%M', time.localtime(now))}"
        return Page(title, heading, banner, tone, self._metrics(now), modules)

    def _checklist_due(self, now: float) -> list[Row]:
        """A repository's checklist batch, when one is ready and none was signed in the last month (SPEC §7)."""
        out: list[Row] = []
        for repo in sorted({e.repo for e in checklist.entries(self.ledger)}):
            last = checklist.last_batch_at(self.ledger, repo)
            if last is not None and now - last < checklist.BATCH_DAYS * DAY:
                continue  # signed this month: no need to count anything
            changes = checklist.batch(self.ledger, repo)
            if changes:
                why = (f"审批签名：本月 checklist 批次，{len(changes)} 项规则变更，一次签名全部生效："
                       f"{checklist.describe(changes)}")  # fmt: skip
                since = "从未签批" if last is None else f"上次签批 {_age(now - last)} 前"
                out.append((f"{repo} checklist 批次", why[:600], since, approve_command("checklist", repo)))
        return out

    def _waiting(self, now: float) -> tuple[list[Row], list[Row]]:
        """Rows (item, why the owner is needed, how long, what moves it); the first list waited over ``pin_days``."""
        pinned: list[Row] = []
        waiting: list[Row] = []
        for ticket in self.ledger.tickets(State.WAITING_HUMAN, State.EXHAUSTED):
            current = self.ledger.ticket(ticket)
            if self.flow.issue_gone(ticket):
                continue  # its issue was closed or taken from the owner: nothing here is the owner's to do
            moved = self.ledger.events(kind=EventKind.TICKET, ticket_id=ticket)[-1]
            why = str(moved.payload.get("reason", ""))[:300]
            facts = self.ledger.facts(ticket)
            wake = str(moved.payload.get("wake") or current.wake or "")
            need, command = _owner_need(ticket, current.state, wake, why, facts)
            item = f"{ticket} {str(facts.get('title') or '')[:60]}".strip()
            row = (item, f"{need}：{why}", _age(now - moved.ts), command)
            (pinned if now - moved.ts > self.pin_days * DAY else waiting).append(row)
        return pinned, waiting

    def _brakes(self, now: float) -> list[Row]:
        """Repositories whose merging the quality brake or the owner stopped (SPEC §6.5), read from the ledger."""
        out: list[Row] = []
        for repo in self._repos():
            facts = self.ledger.facts(f"{BRAKE}:{repo}")
            auto, hold = facts.get("auto"), facts.get("hold")
            mode = hold.get("mode") if isinstance(hold, dict) else ""
            if mode == "stop":
                at = _number(hold.get("at")) if isinstance(hold, dict) else 0.0
                out.append((f"{repo} 合并", "你手动暂停了合并", _age(now - at) if at else "—",
                            approve_command("brake-auto", repo)))  # fmt: skip
            elif isinstance(auto, dict) and auto.get("paused") is True and mode != "go":
                since = _number(auto.get("since")) or now
                out.append((f"{repo} 合并", f"质量刹车暂停了合并：{auto.get('reason', '')}", _age(now - since),
                            f"信号恢复后自动放行；要强制放行：{approve_command('brake-go', repo)}"))  # fmt: skip
        return out

    def _repos(self) -> list[str]:
        """The configured repositories and every repository the ledger has a ticket of."""
        found = {cfg.repo for cfg in self.flow.repos.values()}
        found.update(self.ledger.ticket_repo(t) for t in self.ledger.tickets())
        return sorted(found)

    def _metrics(self, now: float) -> tuple[Metric, ...]:
        """The headline numbers; one the ledger has nothing for says so."""
        day = self._closed_within(now - DAY, now)
        week = self._closed_within(now - WEEK, now)
        figures = [self._figures(ticket) for ticket, _ in week]
        runs = [_int(f.get("writer_runs")) for f in figures if _int(f.get("writer_runs")) > 0]
        if runs:
            once = sum(1 for r in runs if r == 1) / len(runs)
            rounds = f"平均写手 {statistics.mean(runs):.1f} 轮 · 近 7 日 {len(runs)} 单"
            first = Metric("一次过率", f"{once:.0%}", rounds, OK if once >= 0.5 else WARN)
        else:
            first = Metric("一次过率", NO_DATA, "近 7 日没有写手完成的结单")
        durations = [d for _, d in week]
        timing = (
            Metric("端到端耗时", f"中位 {_age(statistics.median(durations))}", f"P90 {_age(_p90(durations))} · 近 7 日")
            if durations
            else Metric("端到端耗时", NO_DATA, "近 7 日没有结单")
        )
        day_usd, day_unpriced = self._spent(now - DAY, now)
        week_usd, week_unpriced = self._spent(now - WEEK, now)
        priced = [_number(f.get("cost_usd")) for f in figures if "cost_usd" in f]
        per = f"单均结单 {statistics.mean(priced):.2f} USD" if priced else f"单均结单 {NO_DATA}"
        cost = Metric("24h 花费", f"{'至少 ' if day_unpriced else ''}{day_usd:.2f} USD",
                      f"近 7 日 {'至少 ' if week_unpriced else ''}{week_usd:.2f} USD · {per}")  # fmt: skip
        paused = self._brakes(now)
        blocking = [r for r in self._repos() if _doctor_blocks(self.ledger.facts(f"{DOCTOR}:{r}").get(DOCTOR))]
        health = Metric(
            "质量刹车 / 宿主机", f"{len(paused)} 仓暂停合并" if paused else "正常",
            f"体检 {len(blocking)} 仓有阻塞项" if blocking else "体检无阻塞项",
            ALERT if paused else WARN if blocking else OK,
        )  # fmt: skip
        return (Metric("24h 解决工单", f"{len(day)} 单", f"近 7 日 {len(week)} 单"), first, timing, cost, health)

    def _figures(self, ticket: str) -> dict[str, Any]:
        """The ticket's retrospective numbers: the recorded ones, else counted from its events now (no model)."""
        recorded = self.ledger.facts(ticket).get(RETRO)
        return recorded if isinstance(recorded, dict) else asdict(numbers(self.ledger, ticket))

    def _spent(self, start: float, end: float) -> tuple[float, int]:
        """Model cost in the window, and how many calls reported none (the cost is then a lower bound)."""
        costs = [e.payload.get("usd") for e in self.ledger.events(kind=EventKind.COST) if start <= e.ts <= end]
        return sum(_number(usd) for usd in costs), sum(1 for usd in costs if usd is None)

    def _repo_rows(self, now: float) -> list[Row]:
        """Per repository: closed in a day and a week, where its open tickets are, and the week's model cost."""
        repo_of = {t: self.ledger.ticket_repo(t) for t in self.ledger.tickets()}
        stages: dict[str, Counter[str]] = defaultdict(Counter)
        for ticket, repo in repo_of.items():
            stages[repo][_STAGES.get(self.ledger.ticket(ticket).state, "done")] += 1
        day = Counter(repo_of.get(t, "") for t, _ in self._closed_within(now - DAY, now))
        week = Counter(repo_of.get(t, "") for t, _ in self._closed_within(now - WEEK, now))
        spent: defaultdict[str, float] = defaultdict(float)
        for event in self.ledger.events(kind=EventKind.COST):
            if event.ts >= now - WEEK and event.ticket_id in repo_of:
                spent[repo_of[event.ticket_id]] += _number(event.payload.get("usd"))
        return [
            (repo, str(day[repo]), str(week[repo]), *(str(stages[repo][s]) for s in ("writing", "ci", "verify",
             "queued", "owner")), f"{spent[repo]:.2f}")
            for repo in self._repos()
        ]  # fmt: skip

    def _intake_stopped(self) -> list[str]:
        out = []
        for cfg in self.flow.repos.values():
            limit = (cfg.limits or self.flow.limits).max_published_open
            count = self.ledger.published_open(cfg.repo)
            if count >= limit:
                out.append(f"{cfg.repo}：已推送但未关闭的工单 {count} 个（上限 {limit}），暂停接新单")
        return out

    def _finished(self, now: float) -> list[Row]:
        """Tickets that ended in the last day: delivered, handed off for acceptance, given back, or out of rounds."""
        out: list[Row] = []
        handed_off = self._handed_off_tickets()
        for event in self.ledger.events(kind=EventKind.TICKET):
            to = str(event.payload.get("to"))
            if to not in OUTCOMES or not now - DAY <= event.ts <= now:
                continue
            ticket = str(event.ticket_id)
            first = self.ledger.events(kind=EventKind.TICKET, ticket_id=ticket)[0]
            facts, figures = self.ledger.facts(ticket), self._figures(ticket)
            pull = str(facts.get("pull") or "")
            outcome = "已交接验收（待对端验收）" if to == "closed" and ticket in handed_off else OUTCOMES[to]
            out.append((ticket, str(facts.get("title") or "—")[:40], outcome, f"#{pull}" if pull else "—",
                        _age(event.ts - first.ts), str(_int(figures.get("writer_runs"))),
                        f"{_number(figures.get('cost_usd')):.2f}"))  # fmt: skip
        return out[-MAX_FINISHED:]

    def _lessons(self, start: float) -> list[str]:
        """Lessons the retrospectives learned since ``start``, newest last (model text: masked when rendered)."""
        out = []
        for event in self.ledger.events(kind=EventKind.FACT):
            raw = event.payload.get(LESSON)
            if event.ts >= start and isinstance(raw, dict) and stored_lesson(raw, str(raw.get("repo"))):
                kind = CATEGORIES.get(str(raw.get("category")), str(raw.get("category", "")))
                out.append(f"[{kind}] {raw.get('repo', '')} · {raw.get('scope') or '整个仓库'}："
                           f"{str(raw.get('text', ''))[:200]}")  # fmt: skip
        return out[-MAX_LESSONS_SHOWN:]

    def _checklist_state(self, now: float) -> list[str]:
        """How many checklist entries report or block now, and how often they were triggered this week."""
        entries = checklist.entries(self.ledger)
        status = Counter(e.status for e in entries)
        named = {e.id: e for e in entries}
        hits = relevant = 0
        per_entry: Counter[str] = Counter()
        for event in self.ledger.events(kind=EventKind.FACT):
            hit = event.payload.get("hit")
            of_entry = (event.ticket_id or "").startswith(checklist.PREFIX)
            entry_id = str(event.ticket_id)[len(checklist.PREFIX) :]
            if of_entry and isinstance(hit, dict) and event.ts >= now - WEEK and entry_id in named:  # still there
                hits += 1
                relevant += bool(hit.get("relevant"))
                per_entry[entry_id] += 1
        lines = [
            f"当前生效：报告级 {status[checklist.REPORT]} 条，阻断级 {status[checklist.BLOCK]} 条"
            f"（已退役 {status[checklist.RETIRED]} 条）",
            f"近 7 日命中 {hits} 次，其中 {relevant} 次被判为相关",
        ]
        for entry_id, count in per_entry.most_common(TOP):
            entry = named.get(entry_id)
            if entry is not None:
                lines.append(f"命中较多：[{CATEGORIES.get(entry.category, entry.category)}] {entry.repo} "
                             f"{entry.scope or '整个仓库'}（{count} 次）")  # fmt: skip
        return lines

    def _deferred(self, now: float) -> list[str]:
        """Follow-ups a ticket's review let wait, as last recorded this week, and how often they got stuck."""
        out = self._ticket_lists(now, DEFERRED)
        stuck = [e for e in self.ledger.events(kind=EventKind.GATE_DECISION)
                 if e.payload.get("decision") == STUCK_DEFERRED and e.ts >= now - WEEK]  # fmt: skip
        if stuck:
            names = sorted({str(e.ticket_id or e.payload.get("ticket") or "") for e in stuck} - {""})
            out.append(f"延后项未能收敛 {len(stuck)} 次：{', '.join(names[:MAX_DEFERRED])}")
        return out

    def _followups(self, now: float) -> list[str]:
        """Follow-ups the merged pull requests left (another part of the gate records them), as last recorded."""
        return self._ticket_lists(now, FOLLOWUPS)

    def _ticket_lists(self, now: float, key: str) -> list[str]:
        """One line per ticket whose fact ``key`` (a list of strings; anything else reads as none) was last..."""
        latest: dict[str, list[str]] = {}
        for event in self.ledger.events(kind=EventKind.FACT):
            if event.ticket_id is None or key not in event.payload:
                continue
            value = event.payload[key]
            items = [str(x) for x in value if isinstance(x, str) and x.strip()] if isinstance(value, list) else []
            latest.pop(event.ticket_id, None)  # the latest value wins, and moves the ticket to the end
            if items and event.ts >= now - WEEK:
                latest[event.ticket_id] = items
        out = []
        for ticket, items in list(latest.items())[-MAX_DEFERRED:]:
            more = f"（另 {len(items) - MAX_DEFERRED_ITEMS} 项）" if len(items) > MAX_DEFERRED_ITEMS else ""
            out.append(f"{ticket}：{'；'.join(x[:160] for x in items[:MAX_DEFERRED_ITEMS])}{more}")
        return out

    def _reuse(self, now: float) -> str:
        """How often writers were handed earlier lessons this week, from the record of each writer round."""
        rounds = total = 0
        ids: set[str] = set()
        for event in self.ledger.events(kind=EventKind.FACT):
            value = event.payload.get(GIVEN)
            if event.ticket_id is None or event.ts < now - WEEK or not isinstance(value, list):
                continue
            given = [x for x in value[:MAX_GIVEN] if isinstance(x, str) and x]
            rounds += bool(given)
            total += len(given)
            ids.update(given)
        more = f"（{len(ids)} 条不同教训，{rounds} 轮写手）" if total else ""
        return f"被写手复用次数（近 7 日）：{total} 次{more}"

    def _health(self, now: float) -> list[str]:
        """What fails with nobody watching: a routine that keeps failing, a ticket waiting for a resource f..."""
        out: list[str] = []
        names = dict.fromkeys(str(e.ticket_id) for e in self.ledger.events(kind=EventKind.FACT)
                              if str(e.ticket_id or "").startswith(f"{ROUTINE}:"))  # fmt: skip
        for key in names:
            state = self.ledger.facts(key).get(ROUTINE)
            if not isinstance(state, dict) or state.get("failing") is not True:
                continue
            since = _number(state.get("failing_since"))
            when = f"从 {time.strftime('%m-%d %H:%M', time.localtime(since))} 起" if since else "开始时间未记录"
            count = f"连续失败 {_int(state.get('failures'))} 次" if _int(state.get("failures")) else "失败次数未记录"
            code = f"（上次退出码 {state['last_exit']}）" if _int(state.get("last_exit")) else ""
            out.append(f"例行任务 {key[len(ROUTINE) + 1 :]} 失败中：{when}，{count}{code}")
        for ticket, seconds, reason in self._resource_waits(now, HEALTH_WAIT_HOURS):
            out.append(f"{ticket} 等资源已 {_age(seconds)}：{reason[:200]}")
        claims = getattr(self.flow, "claims", None)
        if claims is not None and callable(getattr(claims, "known", None)):
            for repo, found in sorted(claims.known().items()):  # this pass's reading only
                for issue, claim in sorted(found.items()):
                    if claim.host == claims.host or claim.state != CLAIMED:
                        continue
                    if claim.host == UNKNOWN:
                        out.append(f"{repo}#{issue} 的认领无法读取（不知道是哪台主机的）")
                    elif now - claim.heartbeat_at > STALE_CLAIM_HOURS * 3600:
                        pull = f"（PR #{claim.pull}）" if claim.pull else ""
                        age = _age(now - claim.heartbeat_at)
                        out.append(f"{repo}#{issue} 被主机 {claim.host} 认领，心跳已停 {age}{pull}")
        host = self.ledger.facts(DOCTOR_HOST).get(DOCTOR)
        problems = host.get("problems") if isinstance(host, dict) else None
        for problem in problems if isinstance(problems, list) else []:
            out.append(f"宿主机体检：{str(problem)[:200]}")
        return out[:MAX_HEALTH]

    def _benched(self, now: float) -> list[str]:
        """Models the gate stopped using this week (``agent_benched``), the latest per model and role."""
        latest: dict[tuple[str, str], dict[str, Any]] = {}
        for event in self.ledger.events(kind=EventKind.GATE_DECISION):
            if event.payload.get("decision") == BENCHED and event.ts >= now - WEEK:
                key = (str(event.payload.get("agent") or "?")[:40], str(event.payload.get("role") or "?")[:20])
                latest.pop(key, None)
                latest[key] = event.payload
        out = []
        for (agent, role), payload in list(latest.items())[-MAX_BENCHED:]:
            until, faults = payload.get("until"), payload.get("faults")
            if _number(until):
                when = time.strftime("%m-%d %H:%M", time.localtime(_number(until)))
                when += "（已恢复）" if _number(until) <= now else ""
            else:
                when = str(until or "未记录")[:40]
            count = len(faults) if isinstance(faults, list) else _int(faults)
            out.append(f"{agent}（{role}）：停用到 {when}" + (f"，故障 {count} 次" if count else ""))
        return out

    def _bottlenecks(self, now: float) -> list[str]:
        """The week's segment times, reviewers that always say the same, and the patrol's proposals."""
        tickets = self._week_segments(now - WEEK, now)
        totals: Counter[str] = Counter()
        for segments in tickets.values():
            totals.update(segments)
        whole = sum(totals.values())
        if whole > 0:
            parts = "，".join(f"{SEGMENTS.get(n, n)} {_age(s)}（{s / whole:.0%}）" for n, s in totals.most_common())
            top = totals.most_common(1)[0][0]
            lines = [f"耗时拆解（近 7 日结束的 {len(tickets)} 单合计）：{parts}", f"最慢环节：{SEGMENTS.get(top, top)}"]
        else:
            lines = [f"环节耗时拆解：{NO_DATA}（近 7 日没有结束的工单）"]
        lines += self._reviewer_streaks() or ["审查员：没有连续全过或全拒的异常"]
        proposals = self.ledger.facts("patrol").get("proposals")
        listed = [p for p in proposals if isinstance(p, dict)] if isinstance(proposals, list) else []
        if listed:
            lines.append(f"最近一次巡检建议（{listed[-1].get('period', '')}）：{listed[-1].get('text', '')}")
        lines += self._recheck(now)
        return lines

    def _rework_top(self, now: float, *, slowest: bool) -> list[str]:
        """The tickets active this week with the most writer rounds, or the longest time, and what held them up."""
        active = {str(e.ticket_id) for e in self.ledger.events(kind=EventKind.TICKET) if e.ts >= now - WEEK}
        figures = [(t, self._figures(t)) for t in sorted(active)]
        out = []
        if slowest:
            ranked = sorted((x for x in figures if _number(x[1].get("seconds_total")) > 0),
                            key=lambda x: -_number(x[1].get("seconds_total")))  # fmt: skip
            for ticket, f in ranked[:TOP]:
                seconds = {str(k): _number(v) for k, v in (f.get("seconds") or {}).items()}
                big = max(seconds, key=lambda k: seconds[k], default="")
                most = f"，最大环节 {SEGMENTS.get(big, big)} {_age(seconds[big])}" if big else ""
                out.append(f"{ticket}：总耗时 {_age(_number(f.get('seconds_total')))}{most}")
            return out
        ranked = sorted((x for x in figures if _int(x[1].get("writer_runs")) > 1),
                        key=lambda x: -_int(x[1].get("writer_runs")))  # fmt: skip
        for ticket, f in ranked[:TOP]:
            back = {str(k): _int(v) for k, v in (f.get("rework") or {}).items() if _int(v) > 0}
            found = {str(k): _int(v) for k, v in (f.get("defect_categories") or {}).items() if _int(v) > 0}
            why = "、".join(f"{SENT_BACK.get(k, k)} {v} 次" for k, v in sorted(back.items(), key=lambda x: -x[1]))
            kinds = "、".join(f"{CATEGORIES.get(k, k)} {v}" for k, v in sorted(found.items(), key=lambda x: -x[1]))
            out.append(f"{ticket}：写手 {_int(f.get('writer_runs'))} 轮、审查 {_int(f.get('review_rounds'))} 轮"
                       + (f"；退回：{why}" if why else "") + (f"；高危发现：{kinds}" if kinds else ""))  # fmt: skip
        return out

    def _waits_and_faults(self, now: float) -> list[str]:
        waits = self._long_resource_waits(now)
        faults = sum(1 for e in self.ledger.events(kind=EventKind.FACT)
                     if e.ts >= now - WEEK and e.ticket_id and e.payload.get("acceptance_error"))  # fmt: skip
        return [f"超过 {LONG_WAIT_HOURS} 小时的资源等待：{len(waits)} 单（不需要你审批）", *waits,
                f"线上验收夹具故障（fixture fault）近 7 日：{faults} 次"]  # fmt: skip

    def _notices_since(self, window: tuple[int, int]) -> list[str]:
        grouped: dict[str, list[str]] = defaultdict(list)
        for event in _notices(self.ledger):
            if not window[0] < event.seq <= window[1]:
                continue
            title = str(event.payload.get("title", ""))
            subject, _, rest = title.partition(": ")
            mark = "（紧急）" if event.payload.get("urgent") else ""  # sent at once only if the mailer takes urgent
            first = str(event.payload.get("body", "")).splitlines()[0:1]
            grouped[subject].append(f"· {mark}{rest or title}：{(first[0] if first else '')[:240]}")
        out = []
        for subject, items in list(grouped.items())[:MAX_NOTICE_SUBJECTS]:
            more = [f"· 另 {len(items) - MAX_NOTICE_ITEMS} 条"] if len(items) > MAX_NOTICE_ITEMS else []
            out.append("\n".join([subject, *items[:MAX_NOTICE_ITEMS], *more]))
        if len(grouped) > MAX_NOTICE_SUBJECTS:
            out.append(f"另有 {len(grouped) - MAX_NOTICE_SUBJECTS} 个对象的通知未列出")
        return out

    def _numbers(self, now: float) -> list[str]:
        durations = [d for _, d in self._closed_within(now - WEEK, now)]
        actions = self._owner_actions(now - WEEK)
        recent = [e.payload for e in self.ledger.events(kind=EventKind.COST) if e.ts >= now - WEEK]
        costs = [payload.get("usd") for payload in recent]
        cost = sum(_number(usd) for usd in costs)
        unpriced = sum(1 for usd in costs if usd is None)
        estimated = sum(_number(p.get("usd")) for p in recent if p.get("cost_source") == "list_price")
        lines = [f"近 7 日关闭工单：{len(durations)} 单"]
        if durations:
            lines.append(f"从 Issue 到线上验收通过：中位 {_age(statistics.median(durations))}，"
                         f"P90 {_age(_p90(durations))}")  # fmt: skip
        lines.append(f"你的操作：{actions} 次（目标：每周不超过 2 次）")
        auto_actions = self._automated_actions(now - WEEK)
        if auto_actions:
            lines.append(f"自动化代签：{auto_actions} 次（不计入人工打扰）")
        asks = self._owner_asks(now - WEEK)
        if asks:
            parts = "、".join(f"{ASK_NAMES[name]} {asks[name]}" for name in ASK_CAUSES if asks.get(name))
            lines.append(f"叫你 {sum(asks.values())} 次：{parts}（系统故障是网关自己要修的，不算审批）")
        else:
            lines.append("叫你 0 次")
        partial = f"（至少：{unpriced} 次模型调用未报告花费）" if unpriced else ""
        guess = f"（其中 {estimated:.2f} USD 按公开价估算）" if estimated else ""
        lines.append(f"模型花费：{cost:.2f} USD{guess}{partial}")
        return lines

    def _owner_asks(self, start: float) -> Counter[str]:
        """Every time in the window that the owner was called in, by cause (SPEC §2: the measure of autonomy)."""
        out: Counter[str] = Counter()
        for event in self.ledger.events(kind=EventKind.TICKET):
            if event.ts >= start and event.payload.get("to") in ("waiting_human", "exhausted"):
                out[ask_cause(str(event.payload.get("wake") or ""), str(event.payload.get("reason", "")),
                              str(event.payload.get("to")))] += 1  # fmt: skip
        return out

    def _slot_seconds(self, start: float, end: float) -> dict[str, float]:
        """Seconds each ticket held an execution slot (claimed or running) inside the window."""
        out: dict[str, float] = defaultdict(float)
        held: dict[str, float] = {}
        for event in self.ledger.events(kind=EventKind.TICKET):
            ticket, ts = str(event.ticket_id), event.ts
            if ticket in held:
                out[ticket] += max(0.0, min(ts, end) - max(held.pop(ticket), start))
            if event.payload.get("to") in ("claimed", "running"):
                held[ticket] = ts
        for ticket, since in held.items():
            out[ticket] += max(0.0, end - max(since, start))
        return out

    def _burning(self, now: float) -> list[str]:
        """Slot hours spent against what came out, and money spent on tickets that never made a candidate."""
        start = now - WEEK
        hours = sum(self._slot_seconds(start, now).values()) / 3600
        delivered = len(self._closed_within(start, now))
        spent: defaultdict[str, float] = defaultdict(float)
        tickets = set(self.ledger.tickets())  # cost is also booked under ids that are no ticket (the memory dream)
        for event in self.ledger.events(kind=EventKind.COST):
            if event.ts >= start and event.ticket_id in tickets:
                spent[str(event.ticket_id)] += _number(event.payload.get("usd"))
        wasted = {t: usd for t, usd in spent.items() if usd > 0 and not self._made_candidate(t)}
        out = [f"占用执行槽 {hours:.1f} 小时，交付 {delivered} 单"]
        if hours >= 1 and delivered == 0:
            out[0] += "  ← 只烧钱没产出"
        if wasted:
            out.append(f"{len(wasted)} 个工单花了模型费用却始终没开出 PR：共 {sum(wasted.values()):.2f} USD"
                       "  ← 只烧钱没产出")  # fmt: skip
            dear = sorted(((t, usd) for t, usd in wasted.items() if usd >= COST_FLOOR_USD), key=lambda x: -x[1])
            for ticket, usd in dear[:MAX_BURNING]:
                out.append(f"{ticket}：{usd:.2f} USD，至今没有 PR（现在 {self.ledger.ticket(ticket).state.value}）")
        return out

    def _leaks(self, now: float) -> list[str]:
        """SPEC §2: of the merges old enough to judge, how many were reverted, reopened or failed the live check
        within ``LEAK_DAYS`` of merging. A ticket counts once, from its first merge (later merges are its fixes)."""
        newest, oldest = now - LEAK_DAYS * DAY, now - (LEAK_DAYS + LEAK_WEEKS * 7) * DAY
        merged: dict[str, float] = {}
        for event in self.ledger.events(kind=EventKind.TICKET):
            if event.payload.get("to") == "merged" and event.ticket_id is not None:
                merged.setdefault(event.ticket_id, event.ts)
        judged = {t: at for t, at in merged.items() if oldest <= at <= newest}
        if not judged:
            return [f"还没有已满 {LEAK_DAYS} 天的合并"]
        causes: dict[str, list[str]] = defaultdict(list)
        for ticket, at in judged.items():
            for event in self.ledger.events(ticket_id=ticket):
                if not at < event.ts <= at + LEAK_DAYS * DAY:
                    continue
                if event.kind is EventKind.FACT and event.payload.get("acceptance_failed"):
                    causes[ticket].append("线上验收失败")
                elif event.kind is EventKind.TICKET and event.payload.get("reopened"):
                    causes[ticket].append("重新打开")
        repos = {t: self.ledger.ticket_repo(t) for t in judged}
        unread = []
        for repo in sorted(set(repos.values())):
            found = self.reverts(repo, oldest) if self.reverts is not None else None
            if found is None:
                unread.append(repo)
            for ticket in sorted((found or set()) & set(judged)):
                causes[ticket].append("被回滚")
        kinds = Counter(cause for found_ in causes.values() for cause in dict.fromkeys(found_))
        split = "、".join(f"{name} {count}" for name, count in kinds.most_common())
        out = [f"已满 {LEAK_DAYS} 天的合并 {len(judged)} 单，漏出 {len(causes)} 单"
               f"（{len(causes) / len(judged):.0%}）" + (f"：{split}" if split else "")]  # fmt: skip
        if len(set(repos.values())) > 1:
            for repo in sorted(set(repos.values())):
                mine = [t for t in judged if repos[t] == repo]
                out.append(f"{repo}：{sum(1 for t in mine if t in causes)}/{len(mine)}")
        latest = sorted(causes, key=lambda t: -judged[t])[:MAX_LEAKS]
        out += [f"{t}：{'、'.join(dict.fromkeys(causes[t]))}" for t in latest]
        if unread:
            out.append(f"回滚记录读不到（{'、'.join(unread)}）：这些仓库的数字是下限")
        return out

    def _made_candidate(self, ticket: str) -> bool:
        return any(e.payload.get("to") in ("published", "merged") for e in
                   self.ledger.events(kind=EventKind.TICKET, ticket_id=ticket))  # fmt: skip

    def _long_resource_waits(self, now: float) -> list[str]:
        """Tickets that have waited for a resource for hours on one cause. A short wait is a normal refresh."""
        return [f"{ticket}［已等 {_age(seconds)}］：{reason[:300]}"
                for ticket, seconds, reason in self._resource_waits(now, LONG_WAIT_HOURS)]  # fmt: skip

    def _resource_waits(self, now: float, hours: float) -> list[tuple[str, float, str]]:
        """(ticket, seconds, reason) of each ticket waiting for a resource longer than ``hours`` on one cause."""
        out = []
        for ticket in self.ledger.tickets(State.WAITING_RESOURCE):
            events = self.ledger.events(kind=EventKind.TICKET, ticket_id=ticket)
            last = events[-1]
            cause = _cause(str(last.payload.get("reason", "")))
            since = last.ts
            for event in reversed(events[:-1]):
                target = event.payload.get("to")
                if target == "waiting_resource" and _cause(str(event.payload.get("reason", ""))) == cause:
                    since = event.ts
                elif target not in ("claimed", "running", "waiting_resource"):
                    break
            if now - since > hours * 3600:
                out.append((ticket, now - since, str(last.payload.get("reason", ""))))
        return out

    def _stuck(self, now: float) -> list[str]:
        """Tickets that went to the owner in the last 7 days because acceptance failed or review did not co..."""
        latest: dict[str, tuple[Event, str]] = {}
        for event in self.ledger.events(kind=EventKind.TICKET):
            if event.ticket_id is None or event.ts < now - WEEK or event.payload.get("to") != "waiting_human":
                continue
            reason = str(event.payload.get("reason", ""))
            kind = next((name for word, name in STUCK_KINDS if word in reason), None)
            if kind is not None:
                latest[event.ticket_id] = (event, kind)
        out: list[str] = []
        folders: Counter[str] = Counter()
        for ticket, (event, kind) in sorted(latest.items(), key=lambda item: item[1][0].seq):
            paths = self._touched(ticket)
            folders.update({posixpath.dirname(p) or "." for p in paths})
            when = time.strftime("%m-%d %H:%M", time.localtime(event.ts))
            line = f"{ticket}［{STUCK_NAMES[kind]}，{when}］：{redact(str(event.payload.get('reason', '')))[:240]}"
            if paths:
                more = f"（另 {len(paths) - STUCK_PATHS} 个）" if len(paths) > STUCK_PATHS else ""
                line += f"\n涉及文件：{', '.join(paths[:STUCK_PATHS])}{more}"
            out.append(line)
        repeated = [f"{folder}（{n}）" for folder, n in folders.most_common(5) if n > 1]
        if repeated:
            out.append(f"在多张工单里出现的目录：{', '.join(repeated)}")
        return out

    def _touched(self, ticket: str) -> list[str]:
        """The paths a ticket's change touches, from the gate's mirror; none when it cannot be read."""
        facts = self.ledger.facts(ticket)
        if not facts.get("head") or not facts.get("base"):
            return []
        try:
            mirror = self.flow.mirrors(self.ledger.ticket_repo(ticket))
            return sorted(c.path for c in mirror.changes(str(facts["base"]), mirror.tree_of(str(facts["head"]))))
        except Exception:  # noqa: BLE001 - a report never fails on one ticket's history
            return []

    def _handed_off_tickets(self) -> set[str]:
        """Tickets closed locally only because acceptance was handed off to another host."""
        handed: set[str] = set()
        for event in self.ledger.events(kind=EventKind.GATE_DECISION):
            if (
                event.payload.get("gate") == "claims"
                and event.payload.get("decision") == "handed_off_to_acceptance"
                and event.ticket_id is not None
            ):
                handed.add(str(event.ticket_id))
        for event in self.ledger.events(kind=EventKind.TICKET):
            if (
                event.payload.get("to") == "closed"
                and event.payload.get("reason") == "merged; handed to the host that runs the acceptance"
                and event.ticket_id is not None
            ):
                handed.add(str(event.ticket_id))
        return handed

    def _handed_off_within(self, start: float, end: float) -> list[str]:
        handed = self._handed_off_tickets()
        return [
            str(event.ticket_id)
            for event in self.ledger.events(kind=EventKind.TICKET)
            if event.payload.get("to") == "closed"
            and start <= event.ts <= end
            and event.ticket_id is not None
            and str(event.ticket_id) in handed
        ]

    def _closed_within(self, start: float, end: float) -> list[tuple[str, float]]:
        handed = self._handed_off_tickets()
        out = []
        for event in self.ledger.events(kind=EventKind.TICKET):
            if event.payload.get("to") == "closed" and start <= event.ts <= end:
                if event.ticket_id is not None and str(event.ticket_id) in handed:
                    continue
                first = self.ledger.events(kind=EventKind.TICKET, ticket_id=event.ticket_id)[0]
                out.append((str(event.ticket_id), event.ts - first.ts))
        return out

    def _owner_actions(self, start: float) -> int:
        """Signed human approvals, plus pull requests the owner merged by hand (SPEC §2)."""
        approvals = sum(
            1 for e in self.ledger.events(kind=EventKind.HUMAN_ACTION)
            if e.ts >= start and e.payload.get("action") == "approval" and not e.payload.get("automated")
        )  # fmt: skip
        merged_by_hand = sum(
            1 for e in self.ledger.events(kind=EventKind.TICKET)
            if e.ts >= start and e.payload.get("to") == "merged" and e.payload.get("by_owner")
        )  # fmt: skip
        return approvals + merged_by_hand

    def _automated_actions(self, start: float) -> int:
        """Signed approvals marked as submitted by an automated proxy rather than the owner directly."""
        return sum(
            1 for e in self.ledger.events(kind=EventKind.HUMAN_ACTION)
            if e.ts >= start and e.payload.get("action") == "approval" and bool(e.payload.get("automated"))
        )  # fmt: skip

    def _last_seq(self) -> int:
        events = self.ledger.events()
        return events[-1].seq if events else 0

    # -- the weekly patrol ---------------------------------------------------

    def weekly(self, *, record: bool = False, period: str = "") -> str:
        """The patrol as text; with ``record`` its proposal is kept to be checked a week later."""
        return render_text(self.weekly_page(record=record, period=period))

    def weekly_page(self, *, record: bool = False, period: str = "") -> Page:
        now = self.clock()
        tickets = self._week_segments(now - WEEK, now)
        totals: Counter[str] = Counter()
        for segments in tickets.values():
            totals.update(segments)
        whole = sum(totals.values())
        proposal: dict[str, Any] | None = None
        rows: list[Row] = []
        causes: list[str] = []
        proposed: list[str] = []
        if whole > 0:
            rows = [(SEGMENTS.get(name, name), _age(seconds), f"{seconds / whole:.0%}")
                    for name, seconds in totals.most_common()]  # fmt: skip
            biggest = [name for name, _ in totals.most_common(2)]
            causes = self._causes(set(tickets), now - WEEK)
            proposal = self._propose(biggest[0], tickets, now, causes)
            if proposal is not None:
                name = SEGMENTS.get(proposal["segment"], proposal["segment"])
                proposed = [proposal["text"], f"衡量：每单{name}耗时中位数，现为 {_age(proposal['baseline'])}；"
                            f"预期下降 {EXPECTED_GAIN:.0%} 或更多"]  # fmt: skip
        date = time.strftime("%Y-%m-%d", time.localtime(now))
        rechecked = self._recheck(now)
        if whole > 0:
            top = totals.most_common(1)[0]
            banner = f"本周最慢环节：{SEGMENTS.get(top[0], top[0])}（占 {top[1] / whole:.0%}）"
        else:
            banner = "近 7 日没有结束的工单，暂无环节耗时"
        modules = (
            Module("① 瓶颈与优化建议", (
                section("时间去向", table=Table(("环节", "合计耗时", "占比"), tuple(rows)), empty=NO_DATA),
                section("反复出现的原因", causes, empty="没有记录到"),
                section("本周建议（只针对最大环节）", proposed, empty="无：最大环节没有反复出现的原因"),
                section("早前建议复核（同一指标）", rechecked),
            )),  # fmt: skip
            Module("② 异常与热点", (
                section(f"漏出缺陷率（近 {LEAK_WEEKS} 周里已满 {LEAK_DAYS} 天的合并，SPEC §2）", self._leaks(now)),
                section("成本远高于本仓库常态的工单", self._costly(now)),
                section("成本远高于同环节常态的模型调用（谁、在哪一步）", self._costly_calls(now)),
                section("卡点热点：线上验收失败或审查不收敛（近 7 日）", self._stuck(now)),
                section("需要关注的审查员（SPEC §5.3）", self._reviewer_streaks()),
                section(f"返工最多 Top {TOP}", self._rework_top(now, slowest=False), empty="没有写手超过 1 轮的工单"),
                section(f"最慢 Top {TOP}", self._rework_top(now, slowest=True), empty=NO_DATA),
            )),  # fmt: skip
            Module("③ 自进化", (
                section("新增实战教训（近 7 日）",
                        [*(self._lessons(now - WEEK) or ["近 7 日没有新教训"]), self._reuse(now)]),
                section("Checklist 规则演进", self._checklist_state(now)),
                section("自动收敛的延后项（近 7 日）", self._deferred(now), empty="近 7 日没有自动延后的事项"),
                section("已合并 PR 留下的后续项（近 7 日）", self._followups(now), empty="近 7 日没有记录"),
            )),  # fmt: skip
        )
        if record and proposal is not None:
            proposal["period"] = period or date
            earlier = self.ledger.facts("patrol").get("proposals")
            kept = (
                [p for p in earlier if isinstance(p, dict) and p.get("period") != proposal["period"]]
                if isinstance(earlier, list)
                else []
            )
            self.ledger.record(EventKind.FACT, "patrol", {"proposals": [*kept, proposal][-20:]})
        return Page(f"{date} · 近 7 日完成 {len(tickets)} 单", f"Autopilot 周巡检 · {date}", banner, PLAIN,
                    self._metrics(now), modules)  # fmt: skip

    def _week_segments(self, start: float, end: float) -> dict[str, dict[str, float]]:
        """Segment seconds of each ticket finished in the window: the retrospective's numbers, plus the tim..."""
        out: dict[str, dict[str, float]] = {}
        for event in self.ledger.events(kind=EventKind.TICKET):
            if event.payload.get("to") not in ("closed", "exhausted", "released") or not start <= event.ts <= end:
                continue
            ticket = str(event.ticket_id)
            retro = self.ledger.facts(ticket).get(RETRO)
            seconds = retro.get("seconds") if isinstance(retro, dict) else None
            segments = {str(k): float(v) for k, v in (seconds or {}).items() if isinstance(v, (int, float))}
            merged = [e.ts for e in self.ledger.events(kind=EventKind.TICKET, ticket_id=ticket)
                      if e.payload.get("to") == "merged"]  # fmt: skip
            if merged and event.payload.get("to") == "closed":
                segments["deliver"] = event.ts - merged[-1]
            out[ticket] = segments
        return out

    def _causes(self, tickets: set[str], start: float) -> list[str]:
        waits: Counter[str] = Counter()
        rework: Counter[str] = Counter()
        defects: Counter[str] = Counter()
        for ticket in tickets:
            for event in self.ledger.events(kind=EventKind.TICKET, ticket_id=ticket):
                if event.payload.get("to") in ("waiting_human", "waiting_resource"):
                    waits[_cause(str(event.payload.get("reason", "")))] += 1
            retro = self.ledger.facts(ticket).get(RETRO)
            if isinstance(retro, dict):
                sent_back = {str(k): int(v) for k, v in (retro.get("rework") or {}).items() if int(v) > 0}
                if sum(sent_back.values()) > NORMAL_REWORK:  # one rework and then approval is not a finding
                    rework.update(sent_back)
                    defects.update({str(k): int(v) for k, v in (retro.get("defect_categories") or {}).items()})
        out = [f"等待「{reason}」{n} 次" for reason, n in waits.most_common(3) if n > 1]
        out += [f"被{SENT_BACK.get(reason, reason)}退回 {n} 次" for reason, n in rework.most_common(3) if n > 1]
        out += [f"审查发现「{CATEGORIES.get(c, c)}」{n} 次" for c, n in defects.most_common(3) if n > 1]
        return out

    def _propose(
        self, segment: str, tickets: Mapping[str, Mapping[str, float]], now: float, causes: Sequence[str]
    ) -> dict[str, Any] | None:
        """One improvement for the largest segment, or none: time spent writing or reviewing with no cause..."""
        values = [t.get(segment, 0.0) for t in tickets.values()]
        if segment in ("write", "review") and not causes:
            return None
        cause = next(iter(causes), "没有突出的单一原因")
        text = {
            "waiting": f"缩短最常见的等待（{cause}）：让它等的资源更早就绪",
            "review": f"减少审查返工（{cause}）：为最常见的发现加一条只报告的 checklist 规则",
            "write": f"缩短写手时间（{cause}）：先把仓库的教训和功能地图交给写手",
            "ci": "缩短 CI：查看这些工单最慢的必需检查",
            "tests": "缩短网关自己的测试：查看这些工单最慢的测试文件",
            "deliver": f"缩短合并到线上验收（{cause}）：查看收敛与验证耗时",
        }.get(segment, f"查看 {segment}")
        return {"segment": segment, "text": text, "baseline": statistics.median(values) if values else 0.0,
                "made_at": now, "tickets": len(values)}  # fmt: skip

    def _costly(self, now: float) -> list[str]:
        """Tickets finished this week that cost far more than the median of their own repository's other tickets."""
        priced: dict[str, dict[str, float]] = defaultdict(dict)
        for event in self.ledger.events(kind=EventKind.FACT):
            retro = event.payload.get(RETRO)
            if isinstance(retro, dict) and event.ticket_id is not None and _number(retro.get("cost_usd")) > 0:
                priced[str(retro.get("repo") or self.ledger.ticket_repo(event.ticket_id))][event.ticket_id] = _number(
                    retro["cost_usd"]
                )
        week = {t for t, _ in self._week_segments(now - WEEK, now).items()}
        out = []
        for repo, costs in sorted(priced.items()):
            for ticket in sorted(week & set(costs)):
                others = [c for t, c in costs.items() if t != ticket]
                if len(others) < COST_MIN_TICKETS:
                    continue
                usual = statistics.median(others)
                if costs[ticket] >= COST_FLOOR_USD and costs[ticket] >= COST_FACTOR * usual:
                    out.append(f"{ticket}：{costs[ticket]:.2f} USD，是 {repo} 其余 {len(others)} 单中位数"
                               f" {usual:.2f} USD 的 {costs[ticket] / usual:.1f} 倍")  # fmt: skip
        return out

    def _costly_calls(self, now: float) -> list[str]:
        """Model calls of this week that cost far more than the median of the other calls at the same stage of the
        same repository, by agent and stage: where the money of a costly ticket went, and who spent it."""
        found: dict[tuple[str, str, str], list[tuple[float, str, int, float]]] = defaultdict(list)
        for call in costly_calls(self.ledger, since=now - WEEK):
            found[call.repo, call.stage, call.agent].append((call.usd, call.ticket, call.tokens, call.usual))
        out = []
        for (repo, stage, agent), hits in sorted(found.items(), key=lambda kv: -sum(h[0] for h in kv[1]))[:TOP]:
            usd, ticket, tokens, usual = max(hits)
            out.append(f"{repo} 的 {stage} 环节，{agent}：{len(hits)} 次，共 {sum(h[0] for h in hits):.2f} USD"
                       f"（该环节其余调用中位数 {usual:.2f} USD）；最高 {ticket} {usd:.2f} USD、"
                       f"{tokens / 10000:.0f} 万 token")  # fmt: skip
        return out

    def _recheck(self, now: float) -> list[str]:
        earlier = self.ledger.facts("patrol").get("proposals")
        out = []
        for proposal in earlier if isinstance(earlier, list) else []:
            if not isinstance(proposal, dict) or now - float(proposal.get("made_at", now)) < WEEK:
                continue
            segment, baseline = str(proposal.get("segment")), float(proposal.get("baseline") or 0)
            name = SEGMENTS.get(segment, segment)
            adopted = proposal.get("adopted_at")
            if not isinstance(adopted, (int, float)):
                out.append(f"{proposal.get('text')}：尚未采纳；采纳它属于规则变更，需要你批准")
                continue
            after = [t.get(segment, 0.0) for t in self._week_segments(float(adopted), now).values()]
            if len(after) < MIN_TICKETS:
                verdict = f"采纳后结束的工单太少（{len(after)}），暂无结论"
            elif statistics.median(after) <= baseline * (1 - EXPECTED_GAIN):
                verdict = f"有效：{name}中位数 {_age(baseline)} → {_age(statistics.median(after))}；保留"
            else:
                verdict = f"无效：{name}中位数 {_age(baseline)} → {_age(statistics.median(after))}；撤回"
            out.append(f"{proposal.get('text')}：{verdict}")
        return out

    def _reviewer_streaks(self) -> list[str]:
        verdicts: dict[str, list[str]] = defaultdict(list)
        for event in self.ledger.events(kind=EventKind.EVIDENCE):
            if event.payload.get("kind") == "review" and event.payload.get("family"):
                verdicts[str(event.payload["family"])].append(str(event.payload.get("verdict")))
        out = []
        for family, seen in sorted(verdicts.items()):
            last = seen[-STREAK:]
            if len(last) == STREAK and len(set(last)) == 1:
                kind = "通过" if last[0] == "pass" else "拒绝"
                out.append(f"审查员 {family}：最近 {STREAK} 次审查全部{kind}，请检查它是否还在认真判断")
        return out


ASK_CAUSES = ("approval", "system fault", "stuck work")


def _owner_table(rows: Sequence[Row]) -> Table:
    return Table(OWNER_HEADERS, tuple(rows), mono=(3,), nowrap=(2,), own_line=True)


def _owner_need(ticket: str, state: State, wake: str, reason: str, facts: Mapping[str, object]) -> tuple[str, str]:
    """Why a ticket waits for the owner and what moves it, from the gate's own records (the wake it set..."""
    if state is State.WAITING_HUMAN and isinstance(facts.get("needs_approval"), dict):
        return "审批签名（合并）", approve_command("merge", ticket)
    if wake.startswith("owner-merge:"):
        pull = str(facts.get("pull") or "")
        what = "人工合并 Migration" if facts.get("migration") else "人工合并"
        return what, f"在代码托管上审阅并合并 {f'PR #{pull}' if pull else '它的 PR'}（不要这个改动就关闭它）"
    if state is State.EXHAUSTED:
        return "争议拍板（轮次用尽）", approve_command("resume", ticket)
    need = {"approval": "审批签名", "system fault": "系统故障（需排查）"}.get(
        ask_cause(wake, reason, state.value), "争议拍板（未收敛）"
    )
    return need, approve_command("resume", ticket)


def _doctor_blocks(record: object) -> bool:
    return isinstance(record, dict) and isinstance(record.get("blocking"), list) and bool(record["blocking"])


def ask_cause(wake: str, reason: str, to: str) -> str:
    """Why the owner was called in: a real approval (the gate asked for a signature or a hand merge), a..."""
    if wake.startswith(("approval:", "owner-merge:")):
        return "approval"
    if to != "exhausted" and (reason.startswith(_FAULT_PREFIXES) or reason.endswith("configure more reviewers")):
        return "system fault"
    return "stuck work"


def _cause(reason: str) -> str:
    """A wait reason without its particulars (numbers, hashes, quoted text), so equal causes group."""
    words = []
    for word in reason.split()[:8]:
        if any(ch.isdigit() for ch in word) or word.startswith(("'", '"', "#")):
            words.append("…")
        else:
            words.append(word.strip(":,."))
    return " ".join(words) or "unspecified"


def _age(seconds: float) -> str:
    seconds = max(0.0, seconds)
    if seconds < 3600:
        return f"{seconds / 60:.0f} 分钟"
    if seconds < 2 * DAY:
        return f"{seconds / 3600:.1f} 小时"
    return f"{seconds / DAY:.1f} 天"


def _p90(values: Sequence[float]) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(0.9 * len(ordered)))]


def _number(value: object) -> float:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0.0


def _int(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0
