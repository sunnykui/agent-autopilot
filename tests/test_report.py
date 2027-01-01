"""The daily report, the weekly patrol, and notices held for the report (SPEC §3, §7)."""

from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from autopilot.gate import checklist
from autopilot.gate.flow import Limits, RepoConfig
from autopilot.gate.report import DAY, WEEK, Digest, Reports
from autopilot.gate.retro import RETRO
from autopilot.kernel.interfaces import Notice
from autopilot.kernel.ledger import EventKind, Ledger, Verdict
from autopilot.kernel.states import State
from tests.fakes import FakeNotifier

REPO = "o/r"
os.environ["TZ"] = "UTC"
time.tzset()
MONDAY_10 = 1_796_637_600.0  # 2026-12-07 10:00 UTC, a Monday


class Frozen:
    def __init__(self, freezes: dict[str, Any]) -> None:
        self.freezes = freezes

    def status(self) -> list[dict[str, Any]]:
        return [{"repo": REPO, "target": "prod", "freezes": self.freezes}, {"repo": REPO, "holds": ""}]


class ReportTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now = [MONDAY_10 - 10 * DAY]
        self.ledger = Ledger(Path(tmp.name) / "ledger.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)
        self.channel = FakeNotifier()
        self.flow = SimpleNamespace(repos={REPO: RepoConfig(REPO, assignee="me")}, limits=Limits(max_published_open=1),
                                    issue_gone=lambda ticket: "")
        self.reports = Reports(self.ledger, self.flow, self.channel, clock=lambda: self.now[0])  # type: ignore[arg-type]

    def ticket(self, number: int, *path: State, reason: str = "") -> str:
        name = f"{REPO}#{number}"
        self.ledger.create_ticket(name, REPO)
        for state in path:
            self.now[0] += 600
            wake = f"owner:{name}" if state is State.WAITING_HUMAN else None
            self.ledger.move_ticket(name, state, reason=reason or state.value, wake=wake, slot_limit=9)
        return name

    def closed(self, number: int, seconds: dict[str, float]) -> str:
        name = self.ticket(number, State.CLAIMED, State.RUNNING, State.PUBLISHED, State.ENQUEUED, State.MERGED)
        self.now[0] += 1800
        for state in (State.DEPLOYED, State.VERIFIED, State.CLOSED):
            self.ledger.move_ticket(name, state, reason=state.value, slot_limit=9)
        self.ledger.record(EventKind.FACT, name, {RETRO: {"seconds": seconds, "rework": {"review": 2}}})
        return name

    def reviewed(self, number: int, category: str) -> None:
        """A finished ticket whose change in a.py a reviewer found a blocking problem of ``category`` in."""
        name = f"{REPO}#{number}"
        self.ledger.create_ticket(name, REPO)
        found = [{"severity": "high", "path": "a.py", "message": "x", "category": category}]
        self.ledger.record_evidence(name, "review", "h", Verdict.FAIL, family="f", detail={"findings": found})
        checklist.observe(self.ledger, name, REPO, ["a.py"], "h")

    def test_a_ready_checklist_batch_is_asked_for_about_once_a_month(self) -> None:
        lessons = [{"category": "tests", "scope": "", "text": "Assert the result.", "source": f"{REPO}#{n}"}
                   for n in (1, 2)]  # fmt: skip
        checklist.propose(self.ledger, REPO, lessons)
        self.assertNotIn("checklist 批次", self.reports.daily())  # report only, nothing ready yet
        for n in range(3, 6):
            self.reviewed(n, "tests")
        report = self.reports.daily()
        self.assertIn(f"- {REPO} checklist 批次 ｜ 审批签名：本月 checklist 批次，1 项规则变更，一次签名全部生效",
                      report)  # fmt: skip
        self.assertIn(f"approve ask --config <host file> checklist {REPO}", report)
        changes = checklist.batch(self.ledger, REPO)
        checklist.apply_batch(self.ledger, REPO, checklist.subject(changes), "req1")
        checklist.propose(self.ledger, REPO, [{**lessons[0], "category": "scope"}, {**lessons[1], "category": "scope"}])
        for n in range(6, 9):
            self.reviewed(n, "scope")
        self.assertNotIn("checklist 批次", self.reports.daily())  # signed less than a month ago: it collects
        self.now[0] += checklist.BATCH_DAYS * DAY
        self.assertIn("本月 checklist 批次，1 项规则变更", self.reports.daily())

    def test_urgent_notices_go_out_at_once_and_the_rest_wait_for_the_report(self) -> None:
        digest = Digest(self.ledger, self.channel)
        digest.notify(Notice("a", f"{REPO}#1: waiting_human", "the writer found nothing to change", False))
        digest.notify(Notice("b", f"{REPO}: prod frozen (outside)", "someone changed prod", True))
        digest.notify(Notice("b", f"{REPO}: prod frozen (outside)", "someone changed prod", True))
        self.assertEqual([n.dedupe_key for n in self.channel.sent], ["b"])
        again = Digest(self.ledger, self.channel)  # after a restart the same cause is still known
        again.notify(Notice("a", "x", "y", False))
        report = self.reports.daily()
        self.assertIn(f"- {REPO}#1\n    · waiting_human：the writer found nothing to change", report)
        self.assertIn("（紧急）prod frozen (outside)", report)
        self.assertNotIn("已即时发送", report)  # the mailer may send only the daily report: claim nothing
        self.assertEqual(report.count("the writer found nothing"), 1)

    def test_what_waits_for_the_owner_comes_with_its_command_and_old_waits_are_pinned(self) -> None:
        old = self.ticket(1, State.CLAIMED, State.RUNNING, State.WAITING_HUMAN, reason="writer found nothing")
        self.now[0] += 4 * DAY
        new = self.ticket(2, State.CLAIMED, State.RUNNING, State.WAITING_HUMAN, reason="tests keep failing")
        report = self.reports.daily()
        pinned, rest = report.split("▌等你处理（")
        self.assertIn(f"- {old} ｜ 争议拍板", pinned)
        self.assertNotIn(new, pinned)
        self.assertIn(f"- {new} ｜ 争议拍板", rest)
        self.assertIn(f"autopilot approve ask --config <host file> resume '{new}'", rest)

    def test_intake_stopped_by_the_allowance_is_listed_apart(self) -> None:
        self.ticket(1, State.CLAIMED, State.RUNNING, State.PUBLISHED)
        self.assertIn("▌暂停接新单\n  - o/r：已推送但未关闭的工单 1 个", self.reports.daily())

    def test_the_report_goes_out_once_a_day_after_its_hour(self) -> None:
        self.now[0] = MONDAY_10 - 2 * 3600  # 08:00
        self.reports.run_once()
        self.assertEqual(self.channel.sent, [])
        self.now[0] = MONDAY_10
        self.reports.run_once()
        self.reports.run_once()
        self.assertEqual([n.dedupe_key for n in self.channel.sent], ["daily:2026-12-07", "weekly:2026-12-07"])
        self.now[0] += DAY
        self.reports.run_once()
        self.assertEqual(self.channel.sent[-1].dedupe_key, "daily:2026-12-08")
        self.assertEqual(len(self.channel.sent), 3)  # no patrol on Tuesday

    def test_finished_work_and_owner_actions_are_counted(self) -> None:
        self.closed(1, {"write": 600})
        self.ledger.spend_once("approval:x", None, {"action": "approval"})
        report = self.reports.daily()
        self.assertIn(f"- {REPO}#1 ｜ — ｜ 已交付 ｜", report)
        self.assertIn("- 近 7 日关闭工单：1 单", report)
        self.assertIn("- 你的操作：1 次（目标：每周不超过 2 次）", report)

    def test_model_cost_that_belongs_to_no_ticket_does_not_stop_the_report(self) -> None:
        # The memory dream books its cost under "memory:<repo>", which is no ticket: the report raised and was not sent.
        self.ledger.record(EventKind.COST, f"memory:{REPO}", {"stage": "dream", "usd": 3.0})
        stuck = self.ticket(1, State.CLAIMED)
        self.ledger.record(EventKind.COST, stuck, {"stage": "write", "usd": 2.0})
        report = self.reports.daily()
        self.assertIn("1 个工单花了模型费用却始终没开出 PR：共 2.00 USD", report)
        self.assertNotIn(f"memory:{REPO}", report)

    def test_the_patrol_names_the_largest_segment_and_checks_its_proposal_a_week_later(self) -> None:
        self.now[0] = MONDAY_10 - 3 * DAY
        for n in range(3):
            self.closed(n + 1, {"write": 300, "review": 3000, "waiting": 100})
        self.now[0] = MONDAY_10
        first = self.reports.weekly(record=True, period="w1")
        self.reports.weekly(record=True, period="w1")  # sent again after a failed send: still one proposal
        self.assertIn("- 审查 ｜ ", first)
        self.assertIn("减少审查返工（被审查退回 6 次）", first)
        self.assertIn("现为 50 分钟；预期下降 25% 或更多", first)
        proposals = self.ledger.facts("patrol")["proposals"]
        self.assertEqual(len(proposals), 1)  # type: ignore[arg-type]
        self.now[0] = MONDAY_10 + WEEK - 2 * DAY
        for n in range(3):
            self.closed(n + 10, {"write": 300, "review": 2900, "waiting": 100})
        self.now[0] = MONDAY_10 + WEEK
        self.assertIn("尚未采纳；采纳它属于规则变更", self.reports.weekly())
        adopted = [{**proposals[0], "adopted_at": MONDAY_10 + DAY}]  # type: ignore[index]
        self.ledger.record(EventKind.FACT, "patrol", {"proposals": adopted})
        second = self.reports.weekly(record=True, period="w2")
        self.assertIn("无效：审查中位数 50 分钟 → 48 分钟；撤回", second)

    def test_a_crash_after_sending_the_report_loses_no_notice(self) -> None:
        digest = Digest(self.ledger, self.channel)
        digest.notify(Notice("a", f"{REPO}#1: first", "before the report", False))
        self.now[0] = MONDAY_10
        self.reports.run_once = Reports.run_once.__get__(self.reports)  # type: ignore[method-assign]
        original = self.ledger.record

        def crash_after_send(kind, ticket, payload, **kw):  # type: ignore[no-untyped-def]
            if ticket == "reports" and "daily" in payload:
                raise SystemExit("crash")
            return original(kind, ticket, payload, **kw)

        self.ledger.record = crash_after_send  # type: ignore[method-assign,assignment]
        with self.assertRaises(SystemExit):
            self.reports.run_once()
        self.ledger.record = original  # type: ignore[method-assign]
        digest.notify(Notice("b", f"{REPO}#2: second", "after the report was cut", False))
        self.reports.run_once()  # the retry reports up to the same cut
        self.now[0] += DAY
        self.reports.run_once()
        reports = [n.body for n in self.channel.sent if n.dedupe_key.startswith("daily:")]
        self.assertIn("before the report", reports[0])
        self.assertIn("after the report was cut", reports[-1])

    def test_a_missed_patrol_day_is_caught_up(self) -> None:
        self.now[0] = MONDAY_10
        self.reports.run_once()
        self.now[0] = MONDAY_10 + WEEK + 2 * DAY  # the gate was down on the next Monday
        self.reports.run_once()
        weekly = [n.dedupe_key for n in self.channel.sent if n.dedupe_key.startswith("weekly:")]
        self.assertEqual(weekly, ["weekly:2026-12-07", "weekly:2026-12-16"])

    def test_a_patrol_day_missed_by_less_than_eight_days_is_caught_up(self) -> None:
        self.now[0] = MONDAY_10 + 12 * 3600  # Monday 22:00
        self.reports.run_once()
        self.now[0] = MONDAY_10 + WEEK + DAY - 2 * 3600  # down all next Monday, back Tuesday 08:00 ... 
        self.now[0] += 3 * 3600  # ... and past the report hour
        self.reports.run_once()
        weekly = [n.dedupe_key for n in self.channel.sent if n.dedupe_key.startswith("weekly:")]
        self.assertEqual(weekly, ["weekly:2026-12-07", "weekly:2026-12-15"])

    def test_tickets_sent_to_the_owner_for_failed_acceptance_or_circling_review_are_listed(self) -> None:
        touched = {"h1": ["e2e/run.spec.ts", "e2e/helpers.ts"], "h2": ["e2e/other.spec.ts"]}
        def changes(base: str, tree: str) -> list[SimpleNamespace]:
            return [SimpleNamespace(path=p) for p in touched[tree]]

        mirror = SimpleNamespace(tree_of=lambda head: head, changes=changes)
        self.flow.mirrors = lambda repo: mirror
        old = self.ticket(1, State.CLAIMED, State.WAITING_HUMAN, reason="failed acceptance 2 times")
        self.now[0] += 8 * DAY
        why = "failed acceptance on the live environment after 2 fix(es): password=hunter2hunter2"
        failed = self.ticket(2, State.CLAIMED, State.WAITING_HUMAN, reason=why)
        self.ledger.record(EventKind.FACT, failed, {"head": "h1", "base": "b"})
        why = "the review does not converge: each of the last 3 rounds blocked on e2e"
        circling = self.ticket(3, State.CLAIMED, State.WAITING_HUMAN, reason=why)
        self.ledger.record(EventKind.FACT, circling, {"head": "h2", "base": "b"})
        other = self.ticket(4, State.CLAIMED, State.WAITING_HUMAN, reason="a migration: the owner merges it")
        both = ((self.reports.daily(), "因线上验收失败或审查不收敛而交给你"), (self.reports.weekly(), "卡点热点"))
        for report, title in both:
            section = report.split(title, 1)[1].split("\n▌", 1)[0].split("\n━━", 1)[0]
            self.assertIn(f"{failed}［线上验收失败", section)
            self.assertIn("涉及文件：e2e/helpers.ts, e2e/run.spec.ts", section)
            self.assertIn(f"{circling}［审查不收敛", section)
            self.assertIn("在多张工单里出现的目录：e2e（2）", section)
            self.assertNotIn(old, section)
            self.assertNotIn(other, section)
            self.assertNotIn("hunter2hunter2", report)

    def test_the_patrol_names_the_agent_and_stage_of_calls_far_above_the_usual(self) -> None:
        self.now[0] = MONDAY_10 - 20 * DAY
        for number in range(1, 7):  # the usual analysis of this repository: 0.20 USD
            self.ledger.record(EventKind.COST, self.closed(number, {"write": 600}),
                               {"stage": "analysis", "agent": "cheap", "usd": 0.2, "tokens": 200_000})  # fmt: skip
        cost = EventKind.COST
        self.ledger.record(cost, f"{REPO}#1", {"stage": "analysis", "agent": "dear", "usd": 9.0})  # weeks ago
        self.now[0] = MONDAY_10 - DAY
        costly = self.closed(7, {"write": 600})
        self.ledger.record(cost, costly, {"stage": "analysis", "agent": "dear", "usd": 8.97, "tokens": 5_506_300})
        self.ledger.record(cost, costly, {"stage": "analysis", "agent": "slow", "usd": 3.0, "tokens": 5_472_948})
        self.ledger.record(cost, costly, {"stage": "analysis", "agent": "cheap", "usd": 0.3})
        self.ledger.record(cost, costly, {"stage": "write", "agent": "dear", "usd": 6.0})  # nothing to compare
        self.ledger.record(cost, f"memory:{REPO}", {"stage": "dream", "usd": 30.0})  # no ticket of a repo
        self.now[0] = MONDAY_10
        section = self.reports.weekly().split("成本远高于同环节常态的模型调用")[1].split("卡点热点")[0]
        self.assertIn(f"{REPO} 的 analysis 环节，dear：1 次，共 8.97 USD（该环节其余调用中位数 0.20 USD）；"
                      f"最高 {costly} 8.97 USD、551 万 token", section)  # fmt: skip
        self.assertIn("analysis 环节，slow：1 次，共 3.00 USD", section)
        self.assertLess(section.index("dear"), section.index("slow"))
        for absent in ("cheap", "write", "dream"):
            self.assertNotIn(absent, section)

    def test_the_patrol_gives_the_share_of_week_old_merges_that_leaked(self) -> None:
        self.now[0] = MONDAY_10 - 20 * DAY
        clean = self.closed(1, {"write": 600})
        failed = self.closed(2, {"write": 600})
        self.ledger.record(EventKind.FACT, failed, {"acceptance_failed": "run-1"})
        reverted = self.closed(3, {"write": 600})
        reopened = self.closed(4, {"write": 600})
        self.now[0] += DAY
        self.ledger.reopen_ticket(reopened, reason="its issue was reopened")
        self.now[0] = MONDAY_10 - 2 * DAY
        young = self.closed(5, {"write": 600})  # merged two days ago: not judged yet
        self.now[0] = MONDAY_10
        asked: list[tuple[str, float]] = []

        def reverts(repo: str, since: float) -> set[str]:
            asked.append((repo, since))
            return {reverted, young}

        self.reports.reverts = reverts
        section = self.reports.weekly().split("漏出缺陷率")[1].split("成本远高于")[0]
        self.assertIn("已满 7 天的合并 4 单，漏出 3 单（75%）", section)
        for ticket, cause in ((failed, "线上验收失败"), (reverted, "被回滚"), (reopened, "重新打开")):
            self.assertIn(f"{ticket}：{cause}", section)
        self.assertNotIn(clean, section)
        self.assertNotIn(young, section)
        self.assertEqual([repo for repo, _ in asked], [REPO])
        self.reports.reverts = lambda repo, since: None
        self.assertIn(f"回滚记录读不到（{REPO}）", self.reports.weekly())

    def test_a_reviewer_that_always_says_the_same_is_named(self) -> None:
        name = self.ticket(1, State.CLAIMED)
        for n in range(10):
            self.ledger.record_evidence(name, "review", f"{n:040x}", Verdict.PASS, family="lenient")
        self.ledger.record_evidence(name, "review", "f" * 40, Verdict.FAIL, family="fair")
        report = self.reports.weekly()
        self.assertIn("- 审查员 lenient：最近 10 次审查全部通过", report)
        self.assertNotIn("fair", report)

    def test_handoff_closed_ticket_is_not_counted_as_delivered(self) -> None:
        self.now[0] = MONDAY_10 - 12_000
        handed = self.ticket(
            1,
            State.CLAIMED,
            State.RUNNING,
            State.PUBLISHED,
            State.ENQUEUED,
            State.MERGED,
            State.DEPLOYED,
            State.VERIFIED,
            State.CLOSED,
            reason="merged; handed to the host that runs the acceptance",
        )
        self.ledger.record(
            EventKind.GATE_DECISION,
            handed,
            {"gate": "claims", "decision": "handed_off_to_acceptance", "pull": 11, "merge_sha": "abc"},
        )
        delivered = self.closed(2, {"write": 600})
        self.now[0] = MONDAY_10
        page = self.reports.daily_page()
        report = self.reports.daily()
        self.assertIn("24h 交付 1 单 · 交接验收 1 单", page.title)
        self.assertIn(f"{handed}", report)
        self.assertIn("已交接验收（待对端验收）", report)
        self.assertIn(f"{delivered}", report)
        self.assertIn("· 24h 解决工单：1 单（近 7 日 1 单）", report)


if __name__ == "__main__":
    unittest.main()
