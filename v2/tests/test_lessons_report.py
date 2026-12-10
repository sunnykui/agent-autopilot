"""What v1's digest and self-evolution taught about reports (SPEC §3, §7): owner asks by cause, only the owner's
open issues, long resource waits, burning without output, a cost far above the repository's own, and no finding
for normal rework."""

from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from autopilot.gate.flow import Limits, RepoConfig
from autopilot.gate.report import DAY, LONG_WAIT_HOURS, Reports, ask_cause
from autopilot.gate.retro import RETRO
from autopilot.kernel.ledger import EventKind, Ledger
from autopilot.kernel.states import State
from autopilot.plugins.fakes import FakeNotifier

REPO = "o/r"
os.environ["TZ"] = "UTC"
time.tzset()
MONDAY_10 = 1_796_637_600.0
NOT_COSTLY = "▌成本远高于本仓库常态的工单\n  无"


class ReportCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now = [MONDAY_10 - 3 * DAY]
        self.ledger = Ledger(Path(tmp.name) / "ledger.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)
        self.gone: dict[str, str] = {}
        self.flow = SimpleNamespace(
            repos={REPO: RepoConfig(REPO, assignee="me")}, limits=Limits(max_published_open=9),
            issue_gone=lambda ticket: self.gone.get(ticket, ""),
        )  # fmt: skip
        self.reports = Reports(self.ledger, self.flow, FakeNotifier(), clock=lambda: self.now[0])  # type: ignore[arg-type]

    def move(self, number: int, *path: tuple[State, str, str | None]) -> str:
        """A ticket taken through states (state, reason, wake); claimed and running first."""
        name = f"{REPO}#{number}"
        self.ledger.create_ticket(name, REPO)
        for state, reason, wake in (
            (State.CLAIMED, "assigned", None), (State.RUNNING, "started", None), *path
        ):  # fmt: skip
            self.now[0] += 600
            self.ledger.move_ticket(name, state, reason=reason, wake=wake, slot_limit=99)
        return name

    def week(self) -> str:
        self.now[0] = MONDAY_10
        return self.reports.daily()


class OwnerAskTest(ReportCase):
    def test_every_call_on_the_owner_is_counted_by_cause_and_faults_are_not_approvals(self) -> None:
        w = State.WAITING_HUMAN
        self.move(1, (w, "could not publish: 502 from the code host", "owner:o/r#1"))
        self.move(2, (w, "reviewer claude: room failed: no space", "owner:o/r#2"))
        self.move(3, (w, "the change touches the rules and was not approved", "approval:o/r#3"))
        self.move(4, (w, "a migration: the owner merges it", "owner-merge:o/r#4"))
        self.move(5, (w, "the writer found nothing to change", "owner:o/r#5"))
        self.move(6, (State.EXHAUSTED, "review rounds or writer runs used up", None))
        self.ledger.spend_once("approval:x", None, {"action": "approval"})
        report = self.week()
        self.assertIn("- 叫你 6 次：审批 2、系统故障 2、未收敛 2（系统故障是网关自己要修的，不算审批）", report)
        self.assertIn("- 你的操作：1 次（目标：每周不超过 2 次）", report)  # the signed ones, as before

    def test_the_cause_is_read_from_the_gates_own_words_at_their_start(self) -> None:
        self.assertEqual(ask_cause("owner:t", "merge refused: 405", "waiting_human"), "system fault")
        self.assertEqual(ask_cause("owner:t", "the writer says: could not publish anything", "waiting_human"),
                         "stuck work")  # free text further in is not a fault of the system  # fmt: skip
        self.assertEqual(ask_cause("owner:t", "needs 2 review families: configure more reviewers", "waiting_human"),
                         "system fault")  # fmt: skip
        self.assertEqual(ask_cause("", "reviewer rounds used up", "exhausted"), "stuck work")

    def test_asks_older_than_a_week_are_not_counted(self) -> None:
        self.move(1, (State.WAITING_HUMAN, "could not publish: x", "owner:o/r#1"))
        self.now[0] += 8 * DAY
        self.assertIn("- 叫你 0 次\n", self.reports.daily())


class OnlyOwnersOpenIssuesTest(ReportCase):
    def waiting(self, count: int) -> list[str]:
        return [self.move(n, (State.WAITING_HUMAN, f"tests keep failing in part {n}", f"owner:{REPO}#{n}"))
                for n in range(1, count + 1)]  # fmt: skip

    def test_a_ticket_whose_issue_is_closed_or_not_the_owners_is_left_out_and_nothing_is_capped(self) -> None:
        names = self.waiting(40)
        self.gone[names[0]] = "its issue was closed"
        self.gone[names[1]] = "its issue is no longer assigned to me"
        report = self.week()
        listed = [n for n in names if f"- {n} ｜ 争议拍板" in report]
        self.assertEqual(listed, names[2:])  # the filter comes first, so all 38 that remain are there
        self.assertNotIn(f"- {names[0]} ｜", report)

    def test_when_nothing_can_be_told_about_the_issues_everything_is_shown(self) -> None:
        names = self.waiting(5)
        report = self.week()  # issue_gone says "" for all: not knowing is never a reason to hide a ticket
        self.assertEqual(sum(1 for n in names if f"- {n} ｜ 争议拍板" in report), 5)


class LongWaitTest(ReportCase):
    def test_a_resource_wait_of_hours_is_news_and_a_short_one_is_not(self) -> None:
        r = State.WAITING_RESOURCE
        self.now[0] = MONDAY_10 - 3 * 3600
        long_one = self.move(1, (r, "reviewer claude: login missing", f"at:{MONDAY_10}"))
        # Woken and waiting again for the same cause is still the same wait.
        self.ledger.move_ticket(long_one, State.RUNNING, reason="wait over", slot_limit=9)
        self.now[0] += 3600
        self.ledger.move_ticket(long_one, r, reason="reviewer claude: login missing", wake=f"at:{MONDAY_10}")
        self.now[0] = MONDAY_10 - 600
        self.move(2, (r, "waiting for the base branch to recover", f"at:{MONDAY_10}"))
        self.now[0] = MONDAY_10 + 3 * 3600
        report = self.reports.daily()
        self.assertIn(f"- 超过 {LONG_WAIT_HOURS} 小时的资源等待：1 单", report)
        self.assertIn(f"- {long_one}［已等", report)
        self.assertIn("reviewer claude: login missing", report)
        self.assertNotIn(f"{REPO}#2［", report)
        self.now[0] = MONDAY_10 + 1  # an hour or two in: still a normal refresh
        self.assertIn(f"- 超过 {LONG_WAIT_HOURS} 小时的资源等待：0 单", self.reports.daily())


class BurningTest(ReportCase):
    def test_slot_hours_with_nothing_delivered_and_money_without_a_candidate_are_named(self) -> None:
        name = self.move(1)
        self.now[0] += 10 * 3600  # ten hours in a slot
        self.ledger.record(EventKind.COST, name, {"stage": "write", "usd": 3.5, "tokens": 100})
        report = self.reports.daily()  # still running, ten hours on
        self.assertRegex(report, r"- 占用执行槽 10\.\d 小时，交付 0 单  ← 只烧钱没产出")
        self.assertIn("- 1 个工单花了模型费用却始终没开出 PR：共 3.50 USD", report)
        self.assertIn(f"- {name}：3.50 USD，至今没有 PR（现在 running）", report)

    def test_a_ticket_that_published_is_not_burning(self) -> None:
        name = self.move(1, (State.PUBLISHED, "opened", None))
        self.ledger.record(EventKind.COST, name, {"stage": "write", "usd": 3.5, "tokens": 100})
        report = self.week()
        self.assertNotIn("始终没开出 PR", report)
        self.assertNotIn("只烧钱没产出", report)

    def test_a_cost_that_misses_some_calls_says_it_is_at_least(self) -> None:
        name = self.move(1)
        self.ledger.record(EventKind.COST, name, {"stage": "write", "usd": 1.0, "tokens": 10})
        self.ledger.record(EventKind.COST, name, {"stage": "review", "usd": None, "tokens": 10})
        self.assertIn("- 模型花费：1.00 USD（至少：1 次模型调用未报告花费）", self.week())

    def test_an_estimated_cost_counts_and_says_it_is_an_estimate(self) -> None:
        name = self.move(1)
        self.ledger.record(EventKind.COST, name, {"stage": "write", "usd": 1.0, "tokens": 10})
        estimated = {"stage": "review", "usd": 0.5, "tokens": 10, "cost_source": "list_price"}
        self.ledger.record(EventKind.COST, name, estimated)
        self.assertIn("- 模型花费：1.50 USD（其中 0.50 USD 按公开价估算）", self.week())


class PatrolFindingTest(ReportCase):
    def finished(self, number: int, *, cost: float = 0.0, rework: dict[str, int] | None = None) -> str:
        name = self.move(number, (State.PUBLISHED, "opened", None), (State.ENQUEUED, "ok", None),
                         (State.MERGED, "merged", None), (State.DEPLOYED, "d", None), (State.VERIFIED, "v", None),
                         (State.CLOSED, "closed", None))  # fmt: skip
        figures = {"repo": REPO, "seconds": {"write": 300.0, "review": 3000.0}, "rework": rework or {},
                   "defect_categories": {"correctness": 1} if rework else {}, "cost_usd": cost}  # fmt: skip
        self.ledger.record(EventKind.FACT, name, {RETRO: figures})
        return name

    def patrol(self) -> str:
        self.now[0] = MONDAY_10
        return self.reports.weekly()

    def test_a_ticket_costing_five_times_its_repositorys_median_is_flagged(self) -> None:
        for n in range(1, 7):
            self.finished(n, cost=2.0)
        odd = self.finished(7, cost=12.0)
        report = self.patrol()
        self.assertIn("▌成本远高于本仓库常态的工单", report)
        self.assertIn(f"- {odd}：12.00 USD，是 {REPO} 其余 6 单中位数 2.00 USD 的 6.0 倍", report)
        self.assertEqual(report.count("单中位数"), 1)

    def test_a_dear_ticket_without_enough_company_is_not_a_finding(self) -> None:
        for n in range(1, 4):
            self.finished(n, cost=2.0)
        self.finished(4, cost=20.0)  # only three others: no median worth the name
        self.assertIn(NOT_COSTLY, self.patrol())

    def test_a_cheap_ticket_doubling_its_price_is_not_a_finding(self) -> None:
        for n in range(1, 8):
            self.finished(n, cost=0.1)
        self.finished(8, cost=0.9)  # nine times the median, but under the floor
        self.assertIn(NOT_COSTLY, self.patrol())

    def test_one_rework_then_approval_is_not_a_finding(self) -> None:
        for n in range(1, 5):
            self.finished(n, rework={"review": 1})
        report = self.patrol()
        self.assertNotIn("退回 ", report)
        self.assertNotIn("审查发现「", report)
        # Review took the time, but nothing recurring explains it.
        self.assertIn("▌本周建议（只针对最大环节）\n  无", report)
        self.assertIn("▌需要关注的审查员（SPEC §5.3）\n  无", report)

    def test_rework_that_recurs_within_tickets_is_a_finding_and_gets_a_proposal(self) -> None:
        for n in range(1, 5):
            self.finished(n, rework={"review": 2})
        report = self.patrol()
        self.assertIn("- 被审查退回 8 次", report)
        self.assertIn("▌本周建议（只针对最大环节）\n  - 减少审查返工", report)


if __name__ == "__main__":
    unittest.main()
