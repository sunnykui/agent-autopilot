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
from autopilot.plugins.fakes import FakeNotifier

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
        self.assertNotIn("checklist batch", self.reports.daily())  # report only, nothing ready yet
        for n in range(3, 6):
            self.reviewed(n, "tests")
        report = self.reports.daily()
        self.assertIn(f"- {REPO}: this month's checklist batch, 1 change(s), one signature for all", report)
        self.assertIn(f"approve ask --config <host file> checklist {REPO}", report)
        changes = checklist.batch(self.ledger, REPO)
        checklist.apply_batch(self.ledger, REPO, checklist.subject(changes), "req1")
        checklist.propose(self.ledger, REPO, [{**lessons[0], "category": "scope"}, {**lessons[1], "category": "scope"}])
        for n in range(6, 9):
            self.reviewed(n, "scope")
        self.assertNotIn("checklist batch", self.reports.daily())  # signed less than a month ago: it collects
        self.now[0] += checklist.BATCH_DAYS * DAY
        self.assertIn("this month's checklist batch, 1 change(s)", self.reports.daily())

    def test_urgent_notices_go_out_at_once_and_the_rest_wait_for_the_report(self) -> None:
        digest = Digest(self.ledger, self.channel)
        digest.notify(Notice("a", f"{REPO}#1: waiting_human", "the writer found nothing to change", False))
        digest.notify(Notice("b", f"{REPO}: prod frozen (outside)", "someone changed prod", True))
        digest.notify(Notice("b", f"{REPO}: prod frozen (outside)", "someone changed prod", True))
        self.assertEqual([n.dedupe_key for n in self.channel.sent], ["b"])
        again = Digest(self.ledger, self.channel)  # after a restart the same cause is still known
        again.notify(Notice("a", "x", "y", False))
        report = self.reports.daily()
        self.assertIn(f"- {REPO}#1\n  waiting_human: the writer found nothing to change", report)
        self.assertIn("(sent at once) prod frozen (outside)", report)
        self.assertEqual(report.count("the writer found nothing"), 1)

    def test_what_waits_for_the_owner_comes_with_its_command_and_old_waits_are_pinned(self) -> None:
        old = self.ticket(1, State.CLAIMED, State.RUNNING, State.WAITING_HUMAN, reason="writer found nothing")
        self.now[0] += 4 * DAY
        new = self.ticket(2, State.CLAIMED, State.RUNNING, State.WAITING_HUMAN, reason="tests keep failing")
        self.reports.delivery = Frozen({"outside": {"why": "prod changed by hand", "since": self.now[0] - DAY}})
        report = self.reports.daily()
        pinned, rest = report.split("== Waiting for you\n")
        self.assertIn(f"{old} [waiting_human", pinned)
        self.assertNotIn(new, pinned)
        self.assertIn(f"{new} [waiting_human", rest)
        self.assertIn(f"autopilot approve ask --config <host file> resume '{new}'", rest)
        self.assertIn("approve ask --config <host file> release o/r prod outside", rest)

    def test_intake_stopped_by_the_allowance_is_listed_apart(self) -> None:
        self.ticket(1, State.CLAIMED, State.RUNNING, State.PUBLISHED)
        self.assertIn("== Not taking new tickets\n- o/r: 1 pushed tickets", self.reports.daily())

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
        self.assertIn(f"- {REPO}#1 closed after", report)
        self.assertIn("- tickets closed: 1", report)
        self.assertIn("- owner actions: 1 (goal: at most 2 a week)", report)

    def test_the_patrol_names_the_largest_segment_and_checks_its_proposal_a_week_later(self) -> None:
        self.now[0] = MONDAY_10 - 3 * DAY
        for n in range(3):
            self.closed(n + 1, {"write": 300, "review": 3000, "waiting": 100})
        self.now[0] = MONDAY_10
        first = self.reports.weekly(record=True, period="w1")
        self.reports.weekly(record=True, period="w1")  # sent again after a failed send: still one proposal
        self.assertIn("- review: ", first)
        self.assertIn("cut review rework (sent back by: review (6x))", first)
        self.assertIn("now 50 min; expected: down 25% or more", first)
        proposals = self.ledger.facts("patrol")["proposals"]
        self.assertEqual(len(proposals), 1)  # type: ignore[arg-type]
        self.now[0] = MONDAY_10 + WEEK - 2 * DAY
        for n in range(3):
            self.closed(n + 10, {"write": 300, "review": 2900, "waiting": 100})
        self.now[0] = MONDAY_10 + WEEK
        self.assertIn("not adopted; adopting it is a rule change", self.reports.weekly())
        adopted = [{**proposals[0], "adopted_at": MONDAY_10 + DAY}]  # type: ignore[index]
        self.ledger.record(EventKind.FACT, "patrol", {"proposals": adopted})
        second = self.reports.weekly(record=True, period="w2")
        self.assertIn("did not help: median review 50 min -> 48 min; take it back", second)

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
        both = ((self.reports.daily(), "for failed acceptance"), (self.reports.weekly(), "Stuck hot spots"))
        for report, title in both:
            section = report.split(title, 1)[1].split("\n== ", 1)[0]
            self.assertIn(f"{failed} [failed acceptance", section)
            self.assertIn("touched: e2e/helpers.ts, e2e/run.spec.ts", section)
            self.assertIn(f"{circling} [review does not converge", section)
            self.assertIn("folders in more than one of them: e2e (2)", section)
            self.assertNotIn(old, section)
            self.assertNotIn(other, section)
            self.assertNotIn("hunter2hunter2", report)

    def test_a_reviewer_that_always_says_the_same_is_named(self) -> None:
        name = self.ticket(1, State.CLAIMED)
        for n in range(10):
            self.ledger.record_evidence(name, "review", f"{n:040x}", Verdict.PASS, family="lenient")
        self.ledger.record_evidence(name, "review", "f" * 40, Verdict.FAIL, family="fair")
        report = self.reports.weekly()
        self.assertIn("- lenient: the last 10 reviews all passed", report)
        self.assertNotIn("fair", report)


if __name__ == "__main__":
    unittest.main()
