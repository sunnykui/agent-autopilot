"""The owner's Chinese daily report and weekly patrol as text and as e-mail HTML, and the channels that carry the HTML
to the mailer without losing or half-cutting it."""

from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import time
import unittest
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace

from autopilot.gate.claims import CLAIMED, Claim
from autopilot.gate.flow import Limits, RepoConfig
from autopilot.gate.report import Digest, Fanout, Reports
from autopilot.gate.report_render import NO_DATA, render_html, render_text
from autopilot.gate.retro import LESSON, RETRO
from autopilot.kernel.interfaces import Notice
from autopilot.kernel.ledger import EventKind, Ledger
from autopilot.kernel.redact import MASK, RedactingNotifier, redact
from autopilot.kernel.states import State
from autopilot.plugins.fakes import FakeNotifier
from autopilot.plugins.notify_log import LogNotifier

REPO = "acme/app"
os.environ["TZ"] = "UTC"
time.tzset()
MONDAY_10 = 1_796_637_600.0  # 2026-12-07 10:00 UTC, a Monday
GITHUB = "ghp_" + "a1B2c3D4e5" * 4
EVIL = "<img src=x onerror=alert(1)>"

_path = Path(__file__).parent.parent / "install" / "notify_mail.py"
_spec = importlib.util.spec_from_file_location("notify_mail_html", _path)
assert _spec is not None and _spec.loader is not None
mail = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mail)

_VOID = {"br", "hr", "img", "meta", "link", "input", "col", "wbr"}


class _Balance(HTMLParser):
    """Every opened tag is closed in order; no script, no external resource, no element outside the root."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[str] = []
        self.problems: list[str] = []
        self.roots = 0
        self.text = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("script", "img", "link", "iframe", "object", "style"):
            self.problems.append(f"forbidden <{tag}>")
        for name, value in attrs:
            if name.startswith("on") or name in ("src", "href", "class"):
                self.problems.append(f"forbidden attribute {name}={value!r}")
        if tag in _VOID:
            return
        if not self.stack:
            self.roots += 1
        self.stack.append(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag in _VOID:
            return
        if not self.stack or self.stack[-1] != tag:
            self.problems.append(f"</{tag}> closes {self.stack[-1:] or 'nothing'}")
            return
        self.stack.pop()

    def handle_data(self, data: str) -> None:
        self.text += data


def balanced(markup: str) -> _Balance:
    parser = _Balance()
    parser.feed(markup)
    parser.close()
    return parser


class ChannelTest(unittest.TestCase):
    def test_the_redacting_front_keeps_the_html_and_masks_it(self) -> None:
        channel = FakeNotifier()
        RedactingNotifier(channel).notify(Notice("k", "t", "b", False, html=f"<p>{GITHUB}</p>"))
        self.assertEqual(channel.sent[0].html, f"<p>{MASK}</p>")

    def test_a_notice_without_html_is_unchanged_for_every_existing_caller(self) -> None:
        notice = Notice("k", "t", "b", True)
        self.assertEqual(notice.html, "")
        channel = FakeNotifier()
        RedactingNotifier(channel).notify(notice)
        self.assertEqual(channel.sent[0], notice)

    def test_the_fanout_and_the_log_channel_carry_the_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "notices.log"
            Fanout((LogNotifier(log),)).notify(Notice("daily:d", "t", "b", False, html="<div>报告</div>"))
            LogNotifier(log).notify(Notice("plain", "t", "b", True))
            lines = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(lines[0]["html"], "<div>报告</div>")
        self.assertNotIn("html", lines[1])  # an old-style notice writes the same line as before

    def test_the_digest_keeps_the_html_of_an_urgent_notice(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "ledger.db")
            channel = FakeNotifier()
            Digest(ledger, channel).notify(Notice("k", "t", "b", True, html=f"<b>{GITHUB}</b>"))
            ledger.close()
        self.assertEqual(channel.sent[0].html, f"<b>{MASK}</b>")


class MailerHtmlTest(unittest.TestCase):
    def test_an_html_body_is_sent_as_it_is(self) -> None:
        markup = "<div style=\"color:#333\">日报 &amp; 表格</div>"
        entry = {"key": "daily:d", "title": "t", "body": "b", "html": markup}
        argv = mail.command(["/bin/x", "--body", "{body}"], entry)
        self.assertEqual(argv[2], markup)

    def test_an_html_body_over_the_limit_falls_back_to_the_escaped_text_and_is_never_cut(self) -> None:
        markup = "<div>" + "表" * (mail.MAX_HTML // 3) + "</div>"  # under the limit in characters, over it in bytes
        self.assertLess(len(markup), mail.MAX_HTML)
        body = mail.body_of({"key": "daily:d", "title": "t", "body": "plain <text>", "html": markup})
        self.assertTrue(body.startswith("<pre"))
        self.assertIn("plain &lt;text&gt;", body)
        self.assertNotIn("<div>", body)

    def test_html_with_a_link_an_image_a_script_or_a_loading_style_is_not_passed_on(self) -> None:
        for markup in ('<div><a href="https://x.example">x</a></div>', "<div><img src=x></div>",
                       "<div><script>alert(1)</script></div>", '<div style="background:url(https://x.example)"></div>',
                       '<div onclick="x()">x</div>', "<div><!-- x --></div>"):  # fmt: skip
            body = mail.body_of({"key": "daily:d", "title": "t", "body": "text", "html": markup})
            self.assertTrue(body.startswith("<pre"), markup)

    def test_the_gates_own_report_html_is_passed_on(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "ledger.db")
            flow = SimpleNamespace(repos={}, limits=Limits(), issue_gone=lambda ticket: "")
            reports = Reports(ledger, flow, FakeNotifier(), clock=lambda: MONDAY_10)  # type: ignore[arg-type]
            for page in (reports.daily_page(), reports.weekly_page()):
                self.assertTrue(mail.plain_markup(render_html(page)))
            ledger.close()

    def test_an_entry_without_html_is_mailed_as_escaped_text_as_before(self) -> None:
        body = mail.body_of({"key": "daily:d", "title": "t", "body": "<b>&"})
        self.assertEqual(body, '<pre style="white-space:pre-wrap;font-family:monospace">&lt;b&gt;&amp;</pre>')

    def test_the_daily_subject_reads_as_the_owner_asked(self) -> None:
        entry = {"key": "daily:2026-12-07", "title": "2026-12-07 · 24h 交付 1 单 · 待你处理 2 项"}
        self.assertEqual(mail.subject_of(entry), "[Autopilot 日报] 2026-12-07 · 24h 交付 1 单 · 待你处理 2 项")


class HtmlReportCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now = [MONDAY_10 - 6 * 3600]  # everything below happens within the report's last day
        self.ledger = Ledger(Path(tmp.name) / "ledger.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)
        self.channel = FakeNotifier()
        self.flow = SimpleNamespace(repos={REPO: RepoConfig(REPO, assignee="me")}, limits=Limits(max_published_open=9),
                                    issue_gone=lambda ticket: "")  # fmt: skip
        self.reports = Reports(self.ledger, self.flow, self.channel, clock=lambda: self.now[0])  # type: ignore[arg-type]

    def move(self, number: int, *path: tuple[State, str, str | None]) -> str:
        name = f"{REPO}#{number}"
        self.ledger.create_ticket(name, REPO)
        for state, reason, wake in ((State.CLAIMED, "assigned", None), (State.RUNNING, "started", None), *path):
            self.now[0] += 600
            self.ledger.move_ticket(name, state, reason=reason, wake=wake, slot_limit=99)
        return name

    def finished(self, number: int, writer_runs: int, cost: float = 1.0, title: str = "fix it") -> str:
        name = self.move(number, (State.PUBLISHED, "opened", None), (State.ENQUEUED, "ok", None),
                         (State.MERGED, "merged", None), (State.DEPLOYED, "d", None), (State.VERIFIED, "v", None),
                         (State.CLOSED, "closed", None))  # fmt: skip
        figures = {"repo": REPO, "seconds": {"write": 600.0, "review": 1200.0, "waiting": 300.0}, "rework": {},
                   "defect_categories": {}, "cost_usd": cost, "writer_runs": writer_runs, "review_rounds": 1,
                   "seconds_total": 4200.0}  # fmt: skip
        self.ledger.record(EventKind.FACT, name, {RETRO: figures, "title": title, "pull": 40 + number})
        return name

    def daily(self) -> tuple[str, str, str]:
        self.now[0] = MONDAY_10
        page = self.reports.daily_page()
        return page.title, render_text(page), render_html(page)


class DailyHtmlTest(HtmlReportCase):
    def test_an_empty_ledger_renders_both_reports_and_says_what_has_no_data(self) -> None:
        title, text, markup = self.daily()
        self.assertEqual(title, "2026-12-07 · 24h 交付 0 单 · 无需你介入")
        self.assertIn("✅ 今日系统全自动平稳运行，无需你介入", text)
        self.assertIn(NO_DATA, text)
        self.assertEqual(balanced(markup).problems, [])
        weekly = self.reports.weekly_page()
        self.assertEqual(weekly.title, "2026-12-07 · 近 7 日完成 0 单")
        self.assertEqual(balanced(render_html(weekly)).problems, [])

    def test_with_nothing_for_the_owner_the_banner_is_green_and_the_title_says_so(self) -> None:
        self.finished(1, writer_runs=1)
        title, text, markup = self.daily()
        self.assertEqual(title, "2026-12-07 · 24h 交付 1 单 · 无需你介入")
        self.assertIn("今日系统全自动平稳运行，无需你介入", markup)
        self.assertIn("#e8f5e9", markup)  # the green card
        self.assertIn("▌等你处理（0 项）\n  无\n", text)

    def test_what_waits_for_the_owner_is_a_table_with_why_how_long_and_the_command(self) -> None:
        self.move(1, (State.WAITING_HUMAN, "the review does not converge: round 3", f"owner:{REPO}#1"))
        self.move(2, (State.WAITING_HUMAN, "a migration: the owner merges it", f"owner-merge:{REPO}#2"))
        self.ledger.record(EventKind.FACT, f"{REPO}#2", {"migration": ["db/0001.sql"], "pull": 12})
        title, text, markup = self.daily()
        self.assertEqual(title, "2026-12-07 · 24h 交付 0 单 · 待你处理 2 项")
        self.assertIn("#fff4e5", markup)  # the amber card
        for header in ("工单/批次", "为什么需要你", "等待时长", "处理命令"):
            self.assertIn(f">{header}</th>", markup)
        self.assertIn("争议拍板", text)
        self.assertIn("人工合并 Migration", text)
        self.assertIn(f"autopilot approve ask --config &lt;host file&gt; resume &#x27;{REPO}#1&#x27;", markup)
        self.assertIn("审阅并合并 PR #12", text)
        self.assertEqual(balanced(markup).problems, [])

    def test_a_hostile_issue_title_and_reason_are_escaped_in_the_html(self) -> None:
        name = self.move(1, (State.WAITING_HUMAN, f"tests fail {EVIL}<script>alert(2)</script>", f"owner:{REPO}#1"))
        self.ledger.record(EventKind.FACT, name, {"title": EVIL})
        self.finished(2, writer_runs=1, title=f"{EVIL}\" onmouseover=\"x")
        _, _, markup = self.daily()
        self.assertNotIn("<img", markup)
        self.assertNotIn("<script", markup)
        self.assertIn("&lt;img src&#61;x onerror&#61;alert(1)&gt;", markup)
        parsed = balanced(markup)
        self.assertEqual(parsed.problems, [])
        self.assertIn(EVIL, parsed.text)  # what the owner reads is the title as it was written

    def test_masking_the_finished_html_again_changes_nothing_so_no_tag_is_cut(self) -> None:
        why = f"clone failed: Cookie: sid=abc123456 and password=hunter2hunter2 {GITHUB} https://u:pw1234@x.example"
        self.move(1, (State.WAITING_HUMAN, why, f"owner:{REPO}#1"))
        _, text, markup = self.daily()
        self.assertEqual(redact(markup), markup)
        for secret in ("hunter2hunter2", "abc123456", "ghp_", "pw1234"):
            self.assertNotIn(secret, markup)
            self.assertNotIn(secret, text)
        self.assertEqual(balanced(markup).problems, [])

    def test_the_one_pass_rate_writer_rounds_and_costs_come_from_the_retrospective(self) -> None:
        self.finished(1, writer_runs=1, cost=1.0)
        self.finished(2, writer_runs=1, cost=2.0)
        self.finished(3, writer_runs=4, cost=6.0)
        self.ledger.record(EventKind.COST, f"{REPO}#3", {"stage": "write", "usd": 1.5, "tokens": 10})
        _, text, _ = self.daily()
        self.assertIn("一次过率：67%", text)
        self.assertIn("平均写手 2.0 轮", text)
        self.assertIn("单均结单 3.00 USD", text)
        self.assertIn(f"{REPO}#3 ｜ fix it ｜ 已交付 ｜ #43", text)

    def test_the_repository_table_counts_closed_running_waiting_and_queued(self) -> None:
        self.finished(1, writer_runs=1)
        self.move(2)
        self.move(3, (State.PUBLISHED, "opened", None))
        self.move(4, (State.WAITING_RESOURCE, "login missing", "at:1"))
        self.move(5, (State.WAITING_HUMAN, "the writer found nothing to change", f"owner:{REPO}#5"))
        _, text, _ = self.daily()
        self.assertIn(f"- {REPO} ｜ 1 ｜ 1 ｜ 1 ｜ 1 ｜ 0 ｜ 1 ｜ 1 ｜", text)

    def test_lessons_checklist_and_deferred_follow_ups_are_shown_and_missing_ones_are_no_data(self) -> None:
        lesson = {"category": "tests", "scope": "web/e2e", "text": "Assert the visible result.", "source": f"{REPO}#1",
                  "repo": REPO}  # fmt: skip
        self.ledger.record(EventKind.FACT, None, {LESSON: lesson})
        name = self.move(1)
        self.ledger.record(EventKind.FACT, name, {"deferred_followups": ["rename the helper", "split the module"]})
        self.ledger.record(EventKind.FACT, f"{REPO}#2", {"deferred_followups": "not a list"})  # tolerated
        self.ledger.record(EventKind.GATE_DECISION, name, {"gate": "flow", "decision": "stuck_deferred_followup"})
        _, text, markup = self.daily()
        self.assertIn("web/e2e：Assert the visible result.", text)
        self.assertIn("被写手复用次数（近 7 日）：0 次", text)
        self.assertIn(f"{name}：rename the helper；split the module", text)
        self.assertIn("延后项未能收敛 1 次", text)
        self.assertEqual(balanced(markup).problems, [])

    def test_the_html_stays_under_the_mail_limit_with_many_long_rows(self) -> None:
        for n in range(1, 81):
            self.move(n, (State.WAITING_HUMAN, f"tests keep failing {'&<>' * 60} part {n}", f"owner:{REPO}#{n}"))
            self.ledger.record(EventKind.FACT, f"{REPO}#{n}", {"title": "很长的标题" * 30})
        title, text, markup = self.daily()
        self.assertEqual(title, "2026-12-07 · 24h 交付 0 单 · 待你处理 80 项")
        self.assertLess(len(markup.encode()), mail.MAX_HTML)
        self.assertIn("另有", markup)  # rows left out are counted, never silently dropped
        self.assertIn(f"{REPO}#80", text)  # the text version keeps every row
        self.assertEqual(balanced(markup).problems, [])

    def test_the_report_goes_out_with_its_html_and_the_chinese_title(self) -> None:
        self.finished(1, writer_runs=1)
        self.now[0] = MONDAY_10
        self.reports.run_once()
        daily = next(n for n in self.channel.sent if n.dedupe_key == "daily:2026-12-07")
        self.assertEqual(daily.title, "2026-12-07 · 24h 交付 1 单 · 无需你介入")
        self.assertIn("Autopilot 日报", daily.body)
        self.assertTrue(daily.html.startswith("<div"))
        weekly = next(n for n in self.channel.sent if n.dedupe_key == "weekly:2026-12-07")
        self.assertEqual(weekly.title, "2026-12-07 · 近 7 日完成 1 单")
        self.assertEqual(balanced(weekly.html).problems, [])
        self.assertEqual(balanced(daily.html).roots, 1)


class HealthTest(HtmlReportCase):
    """What fails without anybody watching: listed under ① and the banner turns amber, not the green all-clear."""

    def section(self, text: str, title: str) -> str:
        return text.split(f"▌{title}", 1)[1].split("\n▌", 1)[0].split("\n━━", 1)[0]

    def test_a_failing_routine_a_long_resource_wait_a_stale_claim_and_a_host_finding_are_for_the_owner(self) -> None:
        self.now[0] = MONDAY_10 - 14 * 3600
        self.move(1, (State.WAITING_RESOURCE, "model login missing for writer", "at:1"))
        self.now[0] = MONDAY_10 - 3600
        self.move(2, (State.WAITING_RESOURCE, "no work room free", "at:2"))  # an hour: a normal wait
        self.ledger.record(EventKind.FACT, "routine:pin", {"routine": {
            "failing": True, "failing_since": MONDAY_10 - 3 * 3600, "failures": 5, "last_exit": 2}})  # fmt: skip
        self.ledger.record(EventKind.FACT, "routine:sync", {"routine": {"failing": False, "failures": 0}})
        stale = Claim("peer-1", REPO, 7, CLAIMED, int(MONDAY_10 - 9 * 3600), int(MONDAY_10 - 3 * 3600), pull=55)
        live = Claim("peer-1", REPO, 8, CLAIMED, int(MONDAY_10 - 9 * 3600), int(MONDAY_10 - 600))
        mine = Claim("me-host", REPO, 9, CLAIMED, int(MONDAY_10 - 9 * 3600), int(MONDAY_10 - 5 * 3600))
        self.flow.claims = SimpleNamespace(host="me-host", known=lambda: {REPO: {7: stale, 8: live, 9: mine}})
        self.ledger.record(EventKind.FACT, "doctor:host", {"doctor": {
            "at": MONDAY_10 - 3600, "problems": ["login 'claude' for agent 'writer' expires in 5 days"]}})  # fmt: skip
        title, text, markup = self.daily()
        self.assertEqual(title, "2026-12-07 · 24h 交付 0 单 · 系统异常 4 项")
        self.assertIn("#fff4e5", markup)  # amber
        self.assertNotIn("无需你介入", text)
        part = self.section(text, "系统异常（不用签名，需要你看一下）")
        self.assertIn("例行任务 pin 失败中：从 12-07 07:00 起，连续失败 5 次", part)
        self.assertNotIn("sync", part)
        self.assertIn(f"{REPO}#1 等资源已 13.", part)
        self.assertNotIn(f"{REPO}#2", part)
        self.assertIn(f"{REPO}#7 被主机 peer-1 认领，心跳已停 3.0 小时（PR #55）", part)
        self.assertNotIn("#8", part)
        self.assertNotIn("#9", part)
        self.assertIn("宿主机体检：login 'claude' for agent 'writer' expires in 5 days", part)
        self.assertEqual(balanced(markup).problems, [])
        self.assertTrue(mail.plain_markup(markup))

    def test_nothing_wrong_keeps_the_green_banner_and_a_host_that_cannot_know_claims_says_nothing(self) -> None:
        self.flow.claims = SimpleNamespace(host="me-host", known=dict)
        title, text, _ = self.daily()
        self.assertEqual(title, "2026-12-07 · 24h 交付 0 单 · 无需你介入")
        self.assertNotIn("系统异常", text)

    def test_follow_ups_of_merged_prs_benched_models_and_the_reuse_of_lessons_are_shown(self) -> None:
        old = self.move(1)
        self.ledger.record(EventKind.FACT, old, {"followups": ["too old to show"]})
        self.now[0] = MONDAY_10 + 6 * 86400
        name = self.move(2)
        self.ledger.record(EventKind.FACT, name, {"followups": ["add the index", "", 3, "drop the flag"]})
        self.ledger.record(EventKind.FACT, f"{REPO}#3", {"followups": "not a list"})
        self.ledger.record(EventKind.GATE_DECISION, None, {"gate": "flow", "decision": "agent_benched",
                           "agent": "gemini", "role": "reviewer", "until": MONDAY_10 + 8 * WEEK_S, "faults": 4})
        self.ledger.record(EventKind.FACT, name, {"lessons_given": ["aaaaaaaaaaaa", "bbbbbbbbbbbb"]})
        self.ledger.record(EventKind.FACT, name, {"lessons_given": ["aaaaaaaaaaaa"]})
        self.ledger.record(EventKind.FACT, name, {"lessons_given": "junk"})
        self.now[0] = MONDAY_10 + 7 * 86400
        page = self.reports.daily_page()
        text, markup = render_text(page), render_html(page)
        part = self.section(text, "已合并 PR 留下的后续项（近 7 日）")
        self.assertIn(f"{name}：add the index；drop the flag", part)
        self.assertNotIn("too old", part)
        self.assertIn("被写手复用次数（近 7 日）：3 次（2 条不同教训，2 轮写手）", text)
        benched = self.section(text, "被停用的模型（近 7 日）")
        self.assertIn("gemini（reviewer）：停用到 ", benched)
        self.assertIn("故障 4 次", benched)
        self.assertEqual(balanced(markup).problems, [])

    def test_checklist_hits_count_only_entries_that_still_exist_and_no_dead_comparison_line(self) -> None:
        from autopilot.gate import checklist

        self.ledger.record(EventKind.FACT, f"{checklist.PREFIX}gone", {"hit": {"relevant": True}})
        _, text, _ = self.daily()
        self.assertIn("近 7 日命中 0 次，其中 0 次被判为相关", text)
        self.assertNotIn("已采纳优化的前后中位数对比", text)


WEEK_S = 7 * 86400


if __name__ == "__main__":
    unittest.main()
