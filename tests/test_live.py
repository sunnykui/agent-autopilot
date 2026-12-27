"""The live check: a merged ticket's cases are checked on the deployed site in a browser (gate/live.py)."""

from __future__ import annotations

import base64
import json
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

from autopilot.gate.acceptance import Acceptance, AcceptSpec
from autopilot.gate.acceptance import parse as parse_acceptance
from autopilot.gate.flow import TicketFlow
from autopilot.gate.live import (
    CANNOT_TELL,
    ENFORCE,
    FAIL,
    KEY,
    MAX_TRIES,
    NOT_APPLICABLE,
    NOT_DEPLOYED,
    PASS,
    LiveCheck,
    LiveSpec,
    notes_of,
    parse,
    parse_verdict,
    report_lines,
)
from autopilot.kernel.interfaces import AgentResult, EndReason, LoginUnavailable, Usage
from autopilot.kernel.ledger import EventKind, Ledger
from autopilot.kernel.states import State
from tests.fakes import FakeAgent, FakeNotifier
from tests.test_routines import FakeOwner

REPO = "o/r"
ASK = 'I need to see it.\nINVESTIGATE: {"tool": "browser", "steps": "goto /settings\\nlook"}'


def answer(verdict: str, *cases: tuple[str, str, str], notes: tuple[tuple[str, str], ...] = ()) -> str:
    return "Done.\n" + json.dumps({
        "verdict": verdict, "cases": [{"case": c, "result": r, "saw": s} for c, r, s in cases],
        "notes": [{"where": w, "find": f} for w, f in notes],
    })  # fmt: skip


class Answers:
    """The read-only agent: gives the queued answers in turn and keeps what it was shown."""

    def __init__(self, *texts: str) -> None:
        self.texts = list(texts)
        self.seen: list[tuple[str, str, str]] = []  # (head, prompt, hint)
        self.out: set[str] = set()  # agents whose login is not usable

    def ask_read_only(self, agent: object, ticket: str, head: str, prompt: str, hint: str, stage: str) -> AgentResult:
        if getattr(agent, "name", "") in self.out:
            raise LoginUnavailable("no login")
        self.seen.append((head, prompt, hint))
        text = self.texts.pop(0) if self.texts else ""
        return AgentResult(EndReason.COMPLETED, Usage(known=True, cost_usd=0.0), text)


class LiveTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now = [1_000_000.0]
        self.ledger = Ledger(Path(tmp.name) / "ledger.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)
        self.owner = FakeOwner()
        self.owner.results["site"] = 0
        self.notifier = FakeNotifier()
        self.answers = Answers()
        self.known = {"m1", "m2", "m3"}  # commits the mirror holds
        self.failed: list[tuple[str, int, str, str]] = []
        self.broken = False  # the failure cannot be sent back (the forge is down)
        self.later: list[Callable[[], None]] = []  # checks begun and not run yet (defer=True)

    def tree_of(self, sha: str) -> str:
        if sha not in self.known:
            raise ValueError(sha)
        return sha

    def live(self, defer: bool = False, **spec: Any) -> LiveCheck:
        flow = SimpleNamespace(
            review_agents=[FakeAgent(name="reader", family="other")], analysts=[],
            triagers=[FakeAgent(name="second", family="third")],
            _wrote_all=lambda facts: frozenset({"writer"}), _quota_back=lambda family: 0.0,
            _benched=lambda name: 0.0, reviewers=lambda repo: self.answers,
            mirrors=lambda repo: SimpleNamespace(tree_of=self.tree_of),
        )  # fmt: skip

        def on_fail(ticket: str, issue: int, reason: str, run_id: str) -> str:
            if self.broken:
                raise OSError("forge down")
            self.failed.append((ticket, issue, reason, run_id))
            return ""

        return LiveCheck(cast(TicketFlow, flow), self.ledger, self.owner, {REPO: LiveSpec("site", **spec)},
                         self.notifier, clock=lambda: self.now[0], on_fail=on_fail,
                         spawn=self.later.append if defer else lambda work: work())  # fmt: skip

    def merged(self, number: int, merge: str = "m1", **facts: object) -> str:
        ticket = f"{REPO}#{number}"
        self.ledger.create_ticket(ticket, REPO)
        self.ledger.record(EventKind.FACT, ticket, {"issue": number, "title": "Dark mode", "body": "Add dark mode.",
                                                    "merge_sha": merge, **facts})  # fmt: skip
        for target in (State.CLAIMED, State.RUNNING, State.PUBLISHED, State.ENQUEUED, State.MERGED):
            self.ledger.move_ticket(ticket, target, reason="test", slot_limit=99)
        return ticket

    def sessions(self, *rows: tuple[bool, str]) -> None:
        self.owner.files["site"] = {"results.json": json.dumps(
            {"results": [{"request": {"tool": "browser"}, "ok": ok, "text": text} for ok, text in rows]})}  # fmt: skip

    def decisions(self, ticket: str) -> list[dict[str, Any]]:
        return [dict(e.payload) for e in self.ledger.events(kind=EventKind.GATE_DECISION, ticket_id=ticket)
                if e.payload.get("gate") == KEY]  # fmt: skip

    def test_the_model_asks_for_sessions_reads_what_the_page_showed_and_its_verdict_frees_the_ticket(self) -> None:
        cases = {"cases": [{"case": "the switch turns the page dark", "check": "browser"}]}
        ticket = self.merged(1, analysis=cases)
        self.answers.texts = [ASK, answer(PASS, ("the switch turns the page dark", PASS, "the page went dark"),
                                          notes=(("/settings", "the switch is role:switch:Dark mode"),))]  # fmt: skip
        self.sessions((True, "1 ok goto /settings\nvisible text: Dark mode"))
        live = self.live()
        self.assertTrue(live.pending(ticket))
        live.run_once()
        self.assertFalse(live.pending(ticket))
        (name, _, env), = self.owner.started
        asked = json.loads(base64.urlsafe_b64decode(env["AP_Q1"]))
        self.assertEqual((name, asked["steps"], asked["merge"]), ("site", "goto /settings\nlook", "m1"))
        first, second = self.answers.seen
        self.assertEqual(first[0], "m1")  # the code as merged is what the model reads
        self.assertIn("the switch turns the page dark", first[2])
        self.assertIn("visible text: Dark mode", second[2])  # the page, as data, in the second run
        self.assertNotIn('"merge"', second[2])
        self.assertEqual(self.decisions(ticket)[-1]["decision"], PASS)
        self.assertEqual(notes_of(self.ledger, REPO), [("/settings", "the switch is role:switch:Dark mode")])
        other = self.merged(2, "m2")
        self.answers.texts = [answer(NOT_APPLICABLE)]
        live.run_once()
        self.assertIn("role:switch:Dark mode", self.answers.seen[-1][1])  # the next check starts from the note
        self.assertEqual(self.decisions(other)[-1]["decision"], NOT_APPLICABLE)
        self.assertEqual(self.failed, [])

    def test_an_agent_that_is_not_logged_in_is_passed_over_for_the_next(self) -> None:
        ticket = self.merged(1)
        self.sessions((True, "1 ok goto /settings"))
        self.answers.out = {"reader"}
        self.answers.texts = [ASK, answer(PASS, ("dark", PASS, "the page went dark"))]
        live = self.live()
        live.run_once()
        self.assertEqual(self.decisions(ticket)[-1]["agent"], "second")
        late = self.merged(2, "m2")
        self.answers.out = {"reader", "second"}  # nobody can begin: the try is given back
        live.run_once()
        self.assertEqual(live.state_of(late)["tries"], 0)
        self.assertIn("reader: not logged in", live.state_of(late)["waits"])

    def test_a_merge_that_is_not_on_the_site_yet_is_tried_again_later_and_costs_no_try(self) -> None:
        ticket = self.merged(1)
        self.answers.texts = [ASK]
        self.sessions((False, f"{NOT_DEPLOYED}: the deploy of m1 is still running"))
        live = self.live(retry_seconds=300)
        live.run_once()
        self.assertTrue(live.pending(ticket))
        self.assertEqual(live.state_of(ticket)["tries"], 0)
        self.answers.texts = [answer(PASS, ("dark", PASS, "dark"))]
        live.run_once()
        self.assertEqual(len(self.answers.seen), 1)  # not before the retry time
        self.now[0] += 301
        live.run_once()
        self.assertFalse(live.pending(ticket))

    def test_a_failure_is_only_reported_unless_the_repository_enforces_it(self) -> None:
        saw = ("the switch turns the page dark", FAIL, "the page stayed light")
        self.sessions((True, "1 ok goto /settings"))
        ticket = self.merged(1)
        self.answers.texts = [ASK, answer(FAIL, saw)]
        live = self.live()
        live.run_once()
        self.assertTrue(live.pending(ticket))  # recorded by the check; the gate's own pass acts on it
        self.assertEqual(self.notifier.sent, [])
        live.run_once()
        self.assertFalse(live.pending(ticket))  # report mode: the acceptance goes on
        self.assertEqual(self.failed, [])
        self.assertIn("the page stayed light", self.notifier.sent[-1].body)
        self.assertFalse(self.notifier.sent[-1].urgent)
        enforced = self.merged(2, "m2")
        self.answers.texts = [ASK, answer(PASS, saw)]  # says pass but lists a failed case: a failure
        live = self.live(mode=ENFORCE)
        live.run_once()
        self.assertEqual(self.failed, [])
        self.broken = True  # the failure cannot be sent back now: the ticket stays held and it is tried again
        live.run_once()
        self.assertTrue(live.pending(enforced))
        self.broken = False
        live.run_once()
        ((failed, issue, reason, run_id),) = self.failed
        self.assertEqual((failed, issue, run_id), (enforced, 2, "live-m2"))
        self.assertIn("the page stayed light", reason)
        self.assertFalse(live.pending(enforced))
        live.run_once()
        self.assertEqual(len(self.failed), 1)

    def test_a_verdict_without_a_look_at_the_site_is_no_finding(self) -> None:
        ticket = self.merged(1)
        self.answers.texts = [answer(FAIL, ("dark", FAIL, "the code looks wrong"))]
        live = self.live(mode=ENFORCE)
        live.run_once()
        live.run_once()
        self.assertEqual(self.decisions(ticket)[-1]["decision"], CANNOT_TELL)
        self.assertEqual((self.failed, live.pending(ticket)), ([], False))

    def test_a_running_check_is_never_given_up_and_its_verdict_counts(self) -> None:
        ticket = self.merged(1)
        self.ledger.record(EventKind.FACT, ticket, {KEY: {"merge": "m1", "first": self.now[0], "tries": MAX_TRIES - 1}})
        self.sessions((True, "1 ok goto /settings"))
        self.answers.texts = [ASK, answer(FAIL, ("dark", FAIL, "the page stayed light"))]
        live = self.live(mode=ENFORCE, defer=True)
        live.run_once()  # the last check allowed begins ...
        self.now[0] += 100 * 3600
        live.run_once()  # ... and while it runs nothing is decided over it, however long it takes
        self.assertEqual(self.decisions(ticket), [])
        self.later.pop()()
        live.run_once()
        self.assertEqual(len(self.failed), 1)

    def test_a_check_of_a_merge_that_was_replaced_decides_nothing(self) -> None:
        ticket = self.merged(1)
        self.sessions((True, "1 ok goto /settings"))
        self.answers.texts = [ASK, answer(FAIL, ("dark", FAIL, "the page stayed light"))]
        live = self.live(mode=ENFORCE, defer=True)
        live.run_once()
        self.ledger.record(EventKind.FACT, ticket, {"merge_sha": "m2"})  # a fix was merged meanwhile
        self.later.pop()()
        self.assertEqual([d for d in self.decisions(ticket) if d["decision"] == FAIL], [])
        self.assertEqual(live.state_of(ticket), {})
        self.assertTrue(live.pending(ticket))  # the new merge gets its own check

    def test_the_hours_run_from_when_the_merge_was_seen_even_if_no_check_could_begin(self) -> None:
        ticket = self.merged(1)
        live = self.live(give_up_hours=1)
        live.busy = lambda: True
        live.run_once()
        self.assertEqual(self.answers.seen, [])
        self.now[0] += 3601
        live.run_once()
        self.assertEqual(self.decisions(ticket)[-1]["decision"], CANNOT_TELL)

    def test_a_command_that_did_not_run_costs_no_try_and_a_request_too_long_is_answered_not_run(self) -> None:
        ticket = self.merged(1)
        self.owner.broken.add("start")
        self.answers.texts = [ASK]
        live = self.live(retry_seconds=30)
        live.run_once()
        self.assertEqual((live.state_of(ticket)["tries"], self.decisions(ticket)), (0, []))
        self.owner.broken.clear()
        self.now[0] += 31
        long = json.dumps({"tool": "browser", "steps": "expect " + "x" * 1455})  # fits alone, not with the merge
        self.answers.texts = ["INVESTIGATE: " + long, answer(CANNOT_TELL)]
        live.run_once()
        self.assertEqual(self.owner.started, [])
        self.assertIn("the request is too long", self.answers.seen[-1][2])

    def test_a_pass_needs_a_case_seen_passing(self) -> None:
        found = parse_verdict(answer(PASS, ("dark", CANNOT_TELL, "could not reach the page")))
        assert found is not None
        self.assertEqual(found.verdict, CANNOT_TELL)
        self.assertIsNone(parse_verdict("no JSON here"))
        self.assertIsNone(parse_verdict(json.dumps({"verdict": "great"})))
        kept = parse_verdict(answer(PASS, ("dark", PASS, "dark"), notes=(("settings", "no path"), ("/a", "b"))))
        assert kept is not None
        self.assertEqual(kept.notes, (("/a", "b"),))

    def test_a_check_that_never_ends_is_given_up_as_cannot_tell(self) -> None:
        ticket = self.merged(1)
        live = self.live(retry_seconds=30)
        for _ in range(MAX_TRIES):  # the model answers nothing usable, every time
            self.answers.texts = ["I am not sure."]
            live.run_once()
            self.now[0] += 31
        self.assertTrue(live.pending(ticket))
        live.run_once()
        self.assertFalse(live.pending(ticket))
        self.assertEqual(self.decisions(ticket)[-1]["decision"], CANNOT_TELL)
        late = self.merged(2, "m9")  # its merge never reaches the mirror
        self.now[0] += 2 * 3600
        live = self.live(give_up_hours=1, retry_seconds=30)
        live.run_once()
        self.assertTrue(live.pending(late))
        self.now[0] += 3601
        live.run_once()
        self.assertEqual(self.decisions(late)[-1]["decision"], CANNOT_TELL)

    def test_the_acceptance_command_does_not_get_a_ticket_whose_check_has_no_verdict(self) -> None:
        held, free = self.merged(1), self.merged(2, "m2")
        self.ledger.record(EventKind.FACT, free, {KEY: {"merge": "m2", "verdict": PASS}})
        live = self.live()
        accept = Acceptance(self.ledger, self.owner, {REPO: AcceptSpec("accept")}, self.notifier,
                            clock=lambda: self.now[0], hold=live.pending)  # fmt: skip
        accept.run_once()
        self.assertEqual(self.owner.started[-1][2], {"AP_ACCEPT_ISSUES": "2"})
        self.assertTrue(live.pending(held))

    def test_the_table_is_read_strictly(self) -> None:
        spec = parse_acceptance({"command": "accept", "live": {"command": "site", "mode": "enforce"}}, "x")
        self.assertEqual(spec.live, LiveSpec("site", mode=ENFORCE))
        for bad in ({"command": ""}, {"command": "site", "mode": "block"}, {"command": "site", "rounds": 3},
                    {"command": "site", "max_rounds": 9}, "site"):  # fmt: skip
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse(bad, "x")
        for bad in ({"handoff": True, "live": {"command": "site"}},
                    {"command": "accept", "max_fix_forwards": 0, "live": {"command": "site", "mode": "enforce"}}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse_acceptance(bad, "x")

    def test_the_report_counts_the_verdicts_and_names_the_failures(self) -> None:
        self.assertEqual(report_lines(self.ledger, 0.0), [])
        for number, verdict in ((1, PASS), (2, FAIL), (3, CANNOT_TELL)):
            self.merged(number, f"m{number}")
            self.sessions((True, "1 ok goto /settings"))
            self.answers.texts = [ASK, answer(verdict, ("dark", verdict, "what the page showed"))]
            self.live().run_once()
        lines = report_lines(self.ledger, 0.0)
        self.assertIn(f"{REPO}：通过 1、失败 1、无法判断 1、与界面无关 0（真正在站点上看到结果的 2/3）", lines[0])
        self.assertIn(f"{REPO}#2：dark: what the page showed", lines[1])


if __name__ == "__main__":
    unittest.main()
