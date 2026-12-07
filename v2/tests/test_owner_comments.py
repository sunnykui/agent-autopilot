"""A ticket that waits for the owner says so once on its issue (option notify.issue_comments)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from autopilot.gate.broker import Broker
from autopilot.gate.executor import PatchRules, WriteExecutor
from autopilot.gate.flow import Limits, RepoConfig, Step, TicketFlow, resume_hint
from autopilot.gate.mirror import Identity, Mirror
from autopilot.gate.review import Reviewer
from autopilot.gate.testcheck import TestChecker, TestRules
from autopilot.kernel.interfaces import Issue
from autopilot.kernel.ledger import Ledger
from autopilot.kernel.states import State
from autopilot.plugins.fakes import FakeAgent, FakeForge, FakeNotifier
from autopilot.plugins.isolation_local import LocalIsolation
from tests.test_flow import CALC, PASS, TESTS, ScriptedReviewer, git

REPO = "o/r"
NOTHING = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py"  # fixes the bug, adds no test: pauses the ticket
TICKET = "o/r#1"


class FlowFixture(unittest.TestCase):
    """A ticket flow over a fake code host whose writer pauses the ticket for the owner (no tests of its own)."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        origin = root / "origin"
        origin.mkdir()
        git(origin, "init", "-q", "-b", "main")
        (origin / "calc.py").write_text(CALC)
        (origin / "test_calc.py").write_text(TESTS)
        git(origin, "add", "-A")
        git(origin, "commit", "-q", "-m", "base")
        self.now = [1000.0]
        self.ledger = Ledger(root / "ledger.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)
        self.forge = FakeForge(sources={REPO: origin})
        self.forge.open_issues[REPO] = [Issue(1, "add() subtracts", "", frozenset(), frozenset({"me"}))]
        self.mirror = Mirror.init(root / "mirror.git")
        self.rooms = LocalIsolation()
        self.notifier = FakeNotifier()
        self.writer = FakeAgent(family="writer-family", script=NOTHING)

    def flow(self, **config: object) -> TicketFlow:
        executor = WriteExecutor(
            self.mirror, self.ledger, PatchRules(protected=(".github/**",)), Identity("gate", "g@example.invalid"),
            clock=lambda: self.now[0],
        )  # fmt: skip
        return TicketFlow(
            ledger=self.ledger, forge=self.forge, broker=Broker(self.forge, self.ledger, settle_seconds=0),
            rooms=self.rooms, mirrors=lambda repo: self.mirror, executors=lambda repo: executor,
            checkers=lambda repo: TestChecker(self.mirror, self.ledger, self.rooms, TestRules(timeout_seconds=60)),
            reviewers=lambda repo: Reviewer(self.mirror, self.ledger, self.rooms, timeout_seconds=60),
            writer=self.writer, review_agents=[ScriptedReviewer("other-family", [PASS])],
            repos={REPO: RepoConfig(REPO, assignee="me", **config)},  # type: ignore[arg-type]
            notifier=self.notifier, clock=lambda: self.now[0], limits=Limits(max_writer_runs=4),
        )  # fmt: skip

    def notes(self) -> list[str]:
        return list(self.forge.notes.get((REPO, 1), []))



class OwnerCommentTest(FlowFixture):
    def test_a_pause_for_the_owner_is_one_comment_with_why_and_what_to_do(self) -> None:
        flow = self.flow(owner_comments=True)
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertEqual(len(self.notes()), 1)
        text = self.notes()[0]
        self.assertIn("waiting for you", text)
        self.assertIn("the writer changed nothing", text)
        self.assertIn("autopilot approve ask --config &lt;host file&gt; resume 'o/r#1'", text)  # shown, not eaten
        self.assertIn("<!-- op:", text)  # the broker's marker: reconciliation can tell it was posted
        flow.run_once()
        flow.run_once()
        self.assertEqual(len(self.notes()), 1)  # once per cause per pause

    def test_after_the_owner_resumes_the_next_pause_is_news_again(self) -> None:
        flow = self.flow(owner_comments=True)
        flow.run_once()
        flow.resume(TICKET)
        flow.run_once()
        self.assertEqual(len(self.notes()), 2)

    def test_the_ticket_let_go_is_not_a_wait_and_says_nothing_on_the_issue(self) -> None:
        flow = self.flow(owner_comments=True)
        flow.run_once()
        self.assertEqual(len(self.notes()), 1)
        flow._release(TICKET, "its issue was closed")
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)
        self.assertEqual(len(self.notes()), 1)  # a notice for the owner, no new comment

    def test_non_convergence_and_base_trouble_are_owner_waits_and_comment_once(self) -> None:
        flow = self.flow(owner_comments=True)
        flow.run_once()
        for why in ("the review does not converge: each of the last rounds blocked on the same place",
                    "main moved 3 times since the change was made; the gate stops keeping up with it by itself",
                    "the required CI checks fail on main as well as on this change; it has stayed so for 3 waits"):
            flow.resume(TICKET)
            flow._wait_human(TICKET, why)
            flow._notify(TICKET, "waiting_human", why, urgent=False)  # the same pause again: nothing new
        self.assertEqual(len(self.notes()), 4)

    def test_it_is_off_unless_the_repository_asks_for_it(self) -> None:
        self.flow().run_once()
        self.assertEqual(self.notes(), [])
        self.assertEqual(len(self.notifier.sent), 1)  # the notifier still hears

    def test_a_credential_in_the_reason_never_reaches_the_issue(self) -> None:
        flow = self.flow(owner_comments=True)
        flow.run_once()
        flow.resume(TICKET)
        flow._wait_human(TICKET, "boom Authorization: Bearer abcdefghijklmnop and password=hunter2hunter2")
        text = "\n".join(self.notes())
        self.assertIn("boom", text)
        for secret in ("abcdefghijklmnop", "hunter2"):
            self.assertNotIn(secret, text)

    def test_a_reason_the_code_host_rules_refuse_still_tells_the_owner(self) -> None:
        flow = self.flow(owner_comments=True)
        flow.run_once()
        flow.resume(TICKET)
        flow._wait_human(TICKET, "the suite says it fixes #1 now")  # an issue-closing phrase
        self.assertEqual(len(self.notes()), 2)
        self.assertNotIn("fixes #1", self.notes()[1])
        self.assertIn("daily report", self.notes()[1])

    def test_a_comment_whose_send_failed_is_sent_on_a_later_pass_once(self) -> None:
        self.forge.fail_next(after_effect=False)  # the code host is down for the first write
        flow = self.flow(owner_comments=True)
        flow.run_once()
        self.assertEqual(self.notes(), [])
        for _ in range(3):
            flow.run_once()
        self.assertEqual(len(self.notes()), 1)

    def test_a_comment_sent_but_not_confirmed_is_not_sent_twice(self) -> None:
        self.forge.fail_next(after_effect=True)  # it landed, the answer did not come back
        flow = self.flow(owner_comments=True)
        flow.run_once()
        for _ in range(3):
            flow.run_once()
        self.assertEqual(len(self.notes()), 1)

    def test_the_comment_that_cannot_be_sent_never_breaks_the_flow(self) -> None:
        def broken(repo: str, number: int) -> list[str]:
            raise RuntimeError("boom")

        self.forge.comments = broken  # type: ignore[method-assign]
        flow = self.flow(owner_comments=True)
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertIn(resume_hint(TICKET), self.notifier.sent[0].body)


if __name__ == "__main__":
    unittest.main()
