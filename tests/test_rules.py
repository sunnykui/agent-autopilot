"""Rule tickets (gate/rules.py): a mistake that keeps coming back becomes an issue asking for a mechanism."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from autopilot.gate import checklist, rules
from autopilot.gate.broker import Broker, Refused
from autopilot.gate.flow_types import RepoConfig
from autopilot.kernel.ledger import Ledger
from tests.fakes import FakeForge
from tests.test_checklist import lesson

REPO = "o/r"
TICKET = "o/r#9"


class RuleTicketTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now = [1_000_000.0]
        self.ledger = Ledger(Path(tmp.name) / "ledger.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)
        self.ledger.create_ticket(TICKET, REPO)
        self.forge = FakeForge()
        self.broker = Broker(self.forge, self.ledger, settle_seconds=0)

    def learn(self, category: str, scope: str = "api/pay", text: str = "An empty cart was charged.") -> None:
        checklist.propose(self.ledger, REPO, [lesson("o/r#1", scope, category, text),
                                              lesson("o/r#2", scope, category, text)])  # fmt: skip

    def due(self, mode: str = "work", weekly: int = 2) -> list[str]:
        cfg = RepoConfig(REPO, assignee="me", rule_tickets=mode, rule_tickets_weekly=weekly)
        return rules.open_due(self.ledger, self.broker, cfg, TICKET, self.now[0])

    def test_a_learned_entry_gets_one_issue_that_asks_for_a_mechanism(self) -> None:
        self.learn("edge_cases")
        (said,) = self.due()
        self.assertIn("rule ticket #9001", said)
        ((repo, title, body, assignee),) = self.forge.new_issues
        entry = checklist.entry_id(REPO, "edge_cases")
        self.assertEqual((repo, title, assignee), (REPO, f"Rule: stop repeated edge_cases mistakes [{entry}]", "me"))
        for part in ("o/r#1, o/r#2", "`api/pay/`", "An empty cart was charged.", "a lint rule or a CI check"):
            self.assertIn(part, body)
        self.assertEqual(self.due(), [])  # once, ever
        self.assertEqual(len(self.forge.new_issues), 1)

    def test_open_mode_assigns_nobody_and_a_week_has_a_limit(self) -> None:
        for category in ("edge_cases", "security", "tests"):
            self.learn(category)
        self.assertEqual(len(self.due("open")), 2)
        self.assertEqual({issue[3] for issue in self.forge.new_issues}, {""})
        self.assertEqual(self.due("open"), [])
        self.now[0] += rules.WEEK + 1
        self.assertEqual(len(self.due("open")), 1)
        self.assertEqual(self.due("open", weekly=0), [])

    def test_an_issue_another_host_opened_is_not_opened_again(self) -> None:
        self.learn("edge_cases")
        # the other host saw the mistakes in another folder: the title is the same all the same
        title = f"Rule: stop repeated edge_cases mistakes [{checklist.entry_id(REPO, 'edge_cases')}]"
        self.forge.new_issues.append((REPO, title, "", ""))
        self.assertEqual(self.due(), [])
        self.assertEqual(len(self.forge.new_issues), 1)
        self.learn("security")
        self.assertEqual(len(self.due(weekly=1)), 1)  # and it does not count against this host's week

    def test_a_repository_that_takes_no_issues_loses_nothing(self) -> None:
        self.learn("edge_cases")
        self.learn("security")
        self.forge.no_issues = True
        (said,) = self.due()
        self.assertIn("no rule ticket could be opened", said)
        self.assertEqual(rules.opened(self.ledger, REPO), {})
        self.forge.no_issues = False
        self.broker.reconcile()
        self.assertEqual(len(self.due()), 2)

    def test_work_mode_gives_the_issue_what_the_intake_asks_for_and_a_closing_phrase_is_left_out(self) -> None:
        checklist.propose(self.ledger, REPO, [lesson("o/r#1", "api", "tests", "The change fixes #12 only by luck."),
                                              lesson("o/r#2", "api", "tests", "No test failed without the change.")])
        cfg = RepoConfig(REPO, assignee="me", rule_tickets="work", require_label="agent:auto")
        self.assertEqual(len(rules.open_due(self.ledger, self.broker, cfg, TICKET, self.now[0])), 1)
        self.assertEqual(self.forge.new_labels, [("agent:auto",)])
        self.assertNotIn("#12", self.forge.new_issues[0][2])
        self.assertIn("No test failed", self.forge.new_issues[0][2])

    def test_a_code_host_that_does_not_answer_leaves_it_for_the_next_time(self) -> None:
        self.learn("edge_cases")
        self.forge.fail_next(after_effect=False)
        self.assertEqual(self.due(), [])
        self.assertEqual(rules.opened(self.ledger, REPO), {})
        self.broker.reconcile()  # the gate's pass settles the send: no such issue was made
        self.assertEqual(len(self.due()), 1)
        self.assertEqual(len(self.forge.new_issues), 1)

    def test_an_issue_that_would_close_another_is_refused(self) -> None:
        with self.assertRaises(Refused):
            self.broker.open_issue(REPO, "Rule", "This fixes #12.", "", ticket_id=TICKET,
                                   generation=self.ledger.generation())  # fmt: skip


if __name__ == "__main__":
    unittest.main()
