"""A ticket that names a prerequisite ("Depends on #N", or the host's own phrases) waits for it: nothing is
claimed while the prerequisite is open, a ticket already claimed waits before analysis, and both go on by
themselves once it is closed (meme-sticker#1976-#1978, 2026-12-11: analysed and worked before #1975 had landed)."""

from __future__ import annotations

import dataclasses
import unittest
from typing import cast

from autopilot.gate.flow import RepoConfig, Step, TicketFlow, prerequisites
from autopilot.kernel.interfaces import IssueView
from autopilot.kernel.ledger import LedgerError
from autopilot.kernel.options import PREREQUISITE_PATTERNS
from autopilot.kernel.states import State
from tests import test_flow

REPO = test_flow.REPO
TICKET = f"{REPO}#1"


class PrerequisitesTest(unittest.TestCase):
    def test_the_phrases_name_issues_of_the_same_repository_only(self) -> None:
        zh = (*PREREQUISITE_PATTERNS, "须在", "依赖")
        both = "Depends on #5 and #6.\nBlocked by: #7"
        self.assertEqual(prerequisites(both, PREREQUISITE_PATTERNS, own=1), [5, 6, 7])
        self.assertEqual(prerequisites("After #9 is merged, change the copy.", PREREQUISITE_PATTERNS, own=1), [9])
        self.assertEqual(prerequisites("须在 #1975 合并并上线后开工；依赖 #12、#13", zh, own=1), [1975, 12, 13])
        self.assertEqual(prerequisites("Depends on example/other#5", PREREQUISITE_PATTERNS, own=1), [])  # another repo
        self.assertEqual(prerequisites("Depends on #1", PREREQUISITE_PATTERNS, own=1), [])  # itself
        self.assertEqual(prerequisites("This broke after the deploy (#40).", PREREQUISITE_PATTERNS, own=1), [])
        self.assertEqual(prerequisites("须在 #5 合并后开工", PREREQUISITE_PATTERNS, own=1), [])  # not configured


class PrerequisiteWordsTest(unittest.TestCase):
    """Review of 4803d12: Chinese without spaces, and phrases that say the opposite."""

    zh = (*PREREQUISITE_PATTERNS, "须在", "依赖")

    def test_chinese_without_spaces_names_the_prerequisite(self) -> None:
        self.assertEqual(prerequisites("须在#1975合并并上线后开工", self.zh, own=1), [1975])
        self.assertEqual(prerequisites("依赖#12、#13完成", self.zh, own=1), [12, 13])

    def test_a_negated_or_reversed_phrase_names_none(self) -> None:
        self.assertEqual(prerequisites("现在不再依赖 #12 了", self.zh, own=1), [])
        self.assertEqual(prerequisites("This no longer depends on #12.", self.zh, own=1), [])
        self.assertEqual(prerequisites("须在 #1975 之前合并", self.zh, own=1), [])
        self.assertEqual(prerequisites("须在#1975以前上线", self.zh, own=1), [])


class PrerequisiteFlowTest(unittest.TestCase):
    def setUp(self) -> None:
        self.h = test_flow.FlowTest("test_issue_to_merge")
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)
        self.forge = self.h.forge
        self.ledger = self.h.ledger
        self.now = self.h.now
        self.forge.open_issues[REPO] = []

    def flow(self, *, on: bool = True, extra: tuple[str, ...] = (), notify_after: int = 86400) -> TicketFlow:
        flow = self.h.flow()
        cast("dict[str, RepoConfig]", flow.repos)[REPO] = dataclasses.replace(
            RepoConfig(REPO, assignee="me"),
            prerequisite_patterns=(*PREREQUISITE_PATTERNS, *extra) if on else (),
            prerequisite_notify_after=notify_after,
        )
        return flow

    def prerequisite(self, number: int, state: str) -> None:
        self.forge.threads[(REPO, number)] = IssueView(number, "the prerequisite", "", state)

    def state(self) -> State | None:
        try:
            return self.ledger.ticket(TICKET).state
        except LedgerError:
            return None

    def test_an_open_prerequisite_keeps_the_ticket_unclaimed_until_it_is_closed(self) -> None:
        self.h.issue(1, "add() subtracts", "Depends on #5")
        self.prerequisite(5, "open")
        flow = self.flow()
        self.assertEqual(flow.run_once(), [])
        self.assertIn(self.state(), (None, State.ELIGIBLE))  # not claimed, no analysis, no writer
        self.assertEqual(self.h.writer.started, [])
        self.prerequisite(5, "closed")
        self.now[0] += 3600
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])

    def test_the_hosts_own_phrases_count_too(self) -> None:
        self.h.issue(1, "add() subtracts", "须在 #1975 合并并上线后开工")
        self.prerequisite(1975, "open")
        self.assertEqual(self.flow(extra=("须在",)).run_once(), [])
        self.assertIn(self.state(), (None, State.ELIGIBLE))

    def test_without_the_option_nothing_changes(self) -> None:
        self.h.issue(1, "add() subtracts", "Depends on #5")
        self.prerequisite(5, "open")
        self.assertEqual(self.flow(on=False).run_once(), [(TICKET, Step.PUBLISHED)])

    def test_a_claimed_ticket_waits_for_its_prerequisite_before_analysis_and_then_goes_on(self) -> None:
        self.h.issue(1, "add() subtracts", "Blocked by #5")
        self.prerequisite(5, "open")
        flow = self.flow(on=False)
        self.assertEqual(flow.intake(flow.repos[REPO]), TICKET)  # claimed before the option was on
        repos = cast("dict[str, RepoConfig]", flow.repos)
        repos[REPO] = dataclasses.replace(repos[REPO], prerequisite_patterns=PREREQUISITE_PATTERNS)
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.state(), State.WAITING_RESOURCE)  # a wait with a wake time, never the owner's
        self.assertTrue(str(self.ledger.ticket(TICKET).wake).startswith("at:"))
        self.assertEqual(self.h.writer.started, [])
        self.prerequisite(5, "closed")
        self.now[0] += 3600
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])


    def notices(self) -> list[str]:
        return [n.title for n in self.h.notifier.sent if "prerequisite" in n.title]

    def test_a_long_wait_for_a_prerequisite_is_told_to_the_owner_once(self) -> None:
        self.h.issue(1, "add() subtracts", "Depends on #5")
        self.prerequisite(5, "open")
        flow = self.flow(notify_after=3600)
        flow.run_once()
        self.assertEqual(self.notices(), [])  # not yet
        for _ in range(3):
            self.now[0] += 2400
            flow.run_once()
        self.assertEqual(len(self.notices()), 1)  # once, however long it goes on
        self.assertIn(self.state(), (None, State.ELIGIBLE))  # still not claimed: the wait itself is unchanged
        rebuilt = self.flow(notify_after=3600)  # a restarted gate reads the log, not its memory
        self.now[0] += 2400
        rebuilt.run_once()
        self.assertEqual(len(self.notices()), 1)

    def test_a_claimed_ticket_that_waits_long_is_told_too(self) -> None:
        self.h.issue(1, "add() subtracts", "Blocked by #5")
        self.prerequisite(5, "open")
        flow = self.flow(on=False, notify_after=3600)
        flow.intake(flow.repos[REPO])
        repos = cast("dict[str, RepoConfig]", flow.repos)
        repos[REPO] = dataclasses.replace(repos[REPO], prerequisite_patterns=PREREQUISITE_PATTERNS)
        for _ in range(4):
            flow.run_once()
            self.now[0] += 1200
        self.assertEqual(len(self.notices()), 1)
        self.assertIs(self.state(), State.WAITING_RESOURCE)

    def test_two_tickets_that_wait_for_each_other_are_told_at_once(self) -> None:
        self.h.issue(1, "add() subtracts", "Depends on #2")
        self.forge.threads[(REPO, 2)] = IssueView(2, "the other", "Depends on #1", "open")
        flow = self.flow()
        flow.run_once()
        self.assertEqual(len(self.notices()), 1)
        self.assertIn("each other", self.h.notifier.sent[-1].body)
        flow.run_once()
        self.assertEqual(len(self.notices()), 1)


if __name__ == "__main__":
    unittest.main()
