"""The ends of a ticket's life: finishing work that no delivery follows, issues reopened after the gate was done
with them, and the end-to-end requirement when the analysis could not be made."""

from __future__ import annotations

import json
import unittest
from dataclasses import replace

from autopilot.gate import e2e
from autopilot.gate.broker import branch_of
from autopilot.gate.flow import RepoConfig, Step, TicketFlow
from autopilot.kernel.interfaces import CheckState, ForgeTemporaryError, Issue, IssueView
from autopilot.kernel.ledger import EventKind
from autopilot.kernel.states import State
from tests import test_flow
from tests.test_flow import FIX, REPO

TICKET = "o/r#1"
GRACE = 601  # a little more than the wait after the gate's own last move on a ticket


class Harness(unittest.TestCase):
    """The ticket flow harness of test_flow, borrowed (not inherited: its own tests would run again here)."""

    def setUp(self) -> None:
        self.h = test_flow.FlowTest("test_issue_to_merge")
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)
        self.ledger, self.forge, self.writer, self.now = self.h.ledger, self.h.forge, self.h.writer, self.h.now

    def flow(self) -> TicketFlow:
        return self.h.flow()

    def head_of(self, ticket: str) -> str:
        return self.h.head_of(ticket)

    def issue(self, number: int, title: str, body: str = "") -> None:
        self.h.issue(number, title, body)


class Merged(Harness):
    """A repository without delivery: its merged tickets are finished by the gate itself."""

    def merge(self, flow: TicketFlow) -> None:
        flow.run_once()
        self.forge.checks[(REPO, self.head_of(TICKET))] = CheckState.PASSED
        flow.run_once()


class FinishTest(Merged):
    def test_a_merged_ticket_of_a_repository_without_delivery_is_commented_closed_and_finished(self) -> None:
        flow = self.flow()
        self.merge(flow)
        number = int(str(self.ledger.facts(TICKET)["pull"]))
        self.assertIs(self.ledger.ticket(TICKET).state, State.CLOSED)
        self.assertIn((REPO, 1), self.forge.closed_issues)
        notes = self.forge.notes[(REPO, 1)]
        self.assertEqual(len(notes), 1)
        self.assertIn(f"PR #{number}", notes[0])
        self.assertEqual(self.ledger.published_open(REPO), 0)  # the repository's allowance is free again

    def test_a_crash_between_the_steps_is_finished_once_without_a_second_comment(self) -> None:
        flow = self.flow()
        close, failures = self.forge.close_issue, [ForgeTemporaryError("down")]

        def flaky(repo: str, number: int) -> None:  # the process dies (here: the host fails) after the comment
            if failures:
                raise failures.pop()
            close(repo, number)

        self.forge.close_issue = flaky  # type: ignore[method-assign]
        self.merge(flow)
        self.assertIs(self.ledger.ticket(TICKET).state, State.MERGED)  # nothing was lost, nothing is done twice
        self.assertEqual(len(self.forge.notes[(REPO, 1)]), 1)
        self.now[0] += 600
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.CLOSED)
        flow.run_once()
        self.assertEqual(len(self.forge.notes[(REPO, 1)]), 1)

    def test_a_comment_whose_outcome_is_unknown_is_not_posted_again(self) -> None:
        flow = self.flow()
        flow.run_once()
        self.forge.checks[(REPO, self.head_of(TICKET))] = CheckState.PASSED
        self.forge.fail_next(after_effect=True)  # lands on the merge itself: the pass ends with the ticket merged
        flow.run_once()
        for _ in range(3):
            flow.run_once()
        self.assertEqual(len(self.forge.notes.get((REPO, 1), [])), 1)

    def test_a_repository_with_delivery_is_not_finished_here(self) -> None:
        flow = self.flow()
        flow.repos = {REPO: RepoConfig(REPO, assignee="me", delivers=True)}
        self.merge(flow)
        self.assertIs(self.ledger.ticket(TICKET).state, State.MERGED)
        self.assertNotIn((REPO, 1), self.forge.closed_issues)


class ReopenTest(Merged):
    def finished(self) -> TicketFlow:
        flow = self.flow()
        self.merge(flow)
        self.assertIs(self.ledger.ticket(TICKET).state, State.CLOSED)
        return flow

    def test_a_listing_that_still_shows_the_issue_the_gate_just_closed_does_not_start_it_again(self) -> None:
        flow = self.finished()  # the fake listing keeps showing the closed issue, as a lagging code host does
        for _ in range(3):
            self.now[0] += 60
            self.assertEqual(flow.run_once(), [])
        self.assertIs(self.ledger.ticket(TICKET).state, State.CLOSED)

    def test_an_issue_reopened_after_the_grace_starts_again_as_fresh_work(self) -> None:
        flow = self.finished()
        self.forge.closed_issues.discard((REPO, 1))  # the owner reopened it
        self.now[0] += 60
        self.assertEqual(flow.run_once(), [])  # too soon after the gate's own close: a lagging listing is no news
        self.now[0] += GRACE
        steps = flow.run_once()
        self.assertEqual([t for t, _ in steps], [TICKET])
        self.assertIs(self.ledger.ticket(TICKET).state, State.PUBLISHED)
        facts = self.ledger.facts(TICKET)
        self.assertEqual(facts["reopens"], 1)
        self.assertEqual(facts["writer_runs"], 1)  # its counters started again
        self.assertEqual(self.ledger.published_open(REPO), 1)
        moves = [e.payload["to"] for e in self.ledger.events(kind=EventKind.TICKET, ticket_id=TICKET)]
        self.assertEqual(moves[moves.index("closed") + 1], "eligible")  # the history is kept, not rewritten

    def test_a_released_ticket_whose_issue_is_assigned_again_starts_again(self) -> None:
        flow = self.flow()
        flow.run_once()
        self.forge.threads[(REPO, 1)] = IssueView(1, "t", "b", "open")  # taken from the owner: let go
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)
        del self.forge.threads[(REPO, 1)]  # assigned to the owner again (the listing still has it)
        self.now[0] += GRACE
        flow.run_once()
        # Its pull request is still open (someone may be working on it): new work would push over it.
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)
        number = int(str(self.ledger.facts(TICKET)["pull"]))
        self.forge.pulls[(REPO, number)] = replace(self.forge.pulls[(REPO, number)], closed=True)
        self.ledger.record(EventKind.FACT, TICKET, {"local_review": {"head": "x", "verdict": "fail", "reworks": 1}})
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.PUBLISHED)
        self.assertEqual(self.ledger.facts(TICKET)["reopens"], 1)
        self.assertIsNone(self.ledger.facts(TICKET)["local_review"])  # a new life: its reworks are counted again

    def test_a_ticket_let_go_with_the_hold_and_handed_back_carries_on_on_its_open_pull_request(self) -> None:
        # 2026-12-20: such tickets were never taken again (their pull request was open) although the notice said
        # removing the label hands them back; and a peer's push in a life of its own made the branch "moved
        # outside the gate" for the next life here. Must also work when multi-host ClaimBook is enabled.
        from autopilot.gate.claims import ClaimBook

        flow = self.flow()
        flow.claims = ClaimBook(self.forge, "host-a", clock=lambda: int(self.now[0]))
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.PUBLISHED)
        number = str(self.ledger.facts(TICKET)["pull"])
        flow.hold_and_release(TICKET, "the owner looks first")
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)
        branch = branch_of(TICKET)
        self.forge.branches[(REPO, branch)] = "e" * 40  # another host pushed to it in a life of its own
        self.now[0] += GRACE
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)  # held: nothing starts
        issue = self.forge.open_issues[REPO][0]
        self.forge.open_issues[REPO][0] = replace(issue, labels=frozenset())  # the owner takes the label off
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.PUBLISHED)
        facts = self.ledger.facts(TICKET)
        self.assertEqual(facts["reopens"], 1)
        self.assertEqual(str(facts["pull"]), number)  # the same pull request, not a second one
        self.assertEqual(self.forge.branches[(REPO, branch)], facts["head"])

    def test_a_hold_keeps_the_gate_from_closing_a_merged_issue(self) -> None:
        flow = self.flow()
        finish = flow._finish_merged
        flow._finish_merged = lambda: None  # type: ignore[method-assign]
        self.merge(flow)
        self.assertIs(self.ledger.ticket(TICKET).state, State.MERGED)
        flow.repos[REPO] = replace(flow.repos[REPO], hold="owner hold")  # type: ignore[index]
        finish()
        self.assertNotIn((REPO, 1), self.forge.closed_issues)
        self.assertIs(self.ledger.ticket(TICKET).state, State.MERGED)
        flow.repos[REPO] = replace(flow.repos[REPO], hold="")  # type: ignore[index]
        finish()
        self.assertIs(self.ledger.ticket(TICKET).state, State.CLOSED)

    def test_an_issue_that_is_closed_on_the_host_is_never_started_even_when_listed(self) -> None:
        flow = self.finished()
        self.now[0] += 10 * GRACE
        for _ in range(2):
            self.assertEqual(flow.run_once(), [])
        self.assertIs(self.ledger.ticket(TICKET).state, State.CLOSED)

    def test_a_ticket_in_work_is_not_touched_by_the_listing(self) -> None:
        flow = self.flow()
        flow.run_once()
        self.now[0] += 10 * GRACE
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.PUBLISHED)
        self.assertNotIn("reopens", self.ledger.facts(TICKET))

    def test_a_view_that_cannot_be_read_waits(self) -> None:
        flow = self.finished()
        self.forge.closed_issues.discard((REPO, 1))
        self.now[0] += 10 * GRACE
        self.forge.threads[(REPO, 1)] = IssueView(1, "t", "b", "open")
        self.forge.read_error = ForgeTemporaryError("down")
        self.assertEqual(flow.run_once(), [])
        self.assertIs(self.ledger.ticket(TICKET).state, State.CLOSED)

    def test_handed_back_ticket_keeps_analysis_head_and_pr_without_rewriting(self) -> None:
        ready = json.dumps({"verdict": "ready", "reasons": [], "suggestion": "", "plan": "fix add",
                            "files": ["calc.py"], "cases": [{"case": "add(2,2)==4", "check": "test"}]})
        flow, analyst = self.h.analysed([ready])
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.PUBLISHED)
        facts_before = self.ledger.facts(TICKET)
        head_before = facts_before["head"]
        pull_before = facts_before["pull"]
        analysis_before = facts_before["analysis"]
        self.assertEqual(len(analyst.seen), 1)
        self.assertEqual(len(self.writer.started), 1)
        flow.hold_and_release(TICKET, "cost stop")
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)
        issue = self.forge.open_issues[REPO][0]
        self.forge.open_issues[REPO][0] = replace(issue, labels=frozenset())
        self.now[0] += GRACE
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.PUBLISHED)
        facts_after = self.ledger.facts(TICKET)
        self.assertEqual(facts_after["reopens"], 1)
        self.assertEqual(facts_after["head"], head_before)
        self.assertEqual(facts_after["pull"], pull_before)
        self.assertEqual(facts_after["analysis"], analysis_before)
        self.assertEqual(len(analyst.seen), 1, "analysis must not be rerun when issue text did not change")
        self.assertEqual(len(self.writer.started), 1, "writer must not rerun when PR head is unchanged")

    def test_handed_back_ticket_after_issue_edit_clears_head_and_reanalyses(self) -> None:
        ready = json.dumps({"verdict": "ready", "reasons": [], "suggestion": "", "plan": "fix add",
                            "files": ["calc.py"], "cases": [{"case": "add(2,2)==4", "check": "test"}]})
        flow, analyst = self.h.analysed([ready, ready])
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.PUBLISHED)
        old_head = self.ledger.facts(TICKET)["head"]
        flow.hold_and_release(TICKET, "owner narrows scope")
        issue = self.forge.open_issues[REPO][0]
        self.forge.open_issues[REPO][0] = replace(issue, body="narrowed scope", labels=frozenset())
        self.now[0] += GRACE
        flow.run_once()
        self.assertEqual(len(analyst.seen), 2, "edited issue must be re-analysed")
        self.assertNotEqual(self.ledger.facts(TICKET).get("head"), old_head)

    def test_handed_back_ticket_before_pr_keeps_analysis(self) -> None:
        ready = json.dumps({"verdict": "ready", "reasons": [], "suggestion": "", "plan": "fix add",
                            "files": ["calc.py"], "cases": [{"case": "add(2,2)==4", "check": "test"}]})
        flow, analyst = self.h.analysed([ready])
        self.ledger.create_ticket(TICKET, REPO)
        issue = self.forge.open_issues[REPO][0]
        flow._fact(TICKET, issue=issue.number, title=issue.title, body=issue.body, kind="bug")
        self.ledger.move_ticket(TICKET, State.CLAIMED, reason="assigned", slot_limit=flow.limits.slots)
        self.ledger.move_ticket(TICKET, State.RUNNING, reason="started", slot_limit=flow.limits.slots)
        base = flow.mirrors(REPO).fetch(self.forge, REPO, flow.repos[REPO].base_branch)
        flow._fact(TICKET, base=base)
        self.assertIsNone(flow._analyse(TICKET, flow.repos[REPO]))
        self.assertEqual(len(analyst.seen), 1)
        flow.hold_and_release(TICKET, "cost stop during write")
        self.forge.open_issues[REPO][0] = replace(issue, labels=frozenset())
        self.now[0] += GRACE
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.PUBLISHED)
        self.assertEqual(len(analyst.seen), 1, "existing analysis must be reused before PR exists")

    def test_handed_back_ticket_branch_read_error_does_not_keep_stale_head(self) -> None:
        flow = self.flow()
        flow.run_once()
        old_head = str(self.ledger.facts(TICKET)["head"])
        flow.hold_and_release(TICKET, "cost stop")
        issue = self.forge.open_issues[REPO][0]
        self.forge.open_issues[REPO][0] = replace(issue, labels=frozenset())

        def branch_down(repo: str, branch: str) -> str | None:
            raise ForgeTemporaryError("down")

        self.forge.branch_head = branch_down  # type: ignore[method-assign]
        flow._reopen(TICKET, replace(issue, labels=frozenset()))
        self.assertEqual(self.ledger.facts(TICKET).get("head"), "")
        self.assertNotEqual(self.ledger.facts(TICKET).get("head"), old_head)

    def test_handed_back_ticket_with_blocked_analysis_does_not_preserve_analysis_of(self) -> None:
        flow = self.flow()
        flow.run_once()
        flow._fact(TICKET, analysis_of="k1", analysis={"verdict": "blocked", "reasons": ["x"]})
        flow.hold_and_release(TICKET, "blocked")
        issue = self.forge.open_issues[REPO][0]
        flow._reopen(TICKET, replace(issue, labels=frozenset()))
        self.assertIsNone(self.ledger.facts(TICKET).get("analysis_of"))
        self.assertIsNotNone(self.ledger.facts(TICKET).get("analysis"))

    def test_externally_merged_released_ticket_is_adopted_for_delivery_and_closing(self) -> None:
        flow = self.flow()
        flow.repos = {REPO: replace(flow.repos[REPO], delivers=True)}
        flow.run_once()
        number = int(str(self.ledger.facts(TICKET)["pull"]))
        flow.hold_and_release(TICKET, "merge refused")
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)
        # External merge happens while issue is still open and still carries the hold label.
        pull = self.forge.pulls[(REPO, number)]
        self.forge.pulls[(REPO, number)] = replace(pull, merged=True, merge_sha="a" * 40)
        self.now[0] += 60
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.MERGED)
        self.assertEqual(self.ledger.facts(TICKET)["merge_sha"], "a" * 40)
        decisions = [e.payload.get("decision") for e in self.ledger.events(kind=EventKind.GATE_DECISION)]
        self.assertIn("external_merge_adopted", decisions)

    def test_released_ticket_skips_adoption_when_other_host_holds_claim(self) -> None:
        from autopilot.gate.claims import ClaimBook

        flow = self.flow()
        flow.repos = {REPO: replace(flow.repos[REPO], delivers=True)}
        flow.claims = ClaimBook(self.forge, "host-a", clock=lambda: int(self.now[0]))
        flow.run_once()
        number = int(str(self.ledger.facts(TICKET)["pull"]))
        flow.hold_and_release(TICKET, "merge refused")
        peer = ClaimBook(self.forge, "host-b", clock=lambda: int(self.now[0]))
        self.assertIsNotNone(peer.take(REPO, 1))
        pull = self.forge.pulls[(REPO, number)]
        self.forge.pulls[(REPO, number)] = replace(pull, merged=True, merge_sha="d" * 40)
        self.now[0] += 60
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)

    def test_released_ticket_with_closed_issue_is_not_adopted(self) -> None:
        flow = self.flow()
        flow.repos = {REPO: replace(flow.repos[REPO], delivers=True)}
        flow.run_once()
        number = int(str(self.ledger.facts(TICKET)["pull"]))
        flow.hold_and_release(TICKET, "let go")
        pull = self.forge.pulls[(REPO, number)]
        self.forge.pulls[(REPO, number)] = replace(pull, merged=True, merge_sha="b" * 40)
        self.forge.closed_issues.add((REPO, 1))
        self.now[0] += 60
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)

    def test_externally_merged_waiting_human_ticket_with_open_issue_advances_to_merged(self) -> None:
        flow = self.flow()
        flow.repos = {REPO: replace(flow.repos[REPO], delivers=True)}
        flow.run_once()
        number = int(str(self.ledger.facts(TICKET)["pull"]))
        flow._wait_human(TICKET, "merge refused: something")
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        pull = self.forge.pulls[(REPO, number)]
        self.forge.pulls[(REPO, number)] = replace(pull, merged=True, merge_sha="c" * 40)
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.MERGED)
        self.assertEqual(self.ledger.facts(TICKET)["merge_sha"], "c" * 40)


UNREADABLE = "not json at all"
BROWSER_SPEC = e2e.E2eConfig(("e2e/**/*.spec.ts",), ("e2e/example.spec.ts",), "", "")
SPEC = "mkdir -p e2e && echo 'test(1)' > e2e/help.spec.ts"


class UnanalysedTest(Harness):
    def run_to_work(self, labels: frozenset[str] = frozenset()) -> TicketFlow:
        self.forge.open_issues[REPO] = [Issue(1, "add() subtracts", "", labels, frozenset({"me"}))]
        flow, _ = self.h.analysed([UNREADABLE])
        flow.repos = {REPO: RepoConfig(REPO, assignee="me", e2e_rules=BROWSER_SPEC)}
        flow.run_once()  # the first try gives no answer: a short wait
        self.now[0] += 200
        return flow

    def test_the_end_to_end_requirement_stays_when_the_analysis_failed_twice(self) -> None:
        self.writer.script = f"{FIX} && {SPEC}"
        flow = self.run_to_work()
        flow.run_once()  # the second try fails too: the work goes on without an analysis
        self.assertIn("analysis_failed_of", self.ledger.facts(TICKET))
        said = self.writer.started[0].instructions
        self.assertIn("End-to-end tests are required", said)
        self.assertIn("e2e/**/*.spec.ts", said)

    def test_a_candidate_without_a_spec_goes_back_even_without_an_analysis(self) -> None:
        marker = self.h.origin.parent / "ran-once"
        self.writer.script = f"{FIX}; if [ -e {marker} ]; then {SPEC}; fi; touch {marker}"
        flow = self.run_to_work()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertIn("analysis before work could not be made", self.writer.started[1].instructions)
        self.assertIn("adds or modifies no end-to-end spec", self.writer.started[1].instructions)

    def test_a_chore_without_an_analysis_is_not_asked_for_a_browser_spec(self) -> None:
        self.writer.script = FIX
        flow = self.run_to_work(frozenset({"chore"}))
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertNotIn("End-to-end tests are required", self.writer.started[0].instructions)

    def test_an_analysis_that_says_no_browser_case_still_drops_the_requirement(self) -> None:
        unit = json.dumps({"verdict": "ready", "reasons": [], "suggestion": "", "plan": "p", "files": [],
                           "cases": [{"case": "add(2, 3) returns 5", "check": "test"}]})
        self.writer.script = FIX
        flow, _ = self.h.analysed([unit])
        flow.repos = {REPO: RepoConfig(REPO, assignee="me", e2e_rules=BROWSER_SPEC)}
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertNotIn("End-to-end tests are required", self.writer.started[0].instructions)
