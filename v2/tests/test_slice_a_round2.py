"""Flow, acceptance and brake faults found by a third review of the ticket flow (slice A, second round)."""

from __future__ import annotations

import dataclasses
import json
import unittest
from pathlib import Path

from autopilot.gate.acceptance import Acceptance, AcceptSpec
from autopilot.gate.brake import Brake, Rules
from autopilot.gate.flow import RepoConfig, Step, TicketFlow
from autopilot.kernel.interfaces import CheckState, Issue, ReviewNote
from autopilot.kernel.ledger import EventKind, Verdict
from autopilot.kernel.states import State
from autopilot.plugins.fakes import FakeAgent, FakeForge, FakeNotifier
from tests.test_diagnosis import TICKET, Harness
from tests.test_e2e_specs import BROWSER, RULES
from tests.test_flow import FIX, PASS, REPO, ScriptedReviewer, git
from tests.test_flow_sync import FIX_ADD
from tests.test_owner_comments import FlowFixture
from tests.test_review_rounds import QuotaReviewer
from tests.test_routines import Base
from tests.test_slice_a_review import Published

HOLD = frozenset({"autopilot-hold"})


def plain_issue() -> Issue:
    return Issue(1, "add() subtracts", "", frozenset(), frozenset({"me"}))


class HoldTest(Harness):
    def claimed(self) -> TicketFlow:
        self.forge.open_issues[REPO][0] = Issue(1, "add() subtracts", "", HOLD, frozenset({"me"}))
        self.ledger.create_ticket(TICKET, REPO)
        self.ledger.record(EventKind.FACT, TICKET, {"issue": 1, "title": "add() subtracts", "body": "", "kind": "fix"})
        self.ledger.move_ticket(TICKET, State.CLAIMED, reason="assigned", slot_limit=1)
        return self.flow()

    def test_a_hold_label_on_a_ticket_in_work_gives_its_slot_back(self) -> None:
        flow = self.claimed()
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)
        self.assertEqual(self.ledger.slots_in_use(), 0)
        self.assertEqual(self.writer.started, [])

    def test_a_held_ticket_stays_parked_until_the_label_is_gone_and_then_goes_on(self) -> None:
        flow = self.claimed()
        flow.run_once()
        self.now[0] += 100_000
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)  # still held: no slot taken again
        self.assertEqual(self.ledger.slots_in_use(), 0)
        self.forge.open_issues[REPO][0] = plain_issue()
        self.assertIn((TICKET, Step.PUBLISHED), flow.run_once())


class PostMergeTest(Harness):
    def fix_forwarding(self) -> TicketFlow:
        """A merged ticket sent back to work after a failed live acceptance: the broken commit is on main."""
        flow = self.flow()
        flow.repos = {REPO: RepoConfig(REPO, assignee="me", delivers=True)}  # acceptance follows the merge
        flow.run_once()
        self.forge.checks[(REPO, str(self.ledger.facts(TICKET)["head"]))] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [(TICKET, Step.MERGED)])
        self.ledger.move_ticket(
            TICKET, State.RUNNING, reason="failed acceptance: fix 1 of 2", slot_limit=1,
            along=[(EventKind.FACT, {"fix_forwards": 1, "head": "", "base": "", "pull": "", "fixed_merge_sha": "m"})],
        )  # fmt: skip
        return flow

    def test_a_fix_forward_is_not_let_go_when_its_issue_is_closed_or_unassigned(self) -> None:
        flow = self.fix_forwarding()
        self.forge.open_issues[REPO][0] = Issue(1, "add() subtracts", "", frozenset(), frozenset())  # unassigned
        flow._let_go()
        self.assertIs(self.ledger.ticket(TICKET).state, State.RUNNING)
        self.assertEqual(flow.issue_gone(TICKET), "")

    def test_a_fix_forward_whose_issue_was_taken_away_goes_to_the_owner_not_to_released(self) -> None:
        flow = self.fix_forwarding()
        self.forge.open_issues[REPO][0] = Issue(1, "add() subtracts", "", frozenset(), frozenset())
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertIn("already on", self.reason())


class ExhaustedTest(Harness):
    def test_an_exhausted_ticket_whose_issue_was_closed_is_let_go_and_frees_its_allowance(self) -> None:
        flow = self.flow()
        flow.run_once()
        self.assertEqual(self.ledger.published_open(REPO), 1)
        self.ledger.move_ticket(TICKET, State.RUNNING, reason="rework", slot_limit=1)
        self.ledger.move_ticket(TICKET, State.EXHAUSTED, reason="used up")
        self.forge.closed_issues.add((REPO, 1))
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)
        self.assertEqual(self.ledger.published_open(REPO), 0)


class AcceptanceBrakeTest(Base):
    def merged(self, number: int) -> str:
        ticket = f"o/r#{number}"
        self.ledger.create_ticket(ticket, "o/r")
        self.ledger.record(EventKind.FACT, ticket, {"issue": number, "merge_sha": f"{number}c0ffee" * 3,
                                                    "head": "old-head", "base": "old-base", "pull": 40 + number})
        for target in (State.CLAIMED, State.RUNNING, State.PUBLISHED, State.ENQUEUED, State.MERGED):
            self.ledger.move_ticket(ticket, target, reason="test", slot_limit=99)
        return ticket

    def acceptance(self, forge: FakeForge | None = None, slots: int = 2, **more: object) -> Acceptance:
        spec = AcceptSpec("accept", interval=600, max_failures=2, **({"max_fix_forwards": 0} | more))  # type: ignore[arg-type]
        return Acceptance(self.ledger, self.owner, {"o/r": spec}, self.notifier, clock=lambda: self.now[0],
                          forge=forge, slots=slots)  # fmt: skip

    def round(self, acceptance: Acceptance, **summary: object) -> str:
        self.now[0] += 601
        acceptance.run_once()
        self.owner.results["accept"] = 1
        self.owner.files["accept"] = {"summary.json": json.dumps(summary)}
        notes = " ".join(acceptance.run_once())
        self.owner.results.pop("accept")
        return notes

    def counted(self) -> int:
        brake = Brake(self.ledger, lambda repo: Rules(), lambda repo, since: 0, FakeNotifier(), lambda: ["o/r"],
                      clock=lambda: self.now[0])  # fmt: skip
        return brake._ledger_counts("o/r", 0.0)[2]

    def test_a_failure_with_no_slot_free_still_counts_for_the_brake_once(self) -> None:
        for number in (7, 8):
            self.ledger.create_ticket(f"o/r#{number}", "o/r")
            self.ledger.move_ticket(f"o/r#{number}", State.CLAIMED, reason="busy", slot_limit=9)
        self.merged(1)
        acceptance = self.acceptance(max_fix_forwards=2, slots=2)
        self.round(acceptance, failedIssues={"1": "broken"})
        self.assertEqual(self.counted(), 1)
        self.ledger.move_ticket("o/r#7", State.RUNNING, reason="x")
        self.ledger.move_ticket("o/r#7", State.RELEASED, reason="done")
        self.assertIn("sent back to work", " ".join(acceptance.fix_waiting()))
        self.assertEqual(self.counted(), 1)  # the same failure, not a second one

    def test_a_failure_that_hands_the_ticket_to_the_owner_counts_for_the_brake(self) -> None:
        ticket = self.merged(1)
        self.ledger.record(EventKind.FACT, ticket, {"fix_forwards": 1})
        acceptance = self.acceptance(max_fix_forwards=1)
        self.round(acceptance, failedIssues={"1": "broken"})
        self.assertIs(self.ledger.ticket(ticket).state, State.WAITING_HUMAN)
        self.assertEqual(self.counted(), 1)

    def test_a_failure_on_a_closed_issue_counts_for_the_brake(self) -> None:
        forge = FakeForge()
        forge.open_issues["o/r"] = [Issue(1, "t", "", frozenset(), frozenset({"me"}))]
        forge.closed_issues.add(("o/r", 1))
        self.merged(1)
        acceptance = self.acceptance(forge, max_fix_forwards=2)
        self.round(acceptance, failedIssues={"1": "broken"})
        self.assertEqual(self.counted(), 1)

    def test_the_notice_of_a_later_failure_is_not_taken_for_the_one_the_owner_already_resumed(self) -> None:
        ticket = self.merged(1)
        self.ledger.record(EventKind.FACT, ticket, {"fix_forwards": 1})
        acceptance = self.acceptance(max_fix_forwards=1)
        self.round(acceptance, failedIssues={"1": "broken"})
        self.ledger.move_ticket(ticket, State.MERGED, reason="owner resumed", by_owner=True)
        self.ledger.record(EventKind.FACT, ticket, {"owner_resumes": 1})
        self.round(acceptance, failedIssues={"1": "broken again"})
        keys = [n.dedupe_key for n in self.notifier.sent if n.title.endswith("acceptance")]
        self.assertEqual(len(keys), 2)
        self.assertEqual(len(set(keys)), 2)


class FamilyRoundTest(Harness):
    def test_a_family_that_never_saw_an_earlier_head_gets_no_earlier_round(self) -> None:
        flow = self.flow()
        flow.run_once()
        finding = {"severity": "high", "path": "calc.py", "message": "wrong", "category": "correctness"}
        self.ledger.record_evidence(TICKET, "review", "h1", Verdict.FAIL, family="fam-a",
                                    detail={"findings": [finding]})  # fmt: skip
        since, previous = flow._earlier_round(TICKET, "h2", "fam-a")
        self.assertEqual(since, "h1")
        self.assertEqual(len(previous), 1)
        self.assertEqual(flow._earlier_round(TICKET, "h2", "fam-b"), ("", ()))


class BudgetTest(Harness):
    def test_a_candidate_waiting_to_be_judged_is_not_killed_by_the_round_budget(self) -> None:
        h = self.h
        flow = h.flow(max_rounds=1)
        h.writer.script = FIX_ADD
        flow.run_once()
        head = h.head_of(TICKET)
        (h.origin / "README.md").write_text("other work\n")
        git(h.origin, "add", "-A")
        git(h.origin, "commit", "-qm", "other work")
        pull = h.forge.find_pull_request(REPO, str(h.ledger.facts(TICKET)["branch"]))
        assert pull is not None
        h.forge.behind.add((REPO, pull.number))
        h.forge.checks[(REPO, head)] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [(TICKET, Step.REWORK), (TICKET, Step.PUBLISHED)])  # kept up, not exhausted
        self.assertIs(h.ledger.ticket(TICKET).state, State.PUBLISHED)


class BaseWaitsTest(Harness):
    def test_the_count_of_waits_for_a_red_base_starts_again_with_a_new_base(self) -> None:
        h = self.h
        flow = h.flow()
        h.writer.script = FIX_ADD
        flow.run_once()
        head = h.head_of(TICKET)
        self.ledger.record(EventKind.FACT, TICKET, {"ci_base_waits": 1, "base_red_waits": 1})
        (h.origin / "README.md").write_text("other work\n")
        git(h.origin, "add", "-A")
        git(h.origin, "commit", "-qm", "other work")
        pull = h.forge.find_pull_request(REPO, str(h.ledger.facts(TICKET)["branch"]))
        assert pull is not None
        h.forge.behind.add((REPO, pull.number))
        h.forge.checks[(REPO, head)] = CheckState.PASSED
        flow.run_once()
        facts = self.ledger.facts(TICKET)
        self.assertEqual((facts["ci_base_waits"], facts["base_red_waits"]), (0, 0))
        self.assertNotEqual(facts["head"], head)


class ConflictTest(Harness):
    """A pull request the code host calls unmergeable gets no CI: the gate syncs with the base at once."""

    def _published_behind(self) -> tuple[str, int]:
        h = self.h
        h.writer.script = FIX_ADD
        h.flow().run_once()
        head = h.head_of(TICKET)
        (h.origin / "README.md").write_text("other work\n")
        git(h.origin, "add", "-A")
        git(h.origin, "commit", "-qm", "other work")
        pull = h.forge.find_pull_request(REPO, str(h.ledger.facts(TICKET)["branch"]))
        assert pull is not None
        return head, pull.number

    def test_a_conflicting_pull_request_on_a_moved_base_is_synced_instead_of_waiting_for_ci(self) -> None:
        h = self.h
        head, number = self._published_behind()
        key = (REPO, number)
        h.forge.pulls[key] = dataclasses.replace(h.forge.pulls[key], mergeable=False)
        h.forge.checks[(REPO, head)] = CheckState.PENDING
        h.flow().run_once()
        self.assertNotEqual(self.ledger.facts(TICKET)["head"], head)

    def test_a_pending_pull_request_the_host_has_not_judged_keeps_waiting(self) -> None:
        h = self.h
        head, _ = self._published_behind()
        h.forge.checks[(REPO, head)] = CheckState.PENDING
        h.flow().run_once()
        self.assertEqual(self.ledger.facts(TICKET)["head"], head)
        self.assertIs(h.ledger.ticket(TICKET).state, State.PUBLISHED)

class StandInTest(Harness):
    def test_a_family_found_out_of_quota_hands_over_to_a_spare_in_the_same_pass(self) -> None:
        out = QuotaReviewer("other-family", "Usage limit reached")
        spare = ScriptedReviewer("spare-family", [PASS], name="spare")
        flow = self.flow()
        flow.review_agents = [out, spare]
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual((len(out.seen), len(spare.seen)), (1, 1))

    def test_the_writers_own_family_stands_in_for_one_of_two_when_another_family_remains(self) -> None:
        flow = self.flow()
        flow.run_once()
        out = QuotaReviewer("fam-out", "Usage limit reached")
        spare = ScriptedReviewer("fam-spare", [PASS], name="spare")
        mine = ScriptedReviewer("writer-family", [PASS], name="fresh-session")
        flow.review_agents = [out, spare, mine]
        flow._quota_out("fam-out", "Usage limit reached")
        picked = flow._with_stand_ins(TICKET, flow.repos[REPO], "h", 2, "writer-family", [])
        self.assertEqual(sorted(a.capabilities().family for a in picked), ["fam-spare", "writer-family"])
        # Not when it would leave no family other than the writer's (the review would never be independent).
        flow.review_agents = [out, mine]
        picked = flow._with_stand_ins(TICKET, flow.repos[REPO], "h", 1, "writer-family", [])
        self.assertEqual([a.capabilities().family for a in picked], ["fam-out"])


class SalvageTest(Harness):
    def test_edits_of_a_run_that_crashed_with_a_quota_message_are_kept(self) -> None:
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py && false"  # exits non-zero
        self.writer.detail = "Error: usage limit reached, try again in 2h"
        add_test = "printf '    def test_two(self):\\n        self.assertEqual(add(2, 2), 4)\\n' >> test_calc.py"
        flow = self.flow()
        flow.backup_writers = [FakeAgent(family="backup-family", name="backup", script=add_test)]
        flow.run_once()
        self.assertEqual(set(self.ledger.facts(TICKET)["writer_families"]), {"writer-family", "backup-family"})  # type: ignore[call-overload]


class AnalysisKeptTest(Harness):
    def test_a_blocked_reanalysis_in_the_middle_of_work_does_not_replace_the_ready_one(self) -> None:
        blocked = json.dumps({"verdict": "blocked", "reasons": ["now unclear"], "suggestion": "", "plan": "",
                              "files": [], "cases": []})  # fmt: skip
        flow, analyst = self.h.analysed([BROWSER, blocked])
        flow.repos = {REPO: RepoConfig(REPO, assignee="me", e2e_rules=RULES)}
        self.writer.script = f"{FIX} && mkdir -p e2e && echo 'test(1)' > e2e/a.spec.ts"
        flow.run_once()
        self.assertTrue(self.ledger.facts(TICKET).get("head"))
        self.ledger.record(EventKind.FACT, TICKET, {"body": "edited later"})
        flow._analyse(TICKET, flow.repos[REPO])
        self.assertEqual(len(analyst.seen), 2)  # looked again ...
        self.assertIsNotNone(flow._analysis(self.ledger.facts(TICKET)))  # ... and the browser cases still stand


class QuotedNoteTest(Published):
    def test_a_quote_reply_of_a_gate_comment_is_the_owners_note_not_the_gates(self) -> None:
        flow, head, pull = self.published()
        tag = "<!-- op:" + "a" * 32 + " -->"
        mine = ReviewNote("review:1", "alice", f"fine\n\n{tag}", head)
        quoted = ReviewNote("review:2", "alice", f"> autopilot says\n> {tag}\n\nthis breaks the empty case", head)
        self.forge.reviews[(REPO, pull)] = [mine, quoted]
        runs = len(self.writer.started)
        flow.run_once()
        self.assertEqual(len(self.writer.started), runs + 1)
        material = "\n".join(self.writer.started[-1].hints)
        self.assertIn("breaks the empty case", material)
        self.assertNotIn("fine", material)


class OwnerNoticeTest(FlowFixture):
    def test_a_report_only_notice_is_not_posted_as_a_wait_for_the_owner(self) -> None:
        flow = self.flow(owner_comments=True)
        flow.run_once()
        self.assertEqual(len(self.notes()), 1)
        flow._notify(TICKET, "checklist c1", "a report-only check now watches calc.py", urgent=False, report_only=True)
        self.assertEqual(len(self.notes()), 1)
        self.assertEqual(self.ledger.facts(TICKET).get("comment_pending"), None)

    def test_the_retrospective_notice_is_report_only(self) -> None:
        source = (Path(__file__).parents[1] / "autopilot" / "gate" / "flow.py").read_text(encoding="utf-8")
        call = source[source.index('self._notify(ticket, f"checklist {entry.id}"') :]
        self.assertIn("report_only=True", call[: call.index("# fmt: skip")])

    def test_a_pause_after_a_fix_forward_is_news_again_on_the_issue_and_for_the_notifier(self) -> None:
        flow = self.flow(owner_comments=True)
        flow.run_once()
        self.assertEqual(len(self.notes()), 1)
        self.ledger.move_ticket(TICKET, State.RUNNING, reason="a fix-forward", slot_limit=1,
                                along=[(EventKind.FACT, {"fix_forwards": 1})])  # fmt: skip
        flow._wait_human(TICKET, "the writer changed nothing at all")
        self.assertEqual(len(self.notes()), 2)
        self.assertEqual(len(self.notifier.sent), 2)


if __name__ == "__main__":
    unittest.main()
