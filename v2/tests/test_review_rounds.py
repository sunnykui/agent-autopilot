"""Later review rounds, rework that does not converge, what the writer is told, and model quota (SPEC §5.3)."""

from __future__ import annotations

import json
import unittest
from dataclasses import dataclass, field
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

from autopilot.gate import quota
from autopilot.gate.flow import STUCK_ROUNDS, Step
from autopilot.gate.review import Delta, Finding, Prior, limit_to_delta, locate, parse_delta
from autopilot.kernel.interfaces import (
    AgentCapabilities,
    AgentResult,
    Budget,
    CheckState,
    EndReason,
    FailedCheck,
    Sandbox,
    TaskPackage,
    Usage,
)
from autopilot.kernel.ledger import EventKind, Verdict
from autopilot.kernel.states import State
from autopilot.plugins.fakes import FakeAgent
from tests import test_flow
from tests.test_flow import FAIL, FIX, PASS, REPO, ScriptedReviewer, git

TICKET = "o/r#1"


def verdict(severity: str, path: str, message: str, category: str = "correctness") -> str:
    found = {"severity": severity, "path": path, "message": message, "category": category}
    return json.dumps({"verdict": "fail" if severity != "low" else "pass", "findings": [found]})


def several(count: int) -> str:
    """A failing verdict with ``count`` high findings in calc.py."""
    found = [{"severity": "high", "path": "calc.py", "message": f"defect {n}", "category": "correctness"}
             for n in range(count)]  # fmt: skip
    return json.dumps({"verdict": "fail", "findings": found})


@dataclass
class QuotaReviewer:
    """Out of quota (with the CLI's words) for the first ``out`` runs, then passes."""

    family: str
    words: str
    out: int = 1
    name: str = "quota-reviewer"
    seen: list[TaskPackage] = field(default_factory=list)

    def capabilities(self) -> AgentCapabilities:
        return AgentCapabilities(family=self.family, read_only_mode=True)

    def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
        self.seen.append(task)
        if len(self.seen) <= self.out:
            return AgentResult(EndReason.QUOTA, Usage(known=False), "", self.words)
        return AgentResult(EndReason.COMPLETED, Usage(known=False), f"Fine.\n{PASS}")


class Rounds(unittest.TestCase):
    """The flow's tests, with a flow of this class's own."""

    def setUp(self) -> None:
        self.t = test_flow.FlowTest("test_issue_to_merge")
        self.t.setUp()
        self.addCleanup(self.t.doCleanups)
        self.ledger, self.forge, self.now = self.t.ledger, self.t.forge, self.t.now

    def writer_scripts(self, *scripts: str) -> None:
        """The writer's n-th run runs the n-th script (the last repeats)."""
        writer, original = self.t.writer, self.t.writer.run

        def run(sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
            writer.script = scripts[min(len(writer.started), len(scripts) - 1)]
            return original(sandbox, task, budget)

        writer.run = run  # type: ignore[method-assign]

    def decisions(self) -> list[dict[str, object]]:
        return [e.payload for e in self.ledger.events(kind=EventKind.GATE_DECISION)]


class LaterRoundTest(Rounds):
    TIDY = FIX + " && echo '# tidy' >> calc.py"

    def test_the_second_round_gets_the_earlier_findings_and_the_change_since(self) -> None:
        self.t.review_agent.answers = [FAIL, PASS]
        self.writer_scripts(FIX, self.TIDY)
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        first, second = (task.instructions for task in self.t.review_agent.seen)
        self.assertNotIn("later round", first)
        self.assertIn("This is a later round", second)
        self.assertIn("other-family, high, calc.py: wrong", second)  # the earlier finding, with its family
        self.assertIn("+# tidy", second.split("This is a later round")[0])  # the delta: only what changed since
        self.assertIn("follow-up round", second)  # the whole change is not sent again (see test_writer_dispute)

    def test_after_the_base_moved_the_later_round_is_not_shown_the_base_s_own_changes(self) -> None:
        # 2026-12-08 (app #304): main moved, the gate merged it into the change, and the next full round was also
        # given "the change since the last round" (old head -> new head), which held every commit of main in
        # between; both reviewers raised other pull requests' code as this ticket's, and its rounds ran out.
        origin, t = self.t.origin, self.t
        git(origin, "checkout", "-q", "-b", "change")
        (origin / "calc.py").write_text((origin / "calc.py").read_text() + "\n# the ticket's change\n")
        git(origin, "commit", "-qam", "change")
        since = git(origin, "rev-parse", "HEAD")
        git(origin, "checkout", "-q", "main")
        (origin / "other.py").write_text("UNRELATED = 'merged by someone else'\n")
        git(origin, "add", "other.py")
        git(origin, "commit", "-qm", "main moved")
        base = git(origin, "rev-parse", "HEAD")
        git(origin, "checkout", "-q", "-b", "synced")
        git(origin, "cherry-pick", since)
        head = git(origin, "rev-parse", "HEAD")
        git(t.mirror.git_dir, "fetch", "-q", str(origin), "+refs/heads/*:refs/heads/*")
        t.ledger.create_ticket(TICKET, REPO)
        prior = (Prior("other-family", Finding("medium", "calc.py", "earlier finding")),)
        t.reviewer.review(t.review_agent, TICKET, base, head, "t", "b", previous=prior, since=since)
        shown = t.review_agent.seen[-1].instructions
        self.assertIn("the ticket's change", shown)
        self.assertNotIn("merged by someone else", shown)  # main's own commit is not part of this change

    def test_findings_of_the_other_family_reach_the_next_round_too(self) -> None:
        flow = self.t.flow(review_families=2)
        other = ScriptedReviewer("third-family", [verdict("high", "calc.py", "the third family says this"), PASS],
                                 name="second")  # fmt: skip
        flow.review_agents = [self.t.review_agent, other]
        self.t.review_agent.answers = [PASS]  # a blocking finding of the first family would end the round early
        self.writer_scripts(FIX, self.TIDY)
        flow.run_once()
        later = self.t.review_agent.seen[1].instructions
        self.assertIn("third-family, high, calc.py: the third family says this", later)

    def test_a_blocking_finding_of_the_first_reviewer_sends_the_round_back_before_the_second_is_asked(self) -> None:
        # 2026-12-09 (app #307): with two families required, the first found a high defect and the second was
        # still asked (its own room and minutes), and when it crashed into a wait the first's round was lost.
        flow = self.t.flow(review_families=2)
        other = ScriptedReviewer("third-family", [PASS], name="second")
        flow.review_agents = [self.t.review_agent, other]
        self.t.review_agent.answers = [FAIL, PASS]
        self.writer_scripts(FIX, self.TIDY)
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.review_agent.seen), 2)
        self.assertEqual(len(other.seen), 1)  # only the second head: the first went back to the writer at once

    def test_a_low_finding_or_a_pass_of_the_first_reviewer_still_asks_the_second(self) -> None:
        for first in (PASS, verdict("low", "calc.py", "a nit")):
            with self.subTest(first=first[:30]):
                self.setUp()
                flow = self.t.flow(review_families=2)
                other = ScriptedReviewer("third-family", [PASS], name="second")
                flow.review_agents = [self.t.review_agent, other]
                self.t.review_agent.answers = [first]
                self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
                self.assertEqual((len(self.t.review_agent.seen), len(other.seen)), (1, 1))

    def test_a_new_medium_finding_outside_the_change_is_lowered_and_passes(self) -> None:
        self.t.review_agent.answers = [FAIL, verdict("medium", "calc.py:200", "something else entirely", "edge_cases")]
        self.writer_scripts(FIX, self.TIDY)
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        reviews = [e.payload for e in self.ledger.events(kind=EventKind.EVIDENCE) if e.payload["kind"] == "review"]
        self.assertEqual(reviews[-1]["verdict"], "pass")
        self.assertEqual(reviews[-1]["lowered"], 1)
        findings = reviews[-1]["findings"]
        assert isinstance(findings, list)
        self.assertEqual(findings[0]["severity"], "low")

    def test_a_new_medium_finding_in_the_change_is_a_follow_up_from_round_two(self) -> None:
        # The owner, 2026-12-08: from round 2 only high findings block (test_late_review_rounds).
        self.t.review_agent.answers = [FAIL, verdict("medium", "calc.py:3", "the new line is wrong"), PASS]
        self.writer_scripts(FIX, self.TIDY)
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.review_agent.seen), 2)  # the second round's medium is a follow-up

    def test_the_first_round_lowers_nothing(self) -> None:
        self.t.review_agent.answers = [verdict("medium", "calc.py:200", "far from anything"), PASS]
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.review_agent.seen), 2)  # no delta in round one: the medium finding counted

    def test_limit_to_delta(self) -> None:
        delta = Delta({"a.py": frozenset({10}), "gone.py": frozenset()})
        earlier = [Prior("f", Finding("medium", "old.py:1", "m", "tests"))]
        found = [
            Finding("medium", "a.py:12", "near the change", "correctness"),  # inside, with the margin
            Finding("medium", "a.py:40", "far away", "edge_cases"),  # outside
            Finding("high", "a.py:40", "far away but high", "correctness"),
            Finding("medium", "b.py", "another file", "edge_cases"),
            Finding("medium", "gone.py:7", "the file was deleted", "correctness"),
            Finding("medium", "old.py:300", "the earlier one again", "tests"),  # same file and category as before
            Finding("medium", "a.py:40", "a checklist answer", "security"),
            Finding("low", "a.py:40", "low stays low", "correctness"),
        ]
        out, lowered = limit_to_delta(found, delta, earlier, keep=frozenset({"security"}))
        kept = ["medium", "low", "high", "low", "medium", "medium", "medium", "low"]
        self.assertEqual([f.severity for f in out], kept)
        self.assertEqual(lowered, 2)

    def test_parse_delta_and_locate(self) -> None:
        diff = (
            "diff --git a/x.py b/x.py\nindex 1..2 100644\n--- a/x.py\n+++ b/x.py\n@@ -1,3 +1,4 @@\n a\n-b\n+B\n+C\n c\n"
            "diff --git a/old.py b/old.py\ndeleted file mode 100644\nindex 1..0\n--- a/old.py\n+++ /dev/null\n"
            "@@ -1,2 +0,0 @@\n-x\n-y\n"
            "diff --git a/new.py b/new.py\nnew file mode 100644\nindex 0..1\n--- /dev/null\n+++ b/new.py\n"
            "@@ -0,0 +1,2 @@\n+n\n+m\n"
        )
        delta = parse_delta(diff)
        self.assertEqual(delta.lines["x.py"], frozenset({2, 3}))  # B and C added; b removed at line 2
        self.assertEqual(delta.lines["old.py"], frozenset())  # deleted: whole
        self.assertEqual(delta.lines["new.py"], frozenset({1, 2}))
        self.assertEqual(locate("./a/b.py:12-15"), ("a/b.py", 12))
        self.assertEqual(locate("a/b.py"), ("a/b.py", None))

    def test_locate_common_model_path_formats(self) -> None:
        self.assertEqual(locate("file.py:42:10"), ("file.py", 42))
        self.assertEqual(locate("file.py#L42"), ("file.py", 42))
        self.assertEqual(locate("file.py:L42-L50"), ("file.py", 42))
        self.assertEqual(locate("`file.py:42`"), ("file.py", 42))
        self.assertEqual(locate("file.py:42\nsee above"), ("file.py:42\nsee above", None))  # 2026-12-09: raised

    def test_delta_covers_a_diff_side_prefix_and_quoted_paths(self) -> None:
        diff = (
            'diff --git "a/caf\\303\\251.py" "b/caf\\303\\251.py"\nindex 1..2 100644\n--- "a/caf\\303\\251.py"\n'
            '+++ "b/caf\\303\\251.py"\n@@ -1,1 +1,1 @@\n-a\n+b\n'
            "diff --git a/img.png b/img.png\nBinary files a/img.png and b/img.png differ\n"
            "diff --git a/m.sh b/m.sh\nold mode 100644\nnew mode 100755\n"
        )
        delta = parse_delta(diff)
        self.assertEqual(delta.lines["caf\u00e9.py"], frozenset({1}))
        self.assertEqual(set(delta.lines), {"caf\u00e9.py", "img.png", "m.sh"})
        self.assertTrue(delta.covers("b/m.sh", None))
        self.assertTrue(delta.covers(*locate("b/caf\u00e9.py:1:5")))
        self.assertFalse(delta.covers("other.py", None))


class StuckTest(Rounds):
    CHURN = FIX + " && echo \"# $(date +%s%N)\" >> calc.py"  # a different candidate every round

    def test_three_rounds_on_the_same_place_wait_for_the_owner(self) -> None:
        self.t.review_agent.answers = [verdict("high", "calc.py", "still wrong")]  # every round
        self.t.writer.script = self.CHURN
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertEqual(len(self.t.writer.started), STUCK_ROUNDS)  # the third verdict stopped it: no fourth writer run
        why = self.notifier_text()
        self.assertIn("does not converge", why)
        self.assertIn("calc.py (correctness)", why)
        self.assertIn("round 3", why)
        self.assertIn("narrow them in the issue", why)
        self.assertIn("autopilot approve", why)  # the way back

    def test_two_rounds_on_the_same_place_hand_the_ticket_to_another_family_from_the_base(self) -> None:
        # 2026-12-08: a third round on the same place rarely converges; another family designs it again, once.
        backup = FakeAgent(family="backup-family", script=self.CHURN, name="backup")
        self.t.review_agent.answers = [verdict("high", "calc.py", "still wrong"),
                                       verdict("high", "calc.py", "still wrong"),
                                       verdict("high", "calc.py", "still wrong in the new design"), PASS]  # fmt: skip
        self.t.writer.script = self.CHURN
        flow = self.t.flow()
        flow.backup_writers = [backup]
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual((len(self.t.writer.started), len(backup.started)), (2, 2))  # its rework stays its own
        self.assertIn("starts this ticket again from the base", backup.started[0].instructions)
        decisions = [e.payload for e in self.ledger.events(kind=EventKind.GATE_DECISION, ticket_id=TICKET)]
        self.assertEqual([d.get("family") for d in decisions if d.get("decision") == "writer_family_reset"],
                         ["backup-family"])  # fmt: skip
        facts = self.ledger.facts(TICKET)
        self.assertEqual(facts["writer_families"], ["backup-family"])  # one family wrote the head
        self.assertIsNone(facts.get("preferred_writer_family"))

    def test_after_the_family_reset_three_more_rounds_on_one_place_wait_for_the_owner(self) -> None:
        backup = FakeAgent(family="backup-family", script=self.CHURN, name="backup")
        self.t.review_agent.answers = [verdict("high", "calc.py", "still wrong")]  # every round
        self.t.writer.script = self.CHURN
        flow = self.t.flow(max_writer_runs=10, max_rounds=10)
        flow.backup_writers = [backup]
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertEqual((len(self.t.writer.started), len(backup.started)), (2, STUCK_ROUNDS))
        self.assertIn("does not converge", self.notifier_text())

    def test_family_reset_is_skipped_when_remaining_cost_allowance_is_under_three_usd(self) -> None:
        from dataclasses import replace

        backup = FakeAgent(family="backup-family", script=self.CHURN, name="backup")
        self.t.review_agent.answers = [verdict("high", "calc.py", "still wrong")]
        self.t.writer.script = self.CHURN
        original = self.t.writer.run

        def priced_run(sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
            return replace(original(sandbox, task, budget), usage=Usage(known=True, cost_usd=2.6, source="test"))

        self.t.writer.run = priced_run  # type: ignore[method-assign]
        flow = self.t.flow(max_writer_runs=10, max_rounds=10, ticket_cost_stop_usd=8.0)  # type: ignore[arg-type]
        flow.backup_writers = [backup]
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual(len(backup.started), 0)

    def notifier_text(self) -> str:
        return self.t.notifier.sent[-1].body

    def test_two_rounds_on_the_same_place_do_not(self) -> None:
        self.t.review_agent.answers = [verdict("high", "calc.py", "wrong"), verdict("high", "calc.py", "wrong"), PASS]
        self.t.writer.script = self.CHURN
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])

    def test_rounds_on_different_places_do_not(self) -> None:
        self.t.review_agent.answers = [
            verdict("high", "calc.py", "a"), verdict("high", "test_calc.py", "b"),
            verdict("high", "calc.py", "c", "tests"), PASS,
        ]  # fmt: skip
        self.t.writer.script = self.CHURN
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])

    def test_after_the_owner_resumes_three_more_rounds_are_needed(self) -> None:
        self.t.review_agent.answers = [verdict("high", "calc.py", "still wrong")]
        self.t.writer.script = self.CHURN
        flow = self.t.flow(max_writer_runs=8, max_rounds=12)
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        flow.resume(TICKET)
        flow.run_once()
        # The candidate was judged again as it stood, then three more writer runs (2026-12-09: the re-review of the
        # head no writer touched since the resume used up one of them).
        self.assertEqual(len(self.t.writer.started), STUCK_ROUNDS + STUCK_ROUNDS)
        self.assertEqual(len(self.t.review_agent.seen), STUCK_ROUNDS + 1 + STUCK_ROUNDS)
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)

    def test_a_failed_re_review_of_the_old_head_after_a_plain_resume_is_not_counted(self) -> None:
        flow = self.t.flow()
        self.ledger.create_ticket(TICKET, REPO)
        found = [{"severity": "high", "path": "calc.py", "message": "m", "category": "correctness"}]
        self.ledger.record(EventKind.FACT, TICKET, {"head": "h1"})
        self.ledger.record_evidence(TICKET, "review", "h1", Verdict.FAIL, family="f", detail={"findings": found})
        self.ledger.record(EventKind.HUMAN_ACTION, TICKET, {"action": "resume", "fresh": False})
        for head in ("h1", "h2", "h3"):  # the old head judged again, then two writer rounds
            self.ledger.record_evidence(TICKET, "review", head, Verdict.FAIL, family="f", detail={"findings": found})
        self.assertEqual(flow._stuck(TICKET), "")
        self.ledger.record_evidence(TICKET, "review", "h4", Verdict.FAIL, family="f", detail={"findings": found})
        self.assertIn("does not converge", flow._stuck(TICKET))

    def test_blocking_findings_that_fall_to_one_get_one_more_round(self) -> None:
        # 2026-12-09: in a long file the blocking findings fell 3 -> 2 -> 1 and the ticket was stopped at the last one.
        self.t.review_agent.answers = [several(3), several(2), several(1), PASS]
        self.t.writer.script = self.CHURN
        flow = self.t.flow(max_writer_runs=8, max_rounds=12)
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.writer.started), STUCK_ROUNDS + 1)

    def test_the_extra_round_that_still_blocks_waits_for_the_owner(self) -> None:
        self.t.review_agent.answers = [several(3), several(2), several(1)]  # the last repeats
        self.t.writer.script = self.CHURN
        flow = self.t.flow(max_writer_runs=8, max_rounds=12)
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertEqual(len(self.t.writer.started), STUCK_ROUNDS + 1)
        self.assertIn("does not converge", self.notifier_text())

    def test_the_extra_round_that_blocks_elsewhere_still_waits_for_the_owner(self) -> None:
        self.t.review_agent.answers = [several(3), several(2), several(1), verdict("high", "other.py", "a new place")]
        self.t.writer.script = self.CHURN
        flow = self.t.flow(max_writer_runs=8, max_rounds=12)
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual(len(self.t.writer.started), STUCK_ROUNDS + 1)
        why = self.notifier_text()
        self.assertIn("one more round given for that did not pass either", why)
        self.assertIn("round 4", why)
        self.assertIn("other.py: a new place", why)

    def test_blocking_findings_that_do_not_fall_stop_after_three_rounds(self) -> None:
        self.t.review_agent.answers = [several(2)]  # 2 -> 2 -> 2
        self.t.writer.script = self.CHURN
        flow = self.t.flow(max_writer_runs=8, max_rounds=12)
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertEqual(len(self.t.writer.started), STUCK_ROUNDS)


    def test_after_a_plain_resume_the_rounds_stay_late_and_a_medium_finding_is_a_follow_up(self) -> None:
        # 2026-12-08 (#307, #308): a resume counted the rounds from one again, and a medium finding the late
        # rounds lower sent the ticket back to the writer.
        self.t.review_agent.answers = [verdict("high", "calc.py", "still wrong")] * STUCK_ROUNDS + [
            verdict("medium", "calc.py", "a name could be clearer"), PASS]  # fmt: skip
        self.t.writer.script = self.CHURN
        flow = self.t.flow(max_writer_runs=8, max_rounds=12)
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        flow.resume(TICKET)
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.writer.started), STUCK_ROUNDS)  # the medium finding went into the PR text


class SyncTest(Rounds):
    def test_a_review_of_a_base_sync_is_no_round_and_never_stops_the_rework(self) -> None:
        flow = self.t.flow()
        self.ledger.create_ticket(TICKET, REPO)
        found = [{"severity": "high", "path": "calc.py", "message": "m", "category": "correctness"}]
        for head, extra in (("h1", {}), ("h2", {}), ("h3", {"incremental": True}), ("h4", {"incremental": True})):
            self.ledger.record_evidence(TICKET, "review", head, Verdict.FAIL, family="f",
                                        detail={"findings": found, **extra})  # fmt: skip
        self.assertEqual([r.head for r in flow._review_rounds(TICKET)], ["h1", "h2"])
        self.assertEqual(flow._stuck(TICKET), "")  # two rounds, however many syncs came between
        self.ledger.record_evidence(TICKET, "review", "h5", Verdict.FAIL, family="f", detail={"findings": found})
        self.assertIn("does not converge", flow._stuck(TICKET))
        self.assertEqual(flow._earlier_round(TICKET, "h6")[0], "h5")


class WriterToldTest(Rounds):
    def told(self) -> list[str]:
        """What the writer was told on each run after the first: instructions and reference material."""
        return [" ".join((task.instructions, *task.hints)) for task in self.t.writer.started[1:]]

    def test_a_file_flagged_again_tells_the_writer_to_restate_the_invariant_and_fix_the_class(self) -> None:
        # v1: three rounds on one URL check were one missing mechanism; case-by-case patches never converged.
        self.t.review_agent.answers = [FAIL, verdict("high", "calc.py:3", "another case of the same"), PASS]
        self.writer_scripts(FIX, FIX + " && echo '# tidy' >> calc.py", FIX + " && echo '# tidy2' >> calc.py")
        flow = self.t.flow(max_writer_runs=8, max_rounds=12)
        flow.run_once()
        first, second = self.told()[:2]
        self.assertNotIn("SAME FILE AGAIN", first)  # the first round has nothing to compare with
        self.assertIn("SAME FILE AGAIN: calc.py", second)
        self.assertIn("restate the invariant", second)
        self.assertIn("every instance of that class", second)

    def test_the_findings_of_earlier_rounds_stay_in_view_so_a_fix_cannot_undo_one(self) -> None:
        # 2026-12-17: a writer that saw only the newest round fixed it by undoing the round before, and back again,
        # for 18 rounds. Every earlier blocking finding stays in the reference material as "keep it fixed".
        self.t.review_agent.answers = [FAIL, verdict("high", "other.py", "a different place"), PASS]
        self.writer_scripts(FIX, FIX + " && echo '# tidy' >> calc.py", FIX + " && echo '# tidy2' >> calc.py")
        flow = self.t.flow(max_writer_runs=8, max_rounds=12)
        flow.run_once()
        first, second = self.told()[:2]
        self.assertNotIn("already fixed: keep every one of them fixed", first)  # nothing earlier yet
        self.assertIn("already fixed: keep every one of them fixed", second)
        self.assertIn("calc.py: wrong", second)  # the first round's finding
        self.assertIn("other.py: a different place", second)  # the new one, to fix now

    def test_a_different_file_flagged_in_the_next_round_is_not_a_repeat(self) -> None:
        self.t.review_agent.answers = [FAIL, verdict("high", "other.py", "a different place"), PASS]
        self.writer_scripts(FIX, FIX + " && echo '# tidy' >> calc.py", FIX + " && echo '# tidy2' >> calc.py")
        flow = self.t.flow(max_writer_runs=8, max_rounds=12)
        flow.run_once()
        self.assertTrue(self.told())
        self.assertNotIn("SAME FILE AGAIN", " ".join(self.told()))

    def test_the_end_of_the_ci_logs_reaches_the_writer(self) -> None:
        self.writer_scripts(FIX, FIX + " && echo '# tidy' >> calc.py")
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        head = self.t.head_of(TICKET)
        self.forge.checks[(REPO, head)] = CheckState.FAILED
        self.forge.failures[(REPO, head)] = [FailedCheck("ci / test", "FAILED tests/test_x.py::test_y - boom\n")]
        self.assertEqual(flow.run_once()[0], (TICKET, Step.REWORK))  # and the writer goes on in the same pass
        task = self.t.writer.started[1]
        self.assertIn("ci / test", task.instructions)
        self.assertIn("FAILED tests/test_x.py::test_y - boom", " ".join(task.hints))

    def test_a_credential_in_a_ci_log_does_not_reach_the_writer(self) -> None:
        self.writer_scripts(FIX, FIX + " && echo '# tidy' >> calc.py")
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        head = self.t.head_of(TICKET)
        leaked = "ghp_" + "Zy9Xw8Vu7T" * 4
        self.forge.checks[(REPO, head)] = CheckState.FAILED
        self.forge.failures[(REPO, head)] = [FailedCheck("ci", f"boom\npassword: Hunter2-real-pass {leaked}\n")]
        self.assertEqual(flow.run_once()[0], (TICKET, Step.REWORK))
        material = " ".join(self.t.writer.started[1].hints)
        self.assertIn("boom", material)
        self.assertNotIn(leaked, material)
        self.assertNotIn("Hunter2-real", material)

    def test_a_failed_main_flow_run_reaches_the_writer_with_its_output(self) -> None:
        self.writer_scripts(FIX, FIX + " && echo '# tidy' >> calc.py")
        verify = "grep -q 'a - b' calc.py || { echo 'traceback: nothing works'; exit 3; }\n"  # passes on the base only
        (self.t.origin / ".autopilot" / "verify").write_text(verify)
        git(self.t.origin, "commit", "-aq", "-m", "a verify that fails")
        flow = self.t.flow()
        flow.run_once()
        self.forge.checks[(REPO, self.t.head_of(TICKET))] = CheckState.PASSED
        self.assertEqual(flow.run_once()[0], (TICKET, Step.REWORK))
        self.assertIn("nothing works", " ".join(self.t.writer.started[1].hints))

    def test_a_refused_patch_keeps_the_open_findings(self) -> None:
        tab = "touch \"$(printf 'a\\tb')\""  # a file name with a control character: the gate refuses the patch
        self.writer_scripts(FIX, FIX + " && " + tab, FIX + " && echo '# tidy' >> calc.py")
        self.t.review_agent.answers = [FAIL, PASS]
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        refused = self.t.writer.started[2]
        self.assertIn("refused", refused.instructions)
        self.assertIn("calc.py: wrong", " ".join(refused.hints))  # the review's finding is still there
        self.assertIn("still have to be fixed", refused.instructions)

    def test_a_failed_test_run_keeps_the_open_findings(self) -> None:
        broken = FIX + " && printf 'def test_broken(:\\n' >> test_calc.py"
        mended = FIX + " && sed -i '/test_broken/d' test_calc.py && echo '# tidy' >> calc.py"
        self.writer_scripts(FIX, broken, mended)
        self.t.review_agent.answers = [FAIL, PASS]
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        second = self.t.writer.started[2]
        self.assertIn("calc.py: wrong", " ".join(second.hints))


class QuotaTest(Rounds):
    START = datetime(2026, 12, 7, 18, 0, tzinfo=UTC).timestamp()  # 10:00 in Los Angeles

    def setUp(self) -> None:
        super().setUp()
        self.now[0] = self.START

    def reviewer(self, **kw: object) -> QuotaReviewer:
        said = "You've hit your limit · resets 3pm (America/Los_Angeles)"
        return QuotaReviewer("other-family", said, **kw)  # type: ignore[arg-type]

    def test_a_reviewer_out_of_quota_waits_for_the_reset_and_is_no_fault(self) -> None:
        reviewer = self.reviewer()
        flow = self.t.flow()
        flow.review_agents = [reviewer]
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)
        self.assertEqual(self.ledger.ticket(TICKET).wake, f"at:{self.START + 5 * 3600 + quota.CUSHION_SECONDS:.0f}")
        self.assertFalse([d for d in self.decisions() if d.get("decision") == "reviewer_fault"])
        self.assertIn(self.ledger.facts(TICKET).get("reviewer_faults"), (0, None))
        self.assertEqual(len(reviewer.seen), 1)  # not retried: it would only run into the same wall
        self.now[0] += 5 * 3600 + 120  # the quota is back
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(reviewer.seen), 2)

    def test_the_fixed_wait_when_the_cli_names_no_time(self) -> None:
        reviewer = QuotaReviewer("other-family", "Usage limit reached")
        flow = self.t.flow()
        flow.review_agents = [reviewer]
        flow.run_once()
        self.assertEqual(self.ledger.ticket(TICKET).wake, f"at:{self.START + flow.limits.resource_wait_seconds:.0f}")

    def test_a_second_ticket_does_not_run_into_the_same_exhausted_family(self) -> None:
        reviewer = self.reviewer()
        flow = self.t.flow(slots=2, ramp=False)
        flow.review_agents = [reviewer]
        flow.run_once()
        self.t.issue(2, "second")
        flow.run_once()
        self.assertEqual(len(reviewer.seen), 1)  # the second ticket never asked
        second = self.ledger.ticket("o/r#2")
        self.assertIs(second.state, State.WAITING_RESOURCE)
        self.assertEqual(second.wake, self.ledger.ticket(TICKET).wake)
        self.assertEqual(self.ledger.facts("o/r#2").get("reviewer_faults", 0), 0)

    def test_a_stand_in_family_reviews_while_the_first_is_out(self) -> None:
        out, spare = self.reviewer(), ScriptedReviewer("spare-family", [PASS], name="spare")
        flow = self.t.flow()
        flow.review_agents = [out, spare]
        flow.run_once()  # the first family finds itself out of quota: the stand-in is asked in the same pass
        self.assertEqual(len(out.seen), 1)
        self.assertEqual(len(spare.seen), 1)
        self.assertIs(self.ledger.ticket(TICKET).state, State.PUBLISHED)

    def test_a_family_that_wrote_part_of_the_head_never_stands_in_for_an_independent_one(self) -> None:
        # 2026-12-09 review: the stand-in was matched against the head's writer only, so a co-writer took the place
        # of an independent family out of quota, and the ticket went to the owner instead of waiting for the reset.
        independent = ScriptedReviewer("independent-family", [PASS], name="independent")
        co_writer = ScriptedReviewer("co-writer-family", [PASS], name="co-writer")
        flow = self.t.flow()
        flow.review_agents = [independent, co_writer]
        self.ledger.create_ticket(TICKET, REPO)
        flow._quota_back = lambda family: 1e12 if family == "independent-family" else 0.0  # type: ignore[method-assign]
        flow._wrote_all = lambda facts: frozenset({"head-writer-family", "co-writer-family"})  # type: ignore[method-assign]
        picked = flow._with_stand_ins(TICKET, flow.repos[REPO], "h" * 40, 1, "head-writer-family", ())
        self.assertEqual([a.capabilities().family for a in picked], ["independent-family"])  # waits for its reset

    def test_a_crash_that_says_quota_is_quota(self) -> None:
        class Crashing(QuotaReviewer):
            def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
                self.seen.append(task)
                return AgentResult(EndReason.CRASHED, Usage(known=False), "", self.words)

        crashing = Crashing("other-family", "429 Too Many Requests: usage limit, try again in 2h 13m")
        flow = self.t.flow()
        flow.review_agents = [crashing]
        flow.run_once()
        self.assertEqual(self.ledger.ticket(TICKET).wake, f"at:{self.START + 2 * 3600 + 13 * 60 + 60:.0f}")
        self.assertFalse([d for d in self.decisions() if d.get("decision") == "reviewer_fault"])

    def test_a_writer_out_of_quota_waits_for_the_reset_the_cli_named(self) -> None:
        self.t.writer.end_reason = EndReason.QUOTA
        self.t.writer.script = "true"  # it got nowhere before the quota ran out (edits would be kept: salvage)
        self.t.writer.detail = "Claude usage limit reached. Your limit will reset: try again in 2h 13m"
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual(self.ledger.ticket(TICKET).wake, f"at:{self.START + 2 * 3600 + 13 * 60 + 60:.0f}")
        self.assertIn(self.ledger.facts(TICKET).get("writer_runs"), (0, None))
        # Another ticket does not start a room to find out.
        self.t.issue(2, "second")
        rooms_before = len(self.t.writer.started)
        flow.limits = flow.limits.__class__(slots=2, ramp=False)
        flow.run_once()
        self.assertEqual(len(self.t.writer.started), rooms_before)


class FamilyShortTest(Rounds):
    """Too few review families passed: the owner only when the configuration can never give enough; a family that
    is only out of quota or benched for now is waited for (meme-sticker#1849/#1870/#1871, 2026-12-10)."""

    START = QuotaTest.START

    def setUp(self) -> None:
        super().setUp()
        self.now[0] = self.START

    def test_a_family_back_from_quota_during_a_stand_in_review_is_asked_in_the_same_pass(self) -> None:
        # The independent family is out, so a fresh writer-family session stands in (allow_same_family_on_quota);
        # the family's quota ends while that review runs. The fallback no longer holds: the independent family is
        # asked before the review is judged, never the owner told to configure more reviewers.
        independent = ScriptedReviewer("other-family", [PASS], name="independent")
        late = self.now

        class Slow(ScriptedReviewer):
            def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
                late[0] += 900  # a long review: the independent family's reset passes meanwhile
                return super().run(sandbox, task, budget)

        fresh = Slow("writer-family", [PASS], name="fresh")
        flow = self.t.flow(allow_same_family_on_quota=True)
        flow.review_agents = [independent, fresh]
        self.ledger.record(EventKind.FACT, "quota:other-family", {"quota": self.START + 600})
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual((len(fresh.seen), len(independent.seen)), (1, 1))
        self.assertEqual(self.t.notifier.sent, [])

    def test_a_benched_independent_family_is_waited_for_until_its_bench_ends(self) -> None:
        independent = ScriptedReviewer("other-family", [PASS], name="independent")
        flow = self.t.flow()
        flow.review_agents = [independent]
        self.ledger.record(EventKind.FACT, "bench:review:independent", {"until": self.START + 7200})
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)
        self.assertEqual(self.ledger.ticket(TICKET).wake, f"at:{self.START + 7200:.0f}")
        self.assertEqual(independent.seen, [])

    def test_only_families_that_all_wrote_the_head_is_the_owners_to_configure(self) -> None:
        fresh = ScriptedReviewer("writer-family", [PASS], name="fresh")
        flow = self.t.flow()
        flow.review_agents = [fresh]
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertIn("configure more reviewers", str(
            self.ledger.events(kind=EventKind.TICKET, ticket_id=TICKET)[-1].payload["reason"]))


class DeniedToolTest(Rounds):
    def test_a_reviewer_whose_tool_was_denied_is_a_fault_that_names_the_denial_not_a_login(self) -> None:
        # v1: an agy turn that tried a file outside the bundle was reported as a broken login for a week.
        class Denied(QuotaReviewer):
            def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
                self.seen.append(task)
                return AgentResult(EndReason.TOOL_DENIED, Usage(known=False), "", self.words)

        denied = Denied("other-family", "tool read_file auto-denied: /home/x/SKILL.md")
        flow = self.t.flow()
        flow.review_agents = [denied]
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        faults = [d for d in self.decisions() if d.get("decision") == "reviewer_fault"]
        self.assertTrue(faults)
        note = str(faults[-1]["note"])
        self.assertIn("tool_denied", note)
        self.assertIn("auto-denied", note)
        self.assertEqual(len(denied.seen), 2)  # retried once, as any reviewer fault is
        self.assertFalse(self.ledger.facts(TICKET).get("login_waits.fake"))


class DeltaTest(unittest.TestCase):
    def test_a_binary_or_mode_only_change_is_changed_whole(self) -> None:
        diff = (
            "diff --git a/img/logo.png b/img/logo.png\nindex 1..2 100644\n"
            "Binary files a/img/logo.png and b/img/logo.png differ\n"
            "diff --git a/run.sh b/run.sh\nold mode 100644\nnew mode 100755\n"
            "diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n@@ -1,2 +1,2 @@\n-x\n+y\n z\n"
        )
        delta = parse_delta(diff)
        self.assertTrue(delta.covers("img/logo.png", 40))
        self.assertTrue(delta.covers("run.sh", None))
        self.assertTrue(delta.covers("src/a.py", 1))
        self.assertFalse(delta.covers("src/a.py", 90))

    def test_findings_without_a_file_or_about_tests_and_scope_are_not_lowered(self) -> None:
        delta = Delta({"a.py": frozenset({1})})
        findings = [
            Finding("medium", "", "dropped coverage", "tests"),
            Finding("medium", "b.py", "scope creep", "scope"),
            Finding("medium", "", "something global", "correctness"),
            Finding("medium", "b.py:50", "old code", "edge_cases"),
        ]
        out, lowered = limit_to_delta(findings, delta, [])
        self.assertEqual([f.severity for f in out], ["medium", "medium", "medium", "low"])
        self.assertEqual(lowered, 1)


class QuotaTextTest(unittest.TestCase):
    NOW = datetime(2026, 12, 7, 18, 0, tzinfo=UTC).timestamp()  # 10:00 in Los Angeles, 13:00 in New York

    def test_formats(self) -> None:
        la = ZoneInfo("America/Los_Angeles")
        today_3pm = datetime(2026, 12, 7, 15, 0, tzinfo=la).timestamp()
        cases = [
            ("You've hit your limit · resets 3pm (America/Los_Angeles)", today_3pm),
            ("usage limit reached, resets 3:30 PM (America/Los_Angeles)", today_3pm + 1800),
            ("limit hit. resets 9am (America/Los_Angeles)", datetime(2026, 12, 8, 9, 0, tzinfo=la).timestamp()),
            ("rate limit: resets Dec 9, 3pm (America/Los_Angeles)",
             datetime(2026, 12, 9, 15, 0, tzinfo=la).timestamp()),
            ("try again in 2h 13m", self.NOW + 2 * 3600 + 13 * 60),
            ("Rate limited. Retry after 45 minutes.", self.NOW + 45 * 60),
            ("quota exhausted, try again in 1 day 2 hours and 5 seconds", self.NOW + 86400 + 7200 + 5),
            ("quota exceeded until 2026-12-07T21:30:00Z", datetime(2026, 12, 7, 21, 30, tzinfo=UTC).timestamp()),
            ("quota exceeded until 2026-12-07T13:30:00-08:00", datetime(2026, 12, 7, 21, 30, tzinfo=UTC).timestamp()),
            ("Claude AI usage limit reached|1796700000", 1796700000.0),
        ]
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertEqual(quota.reset_time(text, self.NOW), expected + quota.CUSHION_SECONDS)

    def test_only_a_crashed_cli_is_judged_by_its_words(self) -> None:
        said = "quota exceeded, rate limit"
        for reason, expected in (
            (EndReason.CRASHED, True), (EndReason.QUOTA, True), (EndReason.TOOL_DENIED, False),
            (EndReason.CANCELLED, False), (EndReason.TIMEOUT, False),
        ):  # fmt: skip
            with self.subTest(reason=reason):
                self.assertIs(quota.hit(AgentResult(reason, Usage(known=False), "", said)), expected)

    def test_no_guess(self) -> None:
        for text in (
            "", "usage limit reached", "resets 5", "resets 3pm (Not/AZone)", "try again in a while",
            "try again in 3 fortnights", "resets 25pm (UTC)", "usage limit, try again in 30 days",
            "quota exceeded until 2026-12-01T00:00:00Z",  # in the past
        ):  # fmt: skip
            with self.subTest(text=text):
                self.assertIsNone(quota.reset_time(text, self.NOW))

    def test_a_date_at_the_edge_of_the_calendar_is_no_reset_and_does_not_raise(self) -> None:
        for text in ("quota exceeded until 9999-12-31T23:59:59-23:59", "quota, until 0001-01-01T00:00:00+23:59"):
            with self.subTest(text=text):
                self.assertIsNone(quota.reset_time(text, self.NOW))

    def test_the_reset_nearest_the_quota_words_wins_over_a_stray_date(self) -> None:
        text = "log of 2026-12-12T10:00:00Z ... Rate limited. Try again in 2h. build 2026-12-13T00:00:00Z"
        self.assertEqual(quota.reset_time(text, self.NOW), self.NOW + 7200 + quota.CUSHION_SECONDS)

    def test_only_the_clis_own_words_say_the_quota_is_out(self) -> None:
        said = AgentResult(EndReason.CRASHED, Usage(known=False), "the file said: rate limit exceeded", "exit 1")
        self.assertFalse(quota.hit(said))
        own = AgentResult(EndReason.CRASHED, Usage(known=False), "", "Error: rate limit exceeded")
        self.assertTrue(quota.hit(own))

    def test_a_clock_time_without_a_zone_is_the_hosts(self) -> None:
        utc = ZoneInfo("UTC")
        found = quota.reset_time("resets 9pm", self.NOW, local=utc)
        self.assertEqual(found, datetime(2026, 12, 7, 21, 0, tzinfo=UTC).timestamp() + quota.CUSHION_SECONDS)

    def test_a_wait_in_a_unit_that_is_not_a_known_word_is_not_guessed(self) -> None:
        # 2026-12-09 review: "500 milliseconds" was read by its first letter as 500 minutes.
        self.assertIsNone(quota._relative("retry in 500 milliseconds", 0.0))
        self.assertIsNone(quota._relative("retry in 3 microseconds", 0.0))
        self.assertEqual(quota._relative("try again in 1 hour and 5 minutes", 0.0), (0, 3900.0))
        self.assertEqual(quota._relative("try again in 2h 13m", 0.0), (0, 7980.0))

    def test_quota_words(self) -> None:
        for text in ("Claude AI usage limit reached", "429 Too Many Requests", "You exceeded your current quota",
                     "You've hit your weekly limit"):  # fmt: skip
            self.assertTrue(quota.is_quota_text(text), text)
        for text in ("Traceback: KeyError", "not logged in", "connection reset by peer"):
            self.assertFalse(quota.is_quota_text(text), text)


if __name__ == "__main__":
    unittest.main()
