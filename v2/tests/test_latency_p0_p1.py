"""Regression tests for P0 + P1 pipeline latency and peer-coordination fixes."""

from __future__ import annotations

import argparse
from dataclasses import replace
import unittest

from autopilot.gate import diagnosis
from autopilot.gate.claims import ClaimBook
from autopilot.gate.diagnosis import FailureClass
from autopilot.gate.flow import REOPEN_GRACE_SECONDS, Step
from autopilot.kernel.interfaces import (
    AgentResult,
    Budget,
    CheckState,
    Comment,
    LoginUnavailable,
    ReviewNote,
    Sandbox,
    TaskPackage,
)
from autopilot.kernel.ledger import EventKind, Ledger, Verdict
from autopilot.kernel.states import State
from tests import test_flow
from tests.test_flow import FIX, PASS, REPO, SIGNATURE, ScriptedReviewer, apply, ask, git, give
from tests.test_flow_sync import FIX_ADD, TWO_FUNCTIONS


class LatencyP0P1Test(unittest.TestCase):
    def setUp(self) -> None:
        self.h = test_flow.FlowTest("test_issue_to_merge")
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)

    def test_bare_sandbox_and_ts_namespace_are_not_room_failures(self) -> None:
        codex_warn = (
            "warning: Untrusted project-local configuration is disabled. "
            "Run `codex exec --trust` (sandbox: danger-full-access)"
        )
        self.assertIs(diagnosis.classify(codex_warn), FailureClass.UNKNOWN)
        self.assertIs(diagnosis.classify("error TS2503: Cannot find namespace 'Express'."), FailureClass.UNKNOWN)
        self.assertIs(
            diagnosis.classify("room command failed (1): b'bwrap: Creating new namespace failed'"),
            FailureClass.ROOM,
        )
        self.assertIs(diagnosis.classify("failed to create the sandbox"), FailureClass.ROOM)

    def test_logged_out_reviewer_fails_over_to_stand_in_in_same_pass(self) -> None:
        class LoggedOutReviewer(ScriptedReviewer):
            def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
                self.seen.append(task)
                raise LoginUnavailable("agy: login 'agy' stays valid for 218s, 240s needed")

        for parallel, required in ((False, 1), (True, 2)):
            with self.subTest(parallel=parallel, required=required):
                h = test_flow.FlowTest("test_issue_to_merge")
                h.setUp()
                self.addCleanup(h.doCleanups)
                flow = h.flow(review_parallel=int(parallel), review_families=required)
                out_rev = LoggedOutReviewer("google", [PASS], name="agy-neon")
                ok_1 = ScriptedReviewer("openai", [PASS], name="codex")
                ok_2 = ScriptedReviewer("third-family", [PASS], name="spare")
                flow.review_agents = [out_rev, ok_1, ok_2]
                self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
                self.assertIs(h.ledger.ticket("o/r#1").state, State.PUBLISHED)

    def test_rules_signature_carries_across_non_protected_rework_and_blocks_if_protected_changes(self) -> None:
        flow, head1 = self.h.rule_change()
        ticket = "o/r#1"
        gate = self.h.gate(flow)
        give(gate, ask(gate, argparse.Namespace(what="merge", ticket=ticket)).id, SIGNATURE)
        apply(gate)
        # Candidate is already tested, reviewed, and signed: adding an issue comment must NOT re-run analysis before push
        flow_an, analyst = self.h.analysed(["{}"])
        flow.analysts = flow_an.analysts
        flow.analyst = flow_an.analyst
        self.h.forge.talk[(REPO, 1)] = [Comment("me", "a clarifying note while publishing")]
        self.assertEqual(flow.run_once(), [(ticket, Step.APPROVED), (ticket, Step.PUBLISHED)])
        self.assertEqual(len(analyst.seen), 0)

        # Configure external PR review check (`pr_only_checks=("ai-review",)`): PR comment rework touches ONLY calc.py
        flow.repos = {REPO: replace(flow.repos[REPO], pr_only_checks=("ai-review",))}
        second_rev = ScriptedReviewer("fam-third", [PASS], name="second")
        flow.review_agents = [self.h.review_agent, second_rev]
        pull = self.h.forge.find_pull_request(REPO, str(self.h.ledger.facts(ticket)["branch"]))
        assert pull is not None
        published_head = pull.head_sha
        self.h.forge.checks[(REPO, published_head)] = CheckState.PASSED
        self.h.forge.reviews[(REPO, pull.number)] = [
            ReviewNote("review:101", "teammate", "Please add a docstring comment in calc.py", head_sha=published_head)
        ]
        self.h.writer.script = "printf '# note\n' >> calc.py"
        seen_before = len(self.h.review_agent.seen) + len(second_rev.seen)
        # Rework runs, carries RULES signature without WAITING_HUMAN, uses 1 local review family, and re-publishes!
        steps = flow.run_once()
        self.assertIn((ticket, Step.PUBLISHED), steps)
        self.assertIs(self.h.ledger.ticket(ticket).state, State.PUBLISHED)
        head2 = self.h.head_of(ticket)
        self.assertNotEqual(head2, published_head)
        self.assertIs(self.h.ledger.latest_evidence(ticket, head2).get(("approval", "rules")), Verdict.PASS)
        seen_after = len(self.h.review_agent.seen) + len(second_rev.seen)
        self.assertEqual(seen_after - seen_before, 1)

        # Adversarial SPEC §3 check: if next rework modifies the protected file, it MUST stop for a new signature
        self.h.forge.checks[(REPO, head2)] = CheckState.PASSED
        self.h.forge.reviews[(REPO, pull.number)].append(
            ReviewNote("review:102", "teammate", "Also update .autopilot/verify", head_sha=head2)
        )
        self.h.writer.script = "echo '# extra rule' >> .autopilot/verify"
        flow.run_once()
        self.assertIs(self.h.ledger.ticket(ticket).state, State.WAITING_HUMAN)
        head3 = self.h.head_of(ticket)
        self.assertIs(self.h.ledger.latest_evidence(ticket, head3).get(("approval", "rules")), Verdict.FAIL)

    def test_hold_and_release_blocks_peer_host_and_local_reopen(self) -> None:
        h = self.h
        flow1 = h.flow()
        flow1.claims = ClaimBook(h.forge, "host-a", clock=lambda: h.now[0])
        h.writer.end_reason = test_flow.EndReason.NOT_LOGGED_IN  # pause in WAITING_RESOURCE after claiming
        self.assertEqual(flow1.run_once(), [("o/r#1", Step.WAITING)])
        self.assertEqual(flow1.hold_and_release("o/r#1", "owner fast-track"), Step.RELEASED)
        self.assertIs(h.ledger.ticket("o/r#1").state, State.RELEASED)
        self.assertIsNone(flow1.claims.of(REPO).get(1))

        # Peer host-b sharing the same forge must NOT claim the held open issue
        peer_ledger = Ledger(str(h.origin.parent / "peer.db"))
        self.addCleanup(peer_ledger.close)
        flow2 = test_flow.TicketFlow(
            ledger=peer_ledger,
            forge=h.forge,
            broker=test_flow.Broker(h.forge, peer_ledger, settle_seconds=0),
            rooms=h.rooms,
            mirrors=lambda repo: h.mirror,
            executors=lambda repo: h.executor,
            checkers=lambda repo: h.checker,
            reviewers=lambda repo: h.reviewer,
            writer=test_flow.FakeAgent(family="writer-family", script=FIX, name="peer-writer"),
            review_agents=[ScriptedReviewer("other-family", [PASS], name="peer-rev")],
            repos={REPO: test_flow.RepoConfig(REPO, assignee="me")},
            notifier=test_flow.FakeNotifier(),
            clock=lambda: h.now[0],
            claims=ClaimBook(h.forge, "host-b", clock=lambda: h.now[0]),
        )
        self.assertEqual(flow2.run_once(), [])
        self.assertEqual(peer_ledger.tickets(), [])

        # Even past REOPEN_GRACE_SECONDS, host-a does not self-reopen an unedited owner-released issue
        h.now[0] += REOPEN_GRACE_SECONDS + 300
        self.assertEqual(flow1.run_once(), [])
        self.assertIs(h.ledger.ticket("o/r#1").state, State.RELEASED)

    def test_partial_base_conflict_preseeds_cleanly_merged_files_in_writer_room(self) -> None:
        h = self.h
        (h.origin / "calc.py").write_text(TWO_FUNCTIONS)
        git(h.origin, "commit", "-qam", "two functions")
        flow = h.flow()
        # Round 1 modifies calc.py AND adds helper.py + test_helper.py
        h.writer.script = (
            FIX_ADD
            + " && printf 'def triple(x):\n    return x * 3\n' > helper.py"
            + " && printf 'import unittest\nfrom helper import triple\nclass H(unittest.TestCase):\n"
            + "    def test_t(self): self.assertEqual(triple(3), 9)\n' > test_helper.py"
        )
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        head1 = h.head_of("o/r#1")

        # Base moves with a conflict ONLY in calc.py
        (h.origin / "calc.py").write_text(TWO_FUNCTIONS.replace("return a - b", "return (a - b)"))
        git(h.origin, "add", "-A")
        git(h.origin, "commit", "-qm", "conflicting calc.py on main")
        pull = h.forge.find_pull_request(REPO, str(h.ledger.facts("o/r#1")["branch"]))
        assert pull is not None
        h.forge.behind.add((REPO, pull.number))
        h.forge.checks[(REPO, head1)] = CheckState.PASSED

        # Round 2 writer verifies helper.py & test_helper.py are ALREADY pre-seeded in its room, and only fixes calc.py!
        h.writer.script = "test -f helper.py && test -f test_helper.py && sed -i 's/return (a - b)/return a + b/' calc.py"
        self.assertEqual(flow.run_once(), [("o/r#1", Step.REWORK), ("o/r#1", Step.PUBLISHED)])
        head2 = h.head_of("o/r#1")
        self.assertIsNotNone(h.mirror.file_blob(head2, "helper.py"))
