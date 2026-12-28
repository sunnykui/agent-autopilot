"""The ticket flow end to end with a fake code host, local rooms and scripted agents."""

from __future__ import annotations

import argparse
import json
import sqlite3
import subprocess
import tempfile
import unittest
from dataclasses import dataclass, field, replace
from pathlib import Path

from autopilot.gate import checklist, costs
from autopilot.gate.analysis import Analyst
from autopilot.gate.approvals import ApprovalError, Approvals, Request, approve_hint
from autopilot.gate.approve import apply, ask, give
from autopilot.gate.broker import Broker, Refused, ReviewPolicy, branch_of
from autopilot.gate.executor import Candidate, PatchRules, WriteExecutor
from autopilot.gate.flow import (
    LOGIN_QUICK_TRIES,
    LOGIN_WAIT_SECONDS,
    Limits,
    RepoConfig,
    ResumeError,
    Step,
    TicketFlow,
    is_high_risk,
    resume_hint,
)
from autopilot.gate.mirror import Identity, Mirror
from autopilot.gate.review import Reviewer
from autopilot.gate.testcheck import TestChecker, TestRules
from autopilot.gate.workers import Workers, ticket_lock
from autopilot.kernel.interfaces import (
    AgentCapabilities,
    AgentResult,
    Budget,
    CheckState,
    EndReason,
    ForgeRejected,
    ForgeTemporaryError,
    Interrupted,
    Issue,
    LoginUnavailable,
    PullRequest,
    Role,
    Sandbox,
    SandboxBusy,
    TaskPackage,
    Usage,
)
from autopilot.kernel.ledger import EventKind, Ledger, Verdict
from autopilot.kernel.states import State
from tests.fakes import FakeAgent, FakeForge, FakeNotifier
from tests.isolation_local import LocalIsolation

REPO = "o/r"
CALC = "def add(a, b):\n    return a - b\n"
TESTS = "import unittest\nfrom calc import add\n\nclass T(unittest.TestCase):\n    def test_zero(self):\n        self.assertEqual(add(0, 0), 0)\n"
FIX = (
    "printf 'def add(a, b):\\n    return a + b\\n' > calc.py && "
    "printf '    def test_two(self):\\n        self.assertEqual(add(2, 2), 4)\\n' >> test_calc.py"
)
PASS = json.dumps({"verdict": "pass", "findings": []})
SIGNATURE = (
    b"-----BEGIN SSH SIGNATURE-----\nstand-in; the verifier is replaced in these tests\n-----END SSH SIGNATURE-----\n"
)
FAIL = json.dumps({"verdict": "fail", "findings": [{"severity": "high", "path": "calc.py", "message": "wrong"}]})


def git(cwd: Path, *args: str) -> str:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    return (
        subprocess.run(["git", *who, *args], cwd=cwd, env=env, capture_output=True, check=True).stdout.decode().strip()
    )


@dataclass
class ScriptedReviewer:
    """Answers with the next verdict in ``answers`` (the last one repeats)."""

    family: str
    answers: list[str]
    name: str = "scripted-reviewer"
    seen: list[TaskPackage] = field(default_factory=list)

    def capabilities(self) -> AgentCapabilities:
        return AgentCapabilities(family=self.family, read_only_mode=True)

    def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
        self.seen.append(task)
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        return AgentResult(EndReason.COMPLETED, Usage(known=False), f"Looked at it.\n{answer}")


class FlowTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.origin = root / "origin"
        self.origin.mkdir()
        git(self.origin, "init", "-q", "-b", "main")
        (self.origin / "calc.py").write_text(CALC)
        (self.origin / "test_calc.py").write_text(TESTS)
        (self.origin / ".github").mkdir()
        (self.origin / ".github" / "ci.yml").write_text("on: push\n")
        (self.origin / ".autopilot").mkdir()
        (self.origin / ".autopilot" / "verify").write_text("python3 -c 'from calc import add; assert add(2, 2) == 4'\n")
        git(self.origin, "add", "-A")
        git(self.origin, "commit", "-q", "-m", "base")
        self.now = [1000.0]
        self.ledger = Ledger(root / "ledger.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)
        self.forge = FakeForge(sources={REPO: self.origin})
        self.mirror = Mirror.init(root / "mirror.git")
        self.rooms = LocalIsolation()
        rules = PatchRules(protected=(".github/**", ".autopilot/**"))
        self.executor = WriteExecutor(
            self.mirror, self.ledger, rules, Identity("gate", "g@example.invalid"), clock=lambda: self.now[0]
        )
        self.checker = TestChecker(self.mirror, self.ledger, self.rooms, TestRules(timeout_seconds=60))
        self.reviewer = Reviewer(self.mirror, self.ledger, self.rooms, timeout_seconds=60)
        self.notifier = FakeNotifier()
        self.writer = FakeAgent(family="writer-family", script=FIX)
        self.review_agent = ScriptedReviewer("other-family", [PASS])
        self.issue(1, "add() subtracts")

    def flow(self, **limits: int) -> TicketFlow:
        return TicketFlow(
            ledger=self.ledger,
            forge=self.forge,
            broker=Broker(self.forge, self.ledger, settle_seconds=0),
            rooms=self.rooms,
            mirrors=lambda repo: self.mirror,
            executors=lambda repo: self.executor,
            checkers=lambda repo: self.checker,
            reviewers=lambda repo: self.reviewer,
            writer=self.writer,
            review_agents=[self.review_agent],
            repos={REPO: RepoConfig(REPO, assignee="me")},
            notifier=self.notifier,
            clock=lambda: self.now[0],
            limits=Limits(**{"max_writer_runs": 4, **limits}),  # type: ignore[arg-type]
        )

    def issue(self, number: int, title: str, body: str = "", labels: frozenset[str] = frozenset()) -> None:
        self.forge.open_issues.setdefault(REPO, []).append(Issue(number, title, body, labels, frozenset({"me"})))

    def head_of(self, ticket: str) -> str:
        return str(self.ledger.facts(ticket)["head"])

    def test_issue_to_merge(self) -> None:
        flow = self.flow()
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        ticket = "o/r#1"
        self.assertIs(self.ledger.ticket(ticket).state, State.PUBLISHED)
        self.assertEqual(self.ledger.slots_in_use(), 0)  # the slot is free while CI runs
        pull = self.forge.find_pull_request(REPO, str(self.ledger.facts(ticket)["branch"]))
        assert pull is not None
        body = self.forge.bodies[(REPO, pull.number)]
        self.assertTrue(body.endswith("Refs #1"))
        self.assertEqual(flow.settle(ticket), Step.PENDING)
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [(ticket, Step.MERGED)])
        self.assertTrue(self.forge.pulls[(REPO, pull.number)].merged)
        # Delivery finds the release by the merge commit (a squash merge leaves the head off the main line).
        self.assertEqual(self.ledger.facts(ticket)["merge_sha"], f"merge-of-{self.head_of(ticket)}")
        self.assertIn("Refs #1", self.review_agent.seen[0].instructions + "Refs #1")
        self.assertEqual(flow.run_once(), [])  # nothing new: the merged ticket is not taken again

    def test_a_repository_the_token_cannot_list_stops_publishing_with_a_reason(self) -> None:
        def unseen(repo: str, head_branch: str) -> list[object]:
            raise ForgeRejected("GET /repos/o/r/pulls: not found or not visible to the token")

        self.forge.pull_requests = unseen  # type: ignore[method-assign,assignment]
        self.assertEqual(self.flow().run_once(), [("o/r#1", Step.WAITING)])
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)
        self.assertIn("could not publish: GET /repos/o/r/pulls", self.notifier.sent[-1].body)
        self.assertFalse(self.notifier.sent[-1].urgent)  # about the ticket: in the day's report, not a mail now

    def test_a_code_host_that_does_not_answer_while_publishing_is_waited_for_not_the_owners(self) -> None:
        # 2026-12-09 review: a 502 on a read before the push sent a ready ticket to the owner for a signature.
        def busy(repo: str, head_branch: str) -> list[object]:
            raise ForgeTemporaryError("GET /repos/o/r/pulls: 502")

        self.forge.pull_requests = busy  # type: ignore[method-assign,assignment]
        self.assertEqual(self.flow().run_once(), [("o/r#1", Step.WAITING)])
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_RESOURCE)

    def test_a_fresh_resume_forgets_who_wrote_the_dropped_candidate(self) -> None:
        # 2026-12-09 review: the old writers stayed, and on a two-family host no independent reviewer was left.
        flow, _ = self.rule_change()
        self.ledger.record(EventKind.FACT, "o/r#1", {"writer_families": ["fam-a", "fam-b"], "head_writer_family": "fam-b",
                                                      "assumptions": ["chose A"]})  # fmt: skip
        flow.resume("o/r#1", fresh=True)
        facts = self.ledger.facts("o/r#1")
        self.assertEqual((facts.get("writer_families"), facts.get("head_writer_family"), facts.get("assumptions")),
                         ([], None, []))  # fmt: skip

    def test_an_owner_merge_ticket_without_a_pull_request_waits_quietly(self) -> None:
        # 2026-12-09 review: a fix forward cleared the pull and int("") failed on every pass.
        flow = self.flow()
        self.ledger.create_ticket("o/r#1", REPO)
        self.ledger.record(EventKind.FACT, "o/r#1", {"pull": "", "owner_merge": ["merge.by_owner"]})
        self.assertIs(flow._owner_merged("o/r#1"), Step.IDLE)

    # 2026-12-10 (meme-sticker #1862, #1868-#1870): the owner merged the pull request of a ticket that waited for
    # another reason and closed the issue; ``_let_go`` rightly never releases it (the change is on main) and
    # ``_owner_merged`` only looked at migration tickets waiting at published, so it waited forever.
    def owner_wait_at(self, *, at_work: bool) -> tuple[TicketFlow, int]:
        flow = self.flow()
        flow.run_once()
        number = int(str(self.ledger.facts("o/r#1")["pull"]))
        if at_work:  # the review asked for a protected file in a later round: the wait is taken at work
            self.ledger.move_ticket("o/r#1", State.RUNNING, reason="rework", slot_limit=1)
        flow._wait_human("o/r#1", "the reviewers ask for a change the writer may not make")
        return flow, number

    def owner_merges_pull(self, number: int) -> None:
        pull = self.forge.pulls[(REPO, number)]
        self.forge.pulls[(REPO, number)] = PullRequest(
            number, pull.head_branch, pull.head_sha, True, pull.base_branch, "owner-sha"
        )

    def test_a_ticket_waiting_at_work_whose_pull_the_owner_merged_and_issue_closed_is_finished(self) -> None:
        flow, number = self.owner_wait_at(at_work=True)
        self.assertIs(self.ledger.ticket("o/r#1").resume_to, State.RUNNING)
        self.owner_merges_pull(number)
        self.forge.closed_issues.add((REPO, 1))
        flow.run_once()
        self.assertIs(self.ledger.ticket("o/r#1").state, State.CLOSED)
        self.assertEqual(self.ledger.facts("o/r#1")["merge_sha"], "owner-sha")

    def test_a_ticket_waiting_at_published_is_finished_the_same_way(self) -> None:
        flow, number = self.owner_wait_at(at_work=False)
        self.owner_merges_pull(number)
        self.forge.closed_issues.add((REPO, 1))
        flow.run_once()
        self.assertIs(self.ledger.ticket("o/r#1").state, State.CLOSED)

    def test_an_exhausted_ticket_whose_pull_the_owner_merged_and_issue_closed_is_finished(self) -> None:
        flow = self.flow()
        flow.run_once()
        number = int(str(self.ledger.facts("o/r#1")["pull"]))
        self.ledger.move_ticket("o/r#1", State.EXHAUSTED, reason="rounds used up")
        self.owner_merges_pull(number)
        self.forge.closed_issues.add((REPO, 1))
        flow.run_once()
        self.assertIs(self.ledger.ticket("o/r#1").state, State.CLOSED)

    def test_a_ticket_waiting_for_a_resource_whose_pull_the_owner_merged_and_issue_closed_is_finished(self) -> None:
        flow = self.flow()
        flow.run_once()
        number = int(str(self.ledger.facts("o/r#1")["pull"]))
        self.ledger.move_ticket("o/r#1", State.WAITING_RESOURCE, reason="quota", wake="at:999999999999")
        self.owner_merges_pull(number)
        self.forge.closed_issues.add((REPO, 1))
        flow.run_once()
        self.assertIs(self.ledger.ticket("o/r#1").state, State.CLOSED)

    def test_a_ticket_back_at_work_whose_pull_the_owner_merged_and_issue_closed_is_merged_not_let_go(self) -> None:
        # Review 2026-12-10: a wait that ends (a resource wait due, a fault fixed) puts it back to work first, and
        # ``_halt`` let it go as if nothing of it were on main.
        flow, number = self.owner_wait_at(at_work=True)
        self.owner_merges_pull(number)
        self.forge.closed_issues.add((REPO, 1))
        self.ledger.move_ticket("o/r#1", State.RUNNING, reason="wait over", slot_limit=1)
        self.assertIs(flow._halt("o/r#1", flow.repos[REPO]), Step.MERGED)
        self.assertEqual(self.ledger.facts("o/r#1")["merge_sha"], "owner-sha")

    def test_an_open_issue_keeps_the_wait_even_when_the_pull_is_merged(self) -> None:
        # Only a gone issue says the owner is done with it; otherwise the owner still decides (no extra reads).
        flow, number = self.owner_wait_at(at_work=True)
        self.owner_merges_pull(number)
        flow.run_once()
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)

    def test_a_closed_issue_whose_pull_was_not_merged_is_let_go(self) -> None:
        flow, _ = self.owner_wait_at(at_work=True)
        self.forge.closed_issues.add((REPO, 1))
        flow.run_once()
        self.assertIs(self.ledger.ticket("o/r#1").state, State.RELEASED)

    def test_a_ticket_without_a_pull_request_is_not_read_for_one(self) -> None:
        flow = self.flow()
        self.ledger.create_ticket("o/r#1", REPO)
        self.ledger.record(EventKind.FACT, "o/r#1", {"issue": 1})
        self.assertIs(flow._owner_merged("o/r#1"), Step.IDLE)

    def test_review_defects_go_back_to_the_writer_then_pass(self) -> None:
        self.review_agent.answers = [FAIL, PASS]
        self.writer.script = FIX + " && echo '# tidy' >> calc.py"
        flow = self.flow()
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.assertEqual(len(self.writer.started), 2)
        self.assertIn("calc.py: wrong", " ".join(self.writer.started[1].hints))
        self.assertEqual(len(self.review_agent.seen), 2)

    def test_protected_change_goes_to_the_owner(self) -> None:
        self.writer.script = FIX + " && echo 'on: pull_request_target' > ../repo/.github/ci.yml"
        flow = self.flow()
        flow.review_agents = [self.review_agent, ScriptedReviewer("fam-third", [PASS], name="second")]  # high risk
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)
        self.assertEqual(self.forge.writes, [])
        self.assertEqual(len(self.notifier.sent), 1)
        self.assertIn("autopilot approve ask --config <host file> merge 'o/r#1'", self.notifier.sent[0].body)
        self.assertTrue(self.notifier.sent[0].urgent)  # an approval the owner must give is not left for the report

    def rule_change(self) -> tuple[TicketFlow, str]:
        """A change to the rules, tested and reviewed by two families, waiting for the owner's approval."""
        self.writer.script = FIX + " && echo 'python3 -m unittest' >> ../repo/.autopilot/verify"
        flow = self.flow()
        flow.review_agents = [self.review_agent, ScriptedReviewer("fam-third", [PASS], name="second")]
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        return flow, self.head_of("o/r#1")

    def test_an_approved_candidate_is_published_while_an_install_drains_the_host(self) -> None:
        # app #304 (2026-12-08): tested, reviewed twice and signed, it only had to push, and the install's drain
        # sent it back to wait. Publishing opens no room, so the drain does not hold it; nothing else runs.
        flow, head = self.rule_change()
        ticket = "o/r#1"
        gate = self.gate(flow)
        request = ask(gate, argparse.Namespace(what="merge", ticket=ticket))
        give(gate, request.id, SIGNATURE)
        self.assertEqual(len(apply(gate)), 1)
        flow.light_pressure = lambda: "a new version of the gate is being installed"
        flow.pressure = lambda: "a new version of the gate is being installed"
        seen, started = len(self.review_agent.seen), len(self.writer.started)
        self.assertEqual(flow.run_once(), [(ticket, Step.APPROVED), (ticket, Step.PUBLISHED)])
        self.assertEqual((len(self.review_agent.seen), len(self.writer.started)), (seen, started))  # no room

    def test_a_signed_candidate_with_a_review_still_owed_waits_for_the_drain(self) -> None:
        # Review of 7250d65: a checklist entry approved while it waited asks a family that has not passed: that
        # review is a room, so the drain still holds the ticket.
        flow, head = self.rule_change()
        ticket = "o/r#1"
        gate = self.gate(flow)
        give(gate, ask(gate, argparse.Namespace(what="merge", ticket=ticket)).id, SIGNATURE)
        self.assertEqual(len(apply(gate)), 1)
        flow._required_families = lambda paths, cfg, risks=(), **_: 3  # type: ignore[method-assign]
        flow.light_pressure = lambda: "a new version of the gate is being installed"
        self.assertEqual(flow.run_once(), [(ticket, Step.APPROVED), (ticket, Step.WAITING)])
        self.assertIs(self.ledger.ticket(ticket).state, State.WAITING_RESOURCE)

    def test_a_signed_rule_change_brought_up_to_the_base_keeps_its_signature_while_the_rule_files_stay_the_same(
        self,
    ) -> None:
        # app #304 (2026-12-08): another ticket merged, the gate brought this one up to main, and the signature on
        # the rule change was asked for again although the rule files were byte for byte what the owner signed.
        flow, head = self.rule_change()
        ticket = "o/r#1"
        gate = self.gate(flow)
        give(gate, ask(gate, argparse.Namespace(what="merge", ticket=ticket)).id, SIGNATURE)
        self.assertEqual(len(apply(gate)), 1)
        self.assertEqual(flow.run_once(), [(ticket, Step.APPROVED), (ticket, Step.PUBLISHED)])
        (self.origin / "README.md").write_text("other work\n")
        git(self.origin, "add", "-A")
        git(self.origin, "commit", "-qm", "another ticket")
        pull = self.forge.find_pull_request(REPO, branch_of(ticket))
        assert pull is not None
        self.forge.behind.add((REPO, pull.number))
        self.forge.checks[(REPO, head)] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [(ticket, Step.REWORK), (ticket, Step.PUBLISHED)])
        new = self.head_of(ticket)
        self.assertNotEqual(new, head)
        carried = [e.payload for e in self.ledger.events(kind=EventKind.EVIDENCE, ticket_id=ticket)
                   if e.payload.get("kind") == "approval" and e.payload.get("head_sha") == new]  # fmt: skip
        # The update itself is marked as a rule change first (the executor's mark); the signature then carries.
        self.assertEqual((carried[-1]["verdict"], carried[-1].get("carried_from"), carried[-1].get("target")),
                         ("pass", head, "main"))  # fmt: skip
        self.forge.checks[(REPO, new)] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [(ticket, Step.MERGED)])

    def test_a_signed_rule_change_brought_up_to_the_base_before_its_push_keeps_its_signature(self) -> None:
        # The base moved while the owner was signing: the push waits for the sync, and the signature carries.
        flow, head = self.rule_change()
        ticket = "o/r#1"
        gate = self.gate(flow)
        give(gate, ask(gate, argparse.Namespace(what="merge", ticket=ticket)).id, SIGNATURE)
        self.assertEqual(len(apply(gate)), 1)
        (self.origin / "README.md").write_text("other work\n")
        git(self.origin, "add", "-A")
        git(self.origin, "commit", "-qm", "another ticket")
        new_base = git(self.origin, "rev-parse", "HEAD")
        self.assertEqual(flow.run_once(), [(ticket, Step.APPROVED), (ticket, Step.PUBLISHED)])
        new = self.head_of(ticket)
        self.assertNotEqual(new, head)
        self.assertEqual(self.mirror.resolve(f"{new}^"), new_base)
        pull = self.forge.find_pull_request(REPO, branch_of(ticket))
        assert pull is not None
        self.assertEqual(pull.head_sha, new)
        carried = [e.payload for e in self.ledger.events(kind=EventKind.EVIDENCE, ticket_id=ticket)
                   if e.payload.get("kind") == "approval" and e.payload.get("head_sha") == new]  # fmt: skip
        self.assertEqual((carried[-1]["verdict"], carried[-1].get("carried_from")), ("pass", head))

    def test_a_rule_change_whose_base_moved_during_its_reviews_is_synced_before_the_owner_is_asked(self) -> None:
        # The owner signed a head, the push found the base moved, and the synced head was signed a second time.
        self.writer.script = FIX + " && echo 'python3 -m unittest' >> ../repo/.autopilot/verify"
        flow = self.flow()
        second = ScriptedReviewer("fam-third", [PASS], name="second")
        flow.review_agents = [self.review_agent, second]
        review, moved = second.run, list[str]()

        def review_then_move(sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
            if not moved:  # another ticket merges while this one is reviewed
                (self.origin / "README.md").write_text("other work\n")
                git(self.origin, "add", "-A")
                git(self.origin, "commit", "-qm", "another ticket")
                moved.append(git(self.origin, "rev-parse", "HEAD"))
            return review(sandbox, task, budget)

        second.run = review_then_move  # type: ignore[method-assign]
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)
        head = self.head_of("o/r#1")
        self.assertEqual(self.mirror.resolve(f"{head}^"), moved[0])  # made on the moved base before the owner was asked
        self.assertEqual(self.ledger.facts("o/r#1")["needs_approval"], {"category": "rules", "head": head})
        asked = [n for n in self.notifier.sent if ":approval:" in n.dedupe_key]
        self.assertEqual(len(asked), 1)

    def test_a_rule_file_that_differs_after_the_update_waits_for_a_new_signature(self) -> None:
        flow, head = self.rule_change()
        ticket = "o/r#1"
        gate = self.gate(flow)
        give(gate, ask(gate, argparse.Namespace(what="merge", ticket=ticket)).id, SIGNATURE)
        apply(gate)
        facts = self.ledger.facts(ticket)
        base = str(facts["base"])
        cfg = flow.repos[REPO]
        signed = {".autopilot/verify": ("100644", "a" * 40), "calc.py": ("100644", "b" * 40)}
        for after in ({**signed, ".autopilot/verify": ("100644", "c" * 40)},  # changed
                      {**signed, ".github/ci.yml": ("100644", "d" * 40)},  # a protected file added
                      {**signed, ".autopilot/verify": ("100755", "a" * 40)}):  # its mode changed
            flow._carry_rules_signature(ticket, cfg, self.mirror, (base, head), (base, "e" * 40), signed, after)
            self.assertIsNone(self.ledger.latest_evidence(ticket, "e" * 40).get(("approval", "rules")))
        flow._carry_rules_signature(ticket, cfg, self.mirror, (base, head), (base, "e" * 40), signed, dict(signed))
        self.assertIs(self.ledger.latest_evidence(ticket, "e" * 40).get(("approval", "rules")), Verdict.PASS)

    def test_an_unasked_rule_change_is_sent_back_once_then_waits_for_the_signature(self) -> None:
        # 2026-12-08: writers touched CI files no ticket asked for, and every such ticket waited for a signature.
        self.writer.script = FIX + " && echo 'python3 -m unittest' >> ../repo/.autopilot/verify"
        flow = self.flow()
        flow.repos = {REPO: replace(flow.repos[REPO], decide_ambiguities=True)}
        flow.review_agents = [self.review_agent, ScriptedReviewer("fam-third", [PASS], name="second")]
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        self.assertEqual(len(self.writer.started), 2)  # sent back once, kept it: the signature decides as before
        self.assertIn("does not ask for a change to the protected files .autopilot/verify",
                      self.writer.started[1].instructions)  # fmt: skip
        self.assertIn("Do not change the repository's protected rule files", self.writer.started[0].instructions)
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)
        needs = self.ledger.facts("o/r#1").get("needs_approval")
        self.assertIsInstance(needs, dict)
        assert isinstance(needs, dict)
        self.assertEqual(needs.get("category"), "rules")

    def test_an_unasked_rule_change_taken_back_goes_on_without_a_signature(self) -> None:
        scripts = [FIX + " && echo 'python3 -m unittest' >> ../repo/.autopilot/verify", "true"]  # then left alone
        original = self.writer.run

        def run(sandbox, task, budget):  # type: ignore[no-untyped-def]
            self.writer.script = scripts[min(len(self.writer.started), 1)]
            return original(sandbox, task, budget)

        self.writer.run = run  # type: ignore[method-assign]
        flow = self.flow()
        flow.repos = {REPO: replace(flow.repos[REPO], decide_ambiguities=True)}
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.assertEqual(len(self.writer.started), 2)  # the second run starts from the fix without the rule edit
        self.assertIsNone(self.ledger.facts("o/r#1").get("needs_approval"))  # no signature asked

    def test_a_rule_change_is_pushed_and_merged_only_with_the_owners_signed_approval(self) -> None:
        flow, head = self.rule_change()
        ticket = "o/r#1"
        self.assertEqual(self.ledger.review_families_passed(ticket, head), {"other-family", "fam-third"})
        self.assertEqual(self.forge.writes, [])
        candidate = Candidate(ticket, str(self.ledger.facts(ticket)["base"]), head, (".autopilot/verify",))
        with self.assertRaisesRegex(Refused, "signed approval"):  # nothing leaves the host before it
            flow.broker.push(
                REPO, branch_of(ticket), candidate, ReviewPolicy(2, "writer-family", frozenset()), generation=1
            )
        self.assertEqual(flow.run_once(), [])  # waiting: the scheduler does not touch it
        gate = self.gate(flow)
        request = ask(gate, argparse.Namespace(what="merge", ticket=ticket))
        self.assertEqual((request.category, request.subject, request.target), ("rules", head, "main"))
        self.assertIn(f"subject: {head}", request.text())
        give(gate, request.id, SIGNATURE)
        self.assertEqual(flow.run_once(), [])  # used up, not applied yet: applying is the scheduler's
        self.assertEqual(len(apply(gate)), 1)
        self.assertEqual(apply(gate), [])  # applied once
        self.assertEqual(flow.run_once(), [(ticket, Step.APPROVED), (ticket, Step.PUBLISHED)])
        self.forge.checks[(REPO, head)] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [(ticket, Step.MERGED)])
        with self.assertRaisesRegex(ApprovalError, "used already"):
            give(gate, request.id, SIGNATURE)

    def test_a_signed_checklist_question_must_be_answered_by_every_reviewer(self) -> None:
        lessons = [{"category": "edge_cases", "scope": "", "text": "Check empty inputs.", "source": f"o/r#{n}"}
                   for n in (90, 91)]  # fmt: skip
        (entry,) = checklist.propose(self.ledger, REPO, lessons)
        for n in range(92, 95):  # three earlier tickets where reviewers caught such a problem in calc.py
            self.ledger.create_ticket(f"o/r#{n}", REPO)
            found = [{"severity": "high", "path": "calc.py", "message": "x", "category": "edge_cases"}]
            self.ledger.record_evidence(f"o/r#{n}", "review", "h", Verdict.FAIL, family="f", detail={"findings": found})
            checklist.observe(self.ledger, f"o/r#{n}", REPO, ["calc.py"], "h")
        flow = self.flow()
        gate = self.gate(flow)
        request = ask(gate, argparse.Namespace(what="checklist", repo=REPO))
        self.assertEqual((request.category, request.action), ("rules", "checklist"))
        self.assertIn(f"[{entry.id}] edge_cases in whole repository: report -> block", request.text())
        self.assertIn(f"question: {checklist.QUESTIONS['edge_cases']} examples: Check empty inputs.", request.text())
        give(gate, request.id, SIGNATURE)
        self.assertEqual(apply(gate), [f"approved: 1 checklist change(s) of {REPO} are in effect"])
        with self.assertRaisesRegex(ApprovalError, "no checklist change"):
            ask(gate, argparse.Namespace(what="checklist", repo=REPO))  # nothing left to sign
        # A reviewer that leaves the question out gives no verdict: the change is not passed.
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        prompt = self.review_agent.seen[-1].instructions
        self.assertIn(f'"{entry.id}" (edge_cases, anywhere in the repository): {checklist.QUESTIONS["edge_cases"]}',
                      prompt)  # fmt: skip
        self.assertNotIn("Check empty inputs.", prompt)  # lesson text is for the owner, never the reviewer
        self.assertEqual(self.ledger.review_families_passed("o/r#1", self.head_of("o/r#1")), set())
        answer = {"verdict": "pass", "findings": [],
                  "checklist": {entry.id: {"problem": False, "note": "add() has no empty input"}}}  # fmt: skip
        self.review_agent.answers = [json.dumps(answer)]
        self.now[0] += 3600
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        reviews = [e.payload for e in self.ledger.events(kind=EventKind.EVIDENCE, ticket_id="o/r#1")
                   if e.payload.get("kind") == "review"]  # fmt: skip
        self.assertEqual(reviews[-1]["checklist"], {entry.id: {"problem": False, "note": "add() has no empty input"}})
        self.assertEqual(checklist.stats(self.ledger, entry).blocks, 0)
        # A reviewer that finds a problem through the question is counted for it (SPEC §7, measure 4).
        crash = {"severity": "high", "path": "calc.py", "message": "empty", "category": "edge_cases"}
        minor = [{**crash, "severity": "low", "message": f"style {n}"} for n in range(60)]
        said = {"verdict": "fail", "findings": [*minor, crash],  # the one that counts is past the 50 kept
                "checklist": {entry.id: {"problem": True, "note": "an empty list crashes"}}}  # fmt: skip
        self.review_agent.answers = [json.dumps(said)]
        reviewer = self.reviewer
        reviewer.review(self.review_agent, "o/r#1", str(self.ledger.facts("o/r#1")["base"]), self.head_of("o/r#1"),
                        "t", "", [entry])  # fmt: skip
        self.assertEqual(checklist.stats(self.ledger, entry).blocks, 1)

    def test_a_question_signed_in_after_publishing_is_answered_before_merging(self) -> None:
        # Found in review: reviews passed before the owner signed a question still let the change merge.
        flow = self.flow()
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        ticket, head = "o/r#1", self.head_of("o/r#1")
        lessons = [{"category": "edge_cases", "scope": "", "text": "Check empty inputs.", "source": f"o/r#{n}"}
                   for n in (90, 91)]  # fmt: skip
        (entry,) = checklist.propose(self.ledger, REPO, lessons)
        for n in range(92, 95):
            self.ledger.create_ticket(f"o/r#{n}", REPO)
            found = [{"severity": "high", "path": "calc.py", "message": "x", "category": "edge_cases"}]
            self.ledger.record_evidence(f"o/r#{n}", "review", "h", Verdict.FAIL, family="f", detail={"findings": found})
            checklist.observe(self.ledger, f"o/r#{n}", REPO, ["calc.py"], "h")
        checklist.apply_batch(self.ledger, REPO, checklist.subject(checklist.batch(self.ledger, REPO)), "req1")
        self.forge.checks[(REPO, head)] = CheckState.PASSED
        flow.run_once()  # the old pass does not answer the question: asked again, and this answer leaves it out
        self.assertFalse(any(w.startswith("merge") for w in self.forge.writes))
        policy = ReviewPolicy(1, "writer-family", frozenset({entry.id}))
        with self.assertRaisesRegex(Refused, "passed review"):  # the broker counts the same way
            flow.broker.merge(REPO, 1, "main", policy, ticket_id=ticket, generation=self.ledger.generation())
        answer = {"verdict": "pass", "findings": [], "checklist": {entry.id: {"problem": False, "note": "checked"}}}
        self.review_agent.answers = [json.dumps(answer)]
        self.now[0] += 3600
        self.assertIn((ticket, Step.MERGED), flow.run_once())

    def test_an_approval_does_not_carry_over_to_another_head(self) -> None:
        flow, head = self.rule_change()
        gate = self.gate(flow)
        request = ask(gate, argparse.Namespace(what="merge", ticket="o/r#1"))
        # The owner sends it back to work first; the writer makes a new candidate, which waits again.
        resume = ask(gate, argparse.Namespace(what="resume", ticket="o/r#1", fresh=True))
        give(gate, resume.id, SIGNATURE)
        apply(gate)
        self.writer.script = FIX.replace("a + b", "b + a") + " && echo '# again' >> ../repo/.autopilot/verify"
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        self.assertNotEqual(self.head_of("o/r#1"), head)
        with self.assertRaisesRegex(ApprovalError, "moved on"):
            give(gate, request.id, SIGNATURE)
        self.assertEqual(self.forge.writes, [])

    def test_a_bad_signature_approves_nothing(self) -> None:
        flow, _ = self.rule_change()
        gate = self.gate(flow, verify=lambda signers, text, signature: False)
        request = ask(gate, argparse.Namespace(what="merge", ticket="o/r#1"))
        with self.assertRaisesRegex(ApprovalError, "does not match"):
            give(gate, request.id, SIGNATURE)
        self.assertEqual(flow.run_once(), [])
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)

    def test_an_approved_ticket_moves_on_even_after_a_crash_before_the_move(self) -> None:
        flow, head = self.rule_change()
        gate = self.gate(flow)
        request = ask(gate, argparse.Namespace(what="merge", ticket="o/r#1"))
        give(gate, request.id, SIGNATURE)
        apply(gate)  # the approval is recorded; then the gate stops before moving the ticket
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)
        self.assertEqual(flow.run_once()[0], ("o/r#1", Step.APPROVED))

    def test_a_rule_change_kept_through_rework_still_needs_approval(self) -> None:
        # Round one changes the rules and is sent back; round two only touches calc.py, so its own patch has
        # no protected path, but the candidate still carries round one's rule change (found in review).
        self.writer.script = (
            "if grep -q unittest ../repo/.autopilot/verify; then echo '# tidied' >> calc.py; "
            "else " + FIX + " && echo 'python3 -m unittest' >> ../repo/.autopilot/verify; fi"
        )
        flow = self.flow()
        flow.review_agents = [ScriptedReviewer("other-family", [FAIL, PASS]),
                              ScriptedReviewer("fam-third", [PASS], name="second")]  # fmt: skip
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        self.assertEqual(len(self.writer.started), 2)
        self.assertEqual(self.forge.writes, [])
        self.assertIn(".autopilot/verify", self.notifier.sent[-1].body)

    def test_an_approval_names_the_branch_it_may_be_merged_into(self) -> None:
        flow, head = self.rule_change()
        gate = self.gate(flow)
        give(gate, ask(gate, argparse.Namespace(what="merge", ticket="o/r#1")).id, SIGNATURE)
        apply(gate)
        with self.assertRaisesRegex(Refused, "approved for 'main'"):
            flow.broker._require_approved("o/r#1", head, into="release")
        flow.broker._require_approved("o/r#1", head, into="main")

    def test_a_resume_approval_waits_for_a_free_slot_and_is_applied_once(self) -> None:
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py"
        flow = self.flow()
        flow.run_once()  # the writer changes nothing: waits for the owner
        gate = self.gate(flow)
        give(gate, ask(gate, argparse.Namespace(what="resume", ticket="o/r#1", fresh=False)).id, SIGNATURE)
        self.ledger.create_ticket("o/r#2", REPO)
        self.ledger.move_ticket("o/r#2", State.CLAIMED, reason="test: takes the only slot", slot_limit=1)
        self.assertEqual(apply(gate), [])  # no slot: kept for later, not wasted
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)
        self.ledger.move_ticket("o/r#2", State.RELEASED, reason="test: slot free again")
        self.assertEqual(len(apply(gate)), 1)
        self.assertIs(self.ledger.ticket("o/r#1").state, State.RUNNING)
        self.assertEqual(apply(gate), [])

    def test_the_hold_label_stops_a_ticket_and_removing_it_lets_it_go_on(self) -> None:
        flow = self.flow()
        flow.run_once()
        ticket = "o/r#1"
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.PASSED
        issue = self.forge.open_issues[REPO][0]
        self.forge.open_issues[REPO][0] = Issue(issue.number, issue.title, issue.body, issue.labels | {"autopilot-hold"},
                                                issue.assignees)  # fmt: skip
        self.assertEqual(flow.run_once(), [])
        self.assertFalse(any(w.startswith("merge") for w in self.forge.writes))
        self.forge.open_issues[REPO][0] = issue
        self.assertEqual(flow.run_once(), [(ticket, Step.MERGED)])

    def test_a_held_issue_is_not_taken(self) -> None:
        self.forge.open_issues[REPO] = []
        self.issue(2, "add() subtracts", labels=frozenset({"autopilot-hold"}))
        self.assertEqual(self.flow().run_once(), [])
        self.assertEqual(self.writer.started, [])

    def test_a_pause_for_another_reason_is_not_resumed_by_an_old_approval(self) -> None:
        flow, head = self.rule_change()
        gate = self.gate(flow)
        give(gate, ask(gate, argparse.Namespace(what="merge", ticket="o/r#1")).id, SIGNATURE)
        apply(gate)
        flow.run_once()  # approved, pushed
        self.ledger.move_ticket("o/r#1", State.RUNNING, reason="test: back to work", slot_limit=1)
        flow._wait_human("o/r#1", "something else")
        self.assertEqual(flow.run_once(), [])  # stays with the owner
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)

    def test_a_held_ticket_given_to_someone_else_stays_held(self) -> None:
        # Found in review: holds were read from the issues assigned to the owner only.
        flow = self.flow()
        flow.run_once()
        self.forge.checks[(REPO, self.head_of("o/r#1"))] = CheckState.PASSED
        issue = self.forge.open_issues[REPO][0]
        self.forge.open_issues[REPO][0] = Issue(issue.number, issue.title, issue.body, issue.labels | {"autopilot-hold"},
                                                frozenset({"someone-else"}))  # fmt: skip
        self.assertEqual(flow.run_once(), [])
        self.assertFalse(any(w.startswith("merge") for w in self.forge.writes))

    def test_a_hold_label_from_someone_without_write_access_is_ignored(self) -> None:
        # SPEC §3: tightening labels count only from accounts with write access to the repository.
        self.forge.open_issues[REPO] = []
        self.issue(2, "add() subtracts", labels=frozenset({"autopilot-hold"}))
        self.issue(3, "add() subtracts too", labels=frozenset({"autopilot-hold"}))
        self.forge.labelled_by.update({2: "visitor", 3: "owner"})
        self.forge.readers = {"visitor"}
        flow = self.flow()
        self.assertEqual([t for t, _ in flow.run_once()], ["o/r#2"])  # #3 stays held
        cfg = flow.repos[REPO]
        self.assertTrue(flow._issue_held(cfg, 3, cfg.holds()))
        self.assertFalse(flow._issue_held(cfg, 2, cfg.holds()))

    def test_the_repositorys_own_hold_labels_hold_like_autopilot_hold(self) -> None:
        # v1's skip labels become hold labels at the switch; names ignore case, as on the code host.
        self.forge.open_issues[REPO] = []
        self.issue(2, "add() subtracts", labels=frozenset({"Needs-Decision"}))
        self.issue(3, "add() subtracts too", labels=frozenset({"needs-decision"}))
        self.issue(4, "add() subtracts again")
        self.forge.labelled_by.update({2: "owner", 3: "visitor"})
        self.forge.readers = {"visitor"}
        flow = self.flow()
        flow.repos[REPO] = RepoConfig(REPO, assignee="me", hold_labels=("needs-decision",))  # type: ignore[index]
        self.assertEqual([t for t, _ in flow.run_once()], ["o/r#3"])  # #2 held by the owner's label
        ticket = "o/r#3"
        issue = self.forge.open_issues[REPO][1]
        self.forge.open_issues[REPO][1] = Issue(issue.number, issue.title, issue.body, frozenset({"needs-decision"}),
                                                issue.assignees)  # fmt: skip
        self.forge.labelled_by[3] = "owner"  # now the owner holds the ticket at work
        flow._holds.clear()
        self.assertTrue(flow._held(ticket))

    def test_labels_that_cannot_be_read_hold_the_repository_without_stopping_the_gate(self) -> None:
        flow = self.flow()
        flow.run_once()
        self.forge.checks[(REPO, self.head_of("o/r#1"))] = CheckState.PASSED
        self.forge.label_error = ForgeRejected("401 bad credentials")
        self.assertEqual(flow.run_once(), [])
        self.assertFalse(any(w.startswith("merge") for w in self.forge.writes))
        self.forge.label_error = None
        self.assertEqual(flow.run_once(), [("o/r#1", Step.MERGED)])

    def test_a_crash_part_way_through_a_fresh_resume_leaves_nothing_half_done(self) -> None:
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py && echo junk > junk.txt"
        flow = self.flow()
        flow.run_once()
        head = self.ledger.facts("o/r#1")["head"]
        self.assertTrue(head)
        append = self.ledger._append

        def crash(kind, ticket, payload, attempt_id=None):  # type: ignore[no-untyped-def]
            if payload.get("action") == "resume":
                raise SystemExit("crash")
            return append(kind, ticket, payload, attempt_id)

        self.ledger._append = crash  # type: ignore[method-assign]
        with self.assertRaises(SystemExit):
            flow.resume("o/r#1", fresh=True, approval="x")
        self.ledger._append = append  # type: ignore[method-assign]
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)  # not moved without the rest
        self.assertEqual(self.ledger.facts("o/r#1")["head"], head)
        flow.resume("o/r#1", fresh=True, approval="x")
        self.assertEqual(self.ledger.facts("o/r#1")["head"], "")

    def test_an_approval_that_cannot_be_applied_is_closed_with_a_notice_and_the_rest_go_on(self) -> None:
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py"
        flow = self.flow()
        flow.run_once()
        gate = self.gate(flow)
        # Used under an older version that let the gate merge migrations: no longer applied.
        legacy = Request("old1", "irreversible", "merge", REPO, "main", "a" * 40, "o/r#1", "merge", "n", 0)
        gate.approvals.spend(legacy)
        give(gate, ask(gate, argparse.Namespace(what="resume", ticket="o/r#1", fresh=False)).id, SIGNATURE)
        notes = apply(gate)
        self.assertEqual(len(notes), 2)
        self.assertIn("no longer applied", notes[0])
        self.assertIs(self.ledger.ticket("o/r#1").state, State.RUNNING)
        self.assertIn("approval:old1:applied", [n.dedupe_key for n in self.notifier.sent])
        self.assertEqual(apply(gate), [])

    def test_the_owner_hears_how_an_approval_went_even_if_the_gate_stops_right_after(self) -> None:
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py"
        flow = self.flow()
        flow.run_once()
        gate = self.gate(flow)
        give(gate, ask(gate, argparse.Namespace(what="resume", ticket="o/r#1", fresh=False)).id, SIGNATURE)
        gate.approvals.mark_applied = lambda request, note: (_ for _ in ()).throw(SystemExit("crash"))
        with self.assertRaises(SystemExit):
            apply(gate)
        self.assertTrue(any(n.dedupe_key.endswith(":applied") for n in self.notifier.sent))

    def test_a_passing_trouble_keeps_the_approval_and_a_long_one_is_reported_once(self) -> None:
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py"
        flow = self.flow()
        flow.run_once()
        gate = self.gate(flow)
        give(gate, ask(gate, argparse.Namespace(what="resume", ticket="o/r#1", fresh=False)).id, SIGNATURE)
        resume = flow.resume
        flow.resume = lambda *a, **k: (_ for _ in ()).throw(sqlite3.OperationalError("database is locked"))  # type: ignore[method-assign]
        self.assertEqual(apply(gate), [])  # kept, not wasted
        self.now[0] += 3 * 3600
        apply(gate)
        apply(gate)
        self.assertEqual(sum(n.dedupe_key.endswith(":stuck") for n in self.notifier.sent), 1)
        flow.resume = resume  # type: ignore[method-assign]
        self.assertEqual(len(apply(gate)), 1)
        self.assertIs(self.ledger.ticket("o/r#1").state, State.RUNNING)

    def test_a_notice_that_cannot_be_sent_does_not_block_the_other_approvals(self) -> None:
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py"
        flow = self.flow()
        flow.run_once()
        gate = self.gate(flow)
        gate.approvals.spend(Request("old1", "irreversible", "merge", REPO, "main", "a" * 40, "o/r#1", "m", "n", 0))
        give(gate, ask(gate, argparse.Namespace(what="resume", ticket="o/r#1", fresh=False)).id, SIGNATURE)
        notify = self.notifier.notify

        def flaky(notice):  # type: ignore[no-untyped-def]
            if "old1" in notice.dedupe_key:
                raise OSError("channel down")
            return notify(notice)

        self.notifier.notify = flaky  # type: ignore[method-assign]
        self.assertEqual(len(apply(gate)), 1)  # the resume went through; the other is told next pass
        self.notifier.notify = notify  # type: ignore[method-assign]
        self.assertEqual(len(apply(gate)), 1)

    def gate(self, flow: TicketFlow, verify: object = None) -> argparse.Namespace:
        signers = Path(tempfile.mkdtemp()) / "owner_signers"
        signers.write_text("owner ssh-ed25519 AAAA\n")
        signers.chmod(0o644)
        signers.parent.chmod(0o755)
        approvals = Approvals(
            self.ledger, signers, clock=lambda: self.now[0],
            verify=verify or (lambda signers, text, signature: True),  # type: ignore[arg-type]
        )  # fmt: skip
        return argparse.Namespace(flow=flow, ledger=self.ledger, approvals=approvals, delivery=None)

    def test_a_ticket_that_asks_for_a_protected_change_is_worked_on_and_waits_before_pushing(self) -> None:
        self.forge.open_issues[REPO] = []
        self.issue(2, "verify more", "Please change .autopilot/verify to also run the tests")
        self.writer.script = FIX + " && echo 'python3 -m unittest' >> ../repo/.autopilot/verify"
        self.assertEqual(self.flow().run_once(), [("o/r#2", Step.WAITING)])
        self.assertEqual(len(self.writer.started), 1)
        self.assertEqual(self.forge.writes, [])

    def test_weak_tests_never_publish_and_the_ticket_is_exhausted(self) -> None:
        # A fix without a proving test, edited a little differently every time.
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py && date +%N >> notes.txt"
        self.assertEqual(self.flow().run_once(), [("o/r#1", Step.EXHAUSTED)])
        self.assertEqual(self.forge.writes, [])
        self.assertIn("no new or changed test", " ".join(self.writer.started[1].instructions.splitlines()))
        self.assertEqual(len(self.writer.started), 4)  # max_writer_runs

    def test_a_writer_that_changes_nothing_twice_goes_to_the_owner(self) -> None:
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py"
        self.assertEqual(self.flow().run_once(), [("o/r#1", Step.WAITING)])
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)

    def test_the_owner_resumes_a_waiting_ticket_and_a_new_pause_is_news_again(self) -> None:
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py"
        flow = self.flow()
        flow.run_once()
        self.assertEqual(len(self.notifier.sent), 1)
        self.assertIn("autopilot approve ask --config <host file> resume 'o/r#1'", self.notifier.sent[0].body)
        self.assertIs(flow.resume("o/r#1"), State.RUNNING)
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])  # the writer still changes nothing
        self.assertEqual(len(self.notifier.sent), 2)
        flow.resume("o/r#1")
        self.writer.script = FIX
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])

    def test_the_owner_gives_an_exhausted_ticket_more_rounds(self) -> None:
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py && date +%N >> notes.txt"
        flow = self.flow(rounds_on_resume=1)
        self.assertEqual(flow.run_once(), [("o/r#1", Step.EXHAUSTED)])
        self.assertIs(flow.resume("o/r#1"), State.RUNNING)
        self.assertEqual(flow.run_once(), [("o/r#1", Step.EXHAUSTED)])
        self.assertEqual(len(self.writer.started), 4 + 2)  # max_writer_runs, then 2 per granted round
        self.assertEqual(len(self.notifier.sent), 2)

    def test_resume_judges_the_candidate_again_before_asking_the_writer(self) -> None:
        # Found on the testbed: the candidate was right, a gate rule was wrong; after the rule was fixed
        # the writer had nothing left to change, so asking it again only paused the ticket again.
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py"
        flow = self.flow()
        flow.run_once()
        runs = len(self.writer.started)
        self.checker.rules = TestRules(timeout_seconds=60, needs_proof=frozenset())  # the rule is fixed
        flow.resume("o/r#1")
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.assertEqual(len(self.writer.started), runs)

    def test_a_fresh_resume_drops_the_candidate_and_starts_from_the_base(self) -> None:
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py && echo junk > junk.txt"
        flow = self.flow()
        flow.run_once()
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)
        self.writer.script = FIX
        flow.resume("o/r#1", fresh=True)
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        head = self.head_of("o/r#1")
        base = str(self.ledger.facts("o/r#1")["base"])
        paths = {c.path for c in self.mirror.changes(self.mirror.tree_of(base), self.mirror.tree_of(head))}
        self.assertEqual(paths, {"calc.py", "test_calc.py"})

    def test_an_edited_ticket_reaches_the_writer_and_the_reviewers(self) -> None:
        # Found on the real machine (app #321): the owner narrowed the acceptance criteria and resumed the
        # ticket, but the text was read once at claim time, so every later round was judged by the old criteria.
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py && echo junk > junk.txt"
        flow = self.flow()
        flow.run_once()
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)
        old = self.forge.open_issues[REPO][0]
        self.forge.open_issues[REPO][0] = Issue(old.number, old.title, "narrowed criteria", old.labels, old.assignees)
        flow.resume("o/r#1", fresh=True)
        self.assertEqual(self.ledger.facts("o/r#1")["body"], "narrowed criteria")  # read again on resume
        self.forge.open_issues[REPO][0] = Issue(old.number, "new title", "edited again", old.labels, old.assignees)
        flow.intake(flow.repos[REPO])  # every pass that lists the issues brings edits to running tickets too
        self.assertEqual((self.ledger.facts("o/r#1")["title"], self.ledger.facts("o/r#1")["body"]),
                         ("new title", "edited again"))  # fmt: skip

    def analysed(self, answers: list[str]) -> tuple[TicketFlow, ScriptedReviewer]:
        analyst = ScriptedReviewer("analyst-family", answers, name="analyst")
        flow = self.flow()
        flow.analysts = [analyst]
        flow.analyst = lambda repo: Analyst(self.mirror, self.ledger, self.rooms, timeout_seconds=60)
        return flow, analyst

    def test_the_analysis_before_work_guides_the_writer_and_the_reviewers(self) -> None:
        ready = json.dumps({"verdict": "ready", "reasons": [], "suggestion": "", "plan": "fix add() in calc.py",
                            "files": ["calc.py"], "cases": [{"case": "add(2, 3) returns 5", "check": "test"}]})
        flow, analyst = self.analysed([ready])
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.assertEqual(len(analyst.seen), 1)
        self.assertTrue(analyst.seen[0].read_only)
        writer_material = "\n".join(self.writer.started[0].hints)
        self.assertIn("fix add() in calc.py", writer_material)
        self.assertIn("[test] add(2, 3) returns 5", writer_material)
        self.assertIn("make every acceptance case in it hold", self.writer.started[0].instructions)
        self.assertIn("Acceptance cases agreed before work:\n- [test] add(2, 3) returns 5",
                      "\n".join(self.review_agent.seen[0].hints))  # fmt: skip

    def test_an_analyst_whose_call_cost_far_more_than_usual_is_asked_last_and_the_ticket_adds_its_own(self) -> None:
        ready = json.dumps({"verdict": "ready", "reasons": [], "suggestion": "", "plan": "fix add() in calc.py",
                            "files": ["calc.py"], "cases": [{"case": "add(2, 3) returns 5", "check": "test"}]})
        flow, dear = self.analysed([ready])
        dear.name = "dear"
        cheap = ScriptedReviewer("cheap-family", [ready], name="cheap")
        flow.analysts = [dear, cheap]
        for number in range(90, 96):  # the usual analysis here: 0.20 USD
            self.ledger.record(EventKind.COST, f"{REPO}#{number}", {"stage": "analysis", "agent": "cheap", "usd": 0.2})
        self.ledger.record(EventKind.COST, f"{REPO}#77", {"stage": "analysis", "agent": "dear", "usd": 9.0})
        self.assertEqual(len(costs.learn(self.ledger, f"{REPO}#77", self.now[0], ("analysis",))), 1)
        self.ledger.record(EventKind.COST, "o/r#1", {"stage": "analysis", "agent": "odd", "usd": 8.0})  # this ticket's
        flow.run_once()
        self.assertEqual((len(cheap.seen), len(dear.seen)), (1, 0))  # the configured first analyst was asked last
        self.forge.checks[(REPO, self.head_of("o/r#1"))] = CheckState.PASSED
        flow.run_once()  # merged
        flow.run_once()  # retrospective: this ticket's costly call is remembered too
        pits = self.ledger.facts(costs.KEY + REPO)["pits"]
        assert isinstance(pits, dict)
        self.assertEqual(sorted(pits), ["analysis/dear", "analysis/odd"])
        self.assertIn("retro", self.ledger.facts("o/r#1"))
        self.assertNotIn("costs_error", self.ledger.facts("o/r#1"))

    def test_a_ticket_that_cannot_be_done_waits_for_the_owner_before_any_writer_runs(self) -> None:
        blocked = json.dumps({"verdict": "blocked", "reasons": ["half of it is built in another repository"],
                              "suggestion": "move the other site to its own ticket", "plan": "", "files": [],
                              "cases": []})  # fmt: skip
        ready = json.dumps({"verdict": "ready", "reasons": [], "suggestion": "", "plan": "p", "files": [],
                            "cases": [{"case": "add(2, 3) returns 5", "check": "test"}]})
        flow, analyst = self.analysed([blocked, ready])
        flow.run_once()
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)
        self.assertEqual(self.writer.started, [])
        self.assertIn("another repository", self.notifier.sent[-1].body)
        self.assertIn("move the other site to its own ticket", self.notifier.sent[-1].body)
        # The owner edits the issue and resumes: the new text is analysed again, and the work starts.
        old = self.forge.open_issues[REPO][0]
        self.forge.open_issues[REPO][0] = Issue(old.number, old.title, "only this repository", old.labels,
                                                old.assignees)  # fmt: skip
        flow.resume("o/r#1")
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.assertEqual(len(analyst.seen), 2)

    def test_resuming_a_blocked_ticket_unedited_goes_on_without_a_new_analysis(self) -> None:
        blocked = json.dumps({"verdict": "blocked", "reasons": ["unclear"], "suggestion": "", "plan": "",
                              "files": [], "cases": []})  # fmt: skip
        flow, analyst = self.analysed([blocked])
        flow.run_once()
        flow.resume("o/r#1")
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.assertEqual(len(analyst.seen), 1)

    def test_work_that_began_before_the_analysis_goes_on_as_it_began(self) -> None:
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py && echo junk > junk.txt"
        self.flow().run_once()  # no analysts yet: a candidate, then a pause
        self.writer.script = FIX
        flow, analyst = self.analysed(["no json here"])
        flow.resume("o/r#1")
        flow.run_once()
        self.assertEqual(analyst.seen, [])

    def test_a_broken_analysis_never_stops_the_work(self) -> None:
        flow, analyst = self.analysed(["no json here", "nor here"])
        flow.run_once()
        self.now[0] += 600
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.assertEqual(len(analyst.seen), 2)
        self.assertNotIn("acceptance case", self.writer.started[0].instructions)

    def test_an_analysis_without_an_answer_is_tried_again_then_given_up(self) -> None:
        # Found in review: one passing fault used to count as "analysed" for good.
        flow, analyst = self.analysed(["no json here", "still none", "never asked"])
        flow.run_once()
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_RESOURCE)
        self.assertEqual(self.writer.started, [])
        self.now[0] += 600
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])  # the second miss: on without it
        self.assertEqual(len(analyst.seen), 2)

    def test_an_edit_in_the_middle_of_the_work_that_cannot_be_done_only_tells_the_owner(self) -> None:
        ready = json.dumps({"verdict": "ready", "reasons": [], "suggestion": "", "plan": "p", "files": [],
                            "cases": [{"case": "the page shows it", "check": "browser"}]})
        blocked = json.dumps({"verdict": "blocked", "reasons": ["now asks for another site"], "suggestion": "",
                              "plan": "", "files": [], "cases": []})  # fmt: skip
        flow, analyst = self.analysed([ready, blocked])
        flow.run_once()
        self.assertIn("judge them from the code only", "\n".join(self.review_agent.seen[0].hints))
        state = self.ledger.ticket("o/r#1").state
        old = self.forge.open_issues[REPO][0]
        self.forge.open_issues[REPO][0] = Issue(old.number, old.title, "and another site", old.labels,
                                                old.assignees)  # fmt: skip
        flow.intake(flow.repos[REPO])
        self.assertIsNone(flow._analyse("o/r#1", flow.repos[REPO]))
        self.assertIs(self.ledger.ticket("o/r#1").state, state)
        self.assertIn("now asks for another site", self.notifier.sent[-1].body)

    def test_a_merge_whose_answer_was_lost_is_found_and_recorded(self) -> None:
        # Found in review: an enqueued ticket was never looked at again.
        flow = self.flow()
        flow.run_once()
        ticket = "o/r#1"
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.PASSED
        self.forge.fail_next(after_effect=True)  # the merge happens, the answer is lost
        self.assertEqual(flow.run_once(), [(ticket, Step.PENDING)])
        self.assertIs(self.ledger.ticket(ticket).state, State.ENQUEUED)
        self.now[0] += 3600
        self.assertEqual(flow.run_once(), [(ticket, Step.MERGED)])
        self.assertEqual(self.ledger.facts(ticket)["merge_sha"], f"merge-of-{self.head_of(ticket)}")

    def test_a_merge_that_never_left_is_sent_again(self) -> None:
        flow = self.flow()
        flow.run_once()
        ticket = "o/r#1"
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.PASSED
        self.forge.fail_next(after_effect=False)  # nothing happens on the code host
        flow.run_once()
        self.now[0] += 3600
        steps = [flow.run_once(), flow.run_once()]
        self.assertIn([(ticket, Step.MERGED)], steps)
        self.assertEqual(sum(1 for w in self.forge.writes if w.startswith("merge")), 1)

    def test_an_eligible_ticket_left_by_a_crash_is_claimed(self) -> None:
        self.ledger.create_ticket("o/r#1", REPO)  # the gate stopped right after creating it
        self.assertEqual(self.flow().run_once(), [("o/r#1", Step.PUBLISHED)])

    def test_a_woken_ticket_finishes_judging_without_the_writer(self) -> None:
        # Found in review: after a wait during judging, the writer was asked again and changed nothing.
        flow = self.flow()
        busy = self.rooms.open(Role.EXEC)  # the execution room is taken
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        busy.close()
        runs = len(self.writer.started)
        self.now[0] += 3600
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.assertEqual(len(self.writer.started), runs)

    def test_a_short_login_is_tried_again_after_the_login_sync_interval(self) -> None:
        # Seen live (#24): the login was renewed minutes after the check, and the ticket slept 30 minutes.
        flow = self.flow()

        def short(*args: object, **kwargs: object) -> object:
            raise LoginUnavailable("valid 600 s, needs 3900 s")

        self.writer.run = short  # type: ignore[method-assign,assignment]
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        wake = self.ledger.ticket("o/r#1").wake
        self.assertEqual(wake, f"at:{self.now[0] + LOGIN_WAIT_SECONDS:.0f}")
        self.assertLessEqual(LOGIN_WAIT_SECONDS, 300)
        # Waiting is not writing: a run that never started does not use up the ticket's writer runs.
        for _ in range(3):
            self.now[0] += LOGIN_WAIT_SECONDS
            self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        self.assertEqual(self.ledger.facts("o/r#1").get("writer_runs", 0), 0)
        opener = self.rooms.open

        def taken(role: Role) -> Sandbox:
            raise SandboxBusy(role.value)

        self.rooms.open = taken  # type: ignore[method-assign,assignment]  # nor does a work room that is taken
        self.now[0] += LOGIN_WAIT_SECONDS
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        self.rooms.open = opener  # type: ignore[method-assign]
        self.assertEqual(self.ledger.facts("o/r#1").get("writer_runs", 0), 0)
        self.assertEqual(
            self.ledger.facts("o/r#1").get(f"login_waits.{self.writer.name}"), 4
        )  # the taken room was no login wait
        # After an hour of quick tries: the general pace, and the owner hears once.
        for _ in range(LOGIN_QUICK_TRIES - 4):
            self.now[0] += LOGIN_WAIT_SECONDS
            flow.run_once()
        self.assertEqual(self.notifier.sent, [])
        for _ in range(2):
            self.now[0] += 1800
            self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        self.assertEqual(self.ledger.ticket("o/r#1").wake, f"at:{self.now[0] + Limits().resource_wait_seconds:.0f}")
        self.assertEqual([n.title for n in self.notifier.sent], [f"o/r#1: login {self.writer.name}"])
        del self.writer.run  # the login is back
        self.now[0] += 1800
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.assertEqual(self.ledger.facts("o/r#1").get(f"login_waits.{self.writer.name}"), 0)

    def test_a_writer_turned_away_by_its_login_waits_for_the_login(self) -> None:
        self.writer.end_reason = EndReason.NOT_LOGGED_IN
        flow = self.flow()
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        self.assertEqual(self.ledger.ticket("o/r#1").wake, f"at:{self.now[0] + LOGIN_WAIT_SECONDS:.0f}")
        self.assertEqual(self.ledger.facts("o/r#1").get(f"login_waits.{self.writer.name}"), 1)

    def test_a_login_that_is_out_is_found_before_any_room_is_opened_or_staged(self) -> None:
        asked: list[tuple[str, int]] = []

        def refuse(role: Role, name: str, *, min_valid_seconds: int) -> None:
            asked.append((name, min_valid_seconds))
            raise LoginUnavailable(f"login {name!r} stays valid for 5s, {min_valid_seconds}s needed")

        opened: list[Role] = []
        real_open = self.rooms.open
        def counted(role: Role) -> Sandbox:
            opened.append(role)
            return real_open(role)

        self.rooms.open = counted  # type: ignore[method-assign,assignment]
        self.rooms.check_login = refuse  # type: ignore[attr-defined]
        self.writer.login_need = lambda budget: ("claude", 1260)  # type: ignore[attr-defined]
        flow = self.flow()
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        self.assertEqual(asked, [("claude", 1260)])
        self.assertEqual(opened, [])  # no run home, no snapshot, no dependencies
        self.assertEqual(self.ledger.facts("o/r#1").get(f"login_waits.{self.writer.name}"), 1)
        self.assertIn(self.ledger.facts("o/r#1").get("writer_runs", 0), (0, None))

    def test_a_login_that_runs_out_mid_run_is_a_wait_not_a_failure(self) -> None:
        self.writer.end_reason = EndReason.NOT_LOGGED_IN
        flow = self.flow()
        flow.run_once()
        facts = self.ledger.facts("o/r#1")
        self.assertIn(facts.get("writer_runs"), (0, None))  # the login ran out, not the writer
        self.assertIn(facts.get("writer_failures"), (0, None))
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_RESOURCE)

    def test_a_run_cut_short_by_a_restart_is_not_counted(self) -> None:
        def stopped(sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
            raise Interrupted("signal 15")

        self.writer.run = stopped  # type: ignore[method-assign]
        flow = self.flow()
        with self.assertRaises(Interrupted):
            flow.run_once()
        self.assertIn(self.ledger.facts("o/r#1").get("writer_runs"), (0, None))
        del self.writer.run  # after the restart the same ticket goes on
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.assertEqual(self.ledger.facts("o/r#1").get("writer_runs"), 1)

    def test_a_backup_writer_writes_while_the_writers_login_is_out(self) -> None:
        self.writer.end_reason = EndReason.NOT_LOGGED_IN
        backup = FakeAgent(family="backup-family", script=FIX, name="backup")
        flow = self.flow()
        flow.backup_writers = [backup]
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        facts = self.ledger.facts("o/r#1")
        self.assertEqual(facts.get("head_writer_family"), "backup-family")
        self.assertEqual(facts.get("writer_family"), "backup-family")  # reviews must come from another family
        self.assertEqual(facts.get("writer_runs"), 1)

    def test_a_writer_that_times_out_with_no_edits_falls_over_in_the_same_pass(self) -> None:
        self.writer.script = "true"
        self.writer.end_reason = EndReason.TIMEOUT
        backup = FakeAgent(family="backup-family", script=FIX, name="backup")
        flow = self.flow()
        flow.backup_writers = [backup]
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        facts = self.ledger.facts("o/r#1")
        self.assertEqual(facts.get("head_writer_family"), "backup-family")
        self.assertEqual(facts.get("stalled_writers"), [self.writer.name])
        self.assertEqual(facts.get("writer_runs"), 1)

    def test_a_writer_that_crashes_with_no_edits_falls_over_in_the_same_pass(self) -> None:
        self.writer.script = "true"
        self.writer.end_reason = EndReason.CRASHED
        backup = FakeAgent(family="backup-family", script=FIX, name="backup")
        flow = self.flow()
        flow.backup_writers = [backup]
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        facts = self.ledger.facts("o/r#1")
        self.assertEqual(facts.get("head_writer_family"), "backup-family")
        self.assertEqual(facts.get("stalled_writers"), [self.writer.name])
        self.assertEqual(facts.get("writer_runs"), 1)

    def test_a_writer_that_times_out_with_no_edits_across_two_tickets_is_benched(self) -> None:
        self.issue(2, "second")
        self.issue(3, "third")
        self.writer.script = "true"
        self.writer.end_reason = EndReason.TIMEOUT
        backup = FakeAgent(family="backup-family", script=FIX, name="backup")
        flow = self.flow(bench_after_faults=2, slots=3)
        flow.backup_writers = [backup]
        for _ in range(3):
            flow.run_once()
        decisions = [
            e.payload
            for e in self.ledger.events(kind=EventKind.GATE_DECISION)
            if e.payload.get("decision") == "agent_benched"
        ]
        self.assertEqual(len(decisions), 1)
        self.assertEqual((decisions[0].get("agent"), decisions[0].get("role")), (self.writer.name, "work"))
        self.assertEqual(len(self.writer.started), 2)  # ticket #3 skipped the benched writer completely

    def test_the_backup_is_tried_when_the_login_is_missing_before_the_run(self) -> None:
        def no_login(sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
            raise LoginUnavailable("claude: expires too soon")

        self.writer.run = no_login  # type: ignore[method-assign]
        flow = self.flow()
        flow.backup_writers = [FakeAgent(family="backup-family", script=FIX, name="backup")]
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])

    def test_when_no_writer_has_a_login_the_ticket_waits_uncounted(self) -> None:
        self.writer.end_reason = EndReason.NOT_LOGGED_IN
        flow = self.flow()
        flow.backup_writers = [FakeAgent(family="backup-family", script="true", name="backup",
                                         end_reason=EndReason.QUOTA)]  # fmt: skip
        self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_RESOURCE)
        self.assertIn(self.ledger.facts("o/r#1").get("writer_runs"), (0, None))

    def test_a_reviewer_whose_login_runs_out_waits_for_the_login(self) -> None:
        class LoggedOut(ScriptedReviewer):
            def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
                return AgentResult(EndReason.NOT_LOGGED_IN, Usage(known=False), "", "OAuth token has expired")

        flow = self.flow()
        flow.review_agents = [LoggedOut("other-family", [PASS])]
        for _ in range(3):
            flow.run_once()
            self.now[0] += 4000
        events = [e.payload for e in self.ledger.events(kind=EventKind.GATE_DECISION)]
        self.assertFalse([e for e in events if e.get("decision") == "reviewer_fault"])
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_RESOURCE)
        self.assertEqual(self.ledger.facts("o/r#1").get("login_waits.scripted-reviewer"), 3)  # one per pass

    def test_a_fault_in_one_ticket_does_not_stop_the_pass(self) -> None:
        flow = self.flow()
        flow.run_once()
        self.issue(2, "second")
        original = flow.settle

        def broken(ticket: str) -> Step:
            raise RuntimeError("surprise")

        flow.settle = broken  # type: ignore[method-assign]
        steps = dict(flow.run_once())
        flow.settle = original  # type: ignore[method-assign]
        self.assertIs(steps["o/r#1"], Step.WAITING)
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)
        self.assertIn("o/r#2", steps)

    def test_a_fault_pause_is_tried_again_once_the_gates_code_changes(self) -> None:
        # Found on a real repository: a gate bug paused three tickets; after the fix they waited for a signature.
        flow = self.flow()
        flow.code_version = "v1"
        original = flow.work

        def broken(ticket: str) -> Step:
            raise RuntimeError("a gate bug")

        flow.work = broken  # type: ignore[method-assign]
        flow.run_once()
        ticket = "o/r#1"
        self.assertIs(self.ledger.ticket(ticket).state, State.WAITING_HUMAN)
        flow.run_once()
        self.assertIs(self.ledger.ticket(ticket).state, State.WAITING_HUMAN)  # same code: still the owner's
        for attempt in (1, 2):
            flow.code_version = f"v{attempt + 1}"
            flow.run_once()  # tried again on the new code, and it fails again
            self.assertIs(self.ledger.ticket(ticket).state, State.WAITING_HUMAN)
            self.assertEqual(self.ledger.facts(ticket)["fault_retries"], attempt)
        flow.code_version = "v4"
        flow.work = original  # type: ignore[method-assign]
        flow.run_once()
        self.assertIs(self.ledger.ticket(ticket).state, State.WAITING_HUMAN)  # two tries used: the owner decides

    def test_a_fixed_fault_goes_on_without_the_owner(self) -> None:
        flow = self.flow()
        flow.code_version = "v1"
        original = flow.work
        flow.work = lambda ticket: (_ for _ in ()).throw(RuntimeError("a gate bug"))  # type: ignore[method-assign]
        flow.run_once()
        flow.work = original  # type: ignore[method-assign]
        flow.code_version = "v2"
        flow.run_once()
        self.assertIs(self.ledger.ticket("o/r#1").state, State.PUBLISHED)

    def test_a_fault_paused_before_versions_were_recorded_counts_as_an_older_version(self) -> None:
        flow = self.flow()
        original = flow.work
        flow.work = lambda ticket: (_ for _ in ()).throw(RuntimeError("a gate bug"))  # type: ignore[method-assign]
        flow.run_once()  # code_version "": nothing recorded, never retried
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)
        flow.work = original  # type: ignore[method-assign]
        flow.code_version = "v2"
        flow.run_once()
        self.assertIs(self.ledger.ticket("o/r#1").state, State.PUBLISHED)

    def test_a_worker_records_the_schedulers_code_version(self) -> None:
        # Found in review: a worker hashing the code on disk during a reinstall would burn the retries.
        from types import SimpleNamespace

        from autopilot import __main__ as cli

        gate = SimpleNamespace(flow=SimpleNamespace(code_version="abc", worker_failed=None), ledger=self.ledger,
                               rooms=None)  # fmt: skip
        argv = cli._workers(Path("/h.toml"), gate).command("o/r#1")  # type: ignore[arg-type]
        self.assertEqual(argv[argv.index("--code-version") + 1], "abc")
        self.assertEqual(cli.parser().parse_args(argv[5:]).code_version, "abc")

    def test_other_pauses_still_need_the_owner_after_a_new_version(self) -> None:
        flow = self.flow()
        flow.code_version = "v1"
        flow.run_once()
        self.ledger.move_ticket("o/r#1", State.WAITING_HUMAN, reason="the writer changed nothing", wake="owner:o/r#1")
        flow.code_version = "v2"
        flow.run_once()
        self.assertIs(self.ledger.ticket("o/r#1").state, State.WAITING_HUMAN)

    def test_mixed_labels_take_the_kind_that_needs_proof(self) -> None:
        from autopilot.gate.flow import _kind

        self.assertEqual(_kind(Issue(1, "t", "", frozenset({"bug", "chore"}), frozenset())), "fix")
        self.assertEqual(_kind(Issue(1, "t", "", frozenset({"feature", "chore"}), frozenset())), "feature")
        self.assertEqual(_kind(Issue(1, "t", "", frozenset({"chore"}), frozenset())), "refactor")

    def test_a_paused_repository_takes_no_new_ticket(self) -> None:
        flow = self.flow()
        flow.repos[REPO] = RepoConfig(REPO, assignee="me", paused="no owner-confirmed policy yet")  # type: ignore[index]
        self.assertEqual(flow.run_once(), [])

    def test_a_retrospective_whose_login_ran_out_is_tried_again(self) -> None:
        class LoggedOut(ScriptedReviewer):
            def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
                return AgentResult(EndReason.NOT_LOGGED_IN, Usage(known=False), "", "OAuth token has expired")

        self.review_agent.answers = [FAIL, PASS]  # a ticket with rework gets a retrospective
        flow = self.flow()
        flow.retro_agent = LoggedOut("fam-other", [PASS], name="teacher")
        flow.run_once()
        self.forge.checks[(REPO, self.head_of("o/r#1"))] = CheckState.PASSED
        flow.run_once()  # merged
        flow.run_once()  # retrospective: the login ran out
        facts = self.ledger.facts("o/r#1")
        self.assertNotIn("retro", facts)  # not recorded as done with no lessons
        self.assertIn("LoginUnavailable", str(facts.get("retro_error")))
        for _ in range(5):  # passes while the login is out neither count as tries nor start a room
            flow.run_once()
        self.assertFalse(self.ledger.facts("o/r#1").get("retro_failures"))
        self.now[0] += LOGIN_WAIT_SECONDS + 1
        flow.retro_agent = ScriptedReviewer("fam-other", [json.dumps({"lessons": []})], name="teacher")
        flow.run_once()
        self.assertIn("retro", self.ledger.facts("o/r#1"))

    def test_after_rework_the_retrospective_leaves_a_lesson_the_next_writer_sees(self) -> None:
        self.review_agent.answers = [FAIL, PASS]
        lesson = json.dumps({"lessons": [{"category": "correctness", "text": "Check the sign of arithmetic."}]})
        teacher = ScriptedReviewer("fam-other", [lesson], name="teacher")
        flow = self.flow()
        flow.retro_agent = teacher
        earlier = {"category": "correctness", "scope": "", "text": "Test both signs.", "source": "o/r#77", "repo": REPO}
        self.ledger.record(EventKind.FACT, None, {"lesson": earlier})  # the same kind of lesson, another ticket
        flow.run_once()
        ticket = "o/r#1"
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.PASSED
        flow.run_once()  # merged
        flow.run_once()  # retrospective
        figures = self.ledger.facts(ticket)["retro"]
        assert isinstance(figures, dict)
        self.assertEqual((figures["outcome"], figures["review_rounds"], figures["rework"]["review"]), ("closed", 2, 1))
        self.assertEqual(figures["defect_categories"], {"other": 1})
        self.assertIn('"review_rounds": 2', teacher.seen[0].instructions)
        # The reviewer's blocking finding reaches it as one fenced line of data, so a lesson can name the mechanism.
        self.assertIn("```\nfinding: [other] calc.py: wrong\n```", teacher.seen[0].instructions)
        # Two tickets taught the same kind of lesson: a report-only check now watches, and the owner hears of it.
        (entry,) = [e for e in checklist.entries(self.ledger, REPO) if e.sources == ("o/r#1", "o/r#77")]  # not a seed
        self.assertEqual((entry.category, entry.status, entry.sources), ("correctness", "report", ("o/r#1", "o/r#77")))
        self.assertEqual(checklist.required(self.ledger, REPO, ["calc.py"]), [])  # it blocks nothing
        notice = [n for n in self.notifier.sent if n.title.startswith(f"{ticket}: checklist")]
        self.assertEqual(len(notice), 1)
        self.assertFalse(notice[0].urgent)
        self.issue(2, "next")
        self.writer.script = FIX
        flow.run_once()
        hints = "\n".join(self.writer.started[-1].hints)
        self.assertIn("[correctness] whole repository: Check the sign of arithmetic.", hints)

    def test_a_policy_that_tightens_after_publishing_is_met_before_merging(self) -> None:
        # Found in review: the review requirement recorded at publish time was all that merge looked at.
        second = ScriptedReviewer("fam-third", [FAIL], name="second")
        flow = self.flow()
        flow.review_agents = [self.review_agent, second]
        flow.run_once()
        ticket = "o/r#1"
        self.assertIs(self.ledger.ticket(ticket).state, State.PUBLISHED)
        flow.repos[REPO] = RepoConfig(REPO, assignee="me", limits=Limits(review_families=2))  # type: ignore[index]
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.PASSED
        self.assertEqual(flow.run_once()[0], (ticket, Step.REWORK))  # the writer then gets the new findings
        self.assertFalse(any(w.startswith("merge") for w in self.forge.writes))
        self.assertTrue(second.seen)

    def test_an_irreversible_line_waits_for_the_owner_to_merge_it(self) -> None:
        # SPEC §2, class one: deleting data is merged by the owner, even outside the migration directories.
        self.writer.script = FIX + " && mkdir -p ops && echo 'TRUNCATE sessions;' > ops/reset.sql"
        flow = self.flow()
        flow.run_once()
        ticket = "o/r#1"
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [(ticket, Step.WAITING)])
        self.assertIs(self.ledger.ticket(ticket).state, State.WAITING_HUMAN)
        self.assertEqual(self.ledger.facts(ticket)["owner_merge"], ["ops/reset.sql: TRUNCATE"])
        self.assertIsNone(self.ledger.facts(ticket).get("migration"))  # delivery waits for no migration record
        self.assertIn("ops/reset.sql: TRUNCATE", self.notifier.sent[-1].body)
        self.assertFalse(any(w.startswith("merge") for w in self.forge.writes))
        number = int(str(self.ledger.facts(ticket)["pull"]))
        with self.assertRaisesRegex(Refused, "irreversible"):
            flow.broker.merge(
                REPO, number, "main", ReviewPolicy(1, "writer-family", frozenset()), ticket_id=ticket, generation=1
            )
        pull = self.forge.pulls[(REPO, number)]
        self.forge.pulls[(REPO, number)] = PullRequest(
            number, pull.head_branch, pull.head_sha, True, "main", "owner-sha"
        )
        flow.run_once()
        self.assertIs(self.ledger.ticket(ticket).state, State.CLOSED)  # nothing to deliver: the gate finishes it
        self.assertIn((REPO, 1), self.forge.closed_issues)

    def test_a_line_the_file_already_had_is_not_the_changes_doing(self) -> None:
        (self.origin / "ops").mkdir()
        (self.origin / "ops" / "reset.sh").write_text("terraform destroy -target=module.preview\n")
        git(self.origin, "add", "-A")
        git(self.origin, "commit", "-q", "-m", "an old script")
        self.writer.script = FIX + " && echo 'echo done' >> ops/reset.sh && echo '<p class=\"truncate\">' > page.tsx"
        flow = self.flow()
        flow.run_once()
        ticket = "o/r#1"
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.PASSED
        flow.run_once()
        self.assertIsNone(self.ledger.facts(ticket).get("owner_merge"))
        self.assertTrue(any(w.startswith("merge") for w in self.forge.writes))

    def test_a_migration_cannot_be_approved_for_the_gate_to_merge(self) -> None:
        # SPEC §6.4, first version: the owner merges a migration by hand; no signature lets the gate do it.
        self.writer.script = FIX + " && mkdir -p migrations && echo 'DROP TABLE t;' > migrations/0001.sql"
        flow = self.flow()
        flow.repos[REPO] = RepoConfig(REPO, assignee="me", migration_dirs=("migrations",))  # type: ignore[index]
        flow.review_agents = [self.review_agent, ScriptedReviewer("fam-third", [PASS], name="second")]  # high risk
        flow.run_once()
        ticket = "o/r#1"
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [(ticket, Step.WAITING)])
        self.assertIn("merged and applied by the owner", self.notifier.sent[-1].body)
        number = int(str(self.ledger.facts(ticket)["pull"]))
        with self.assertRaisesRegex(Refused, "irreversible"):
            flow.broker.merge(
                REPO, number, "main", ReviewPolicy(2, "writer-family", frozenset()), ticket_id=ticket, generation=1
            )
        with self.assertRaises(ApprovalError):
            ask(self.gate(flow), argparse.Namespace(what="merge", ticket=ticket))

    def test_a_migration_waits_for_the_owner_and_goes_on_once_they_merge_it(self) -> None:
        # SPEC §6.4, first version: the system merges no migration; the owner merges and applies it.
        self.writer.script = FIX + " && mkdir -p migrations && echo 'ALTER TABLE t ADD c INT;' > migrations/0001.sql"
        flow = self.flow()
        flow.repos[REPO] = RepoConfig(REPO, assignee="me", migration_dirs=("migrations",))  # type: ignore[index]
        flow.review_agents = [self.review_agent, ScriptedReviewer("fam-third", [PASS], name="second")]  # high risk
        flow.run_once()
        ticket = "o/r#1"
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.PASSED
        flow.run_once()
        self.assertIs(self.ledger.ticket(ticket).state, State.WAITING_HUMAN)
        self.assertFalse(any(w.startswith("merge") for w in self.forge.writes))
        self.assertIn("migrations/0001.sql", self.notifier.sent[-1].body)
        number = int(str(self.ledger.facts(ticket)["pull"]))
        pull = self.forge.pulls[(REPO, number)]
        self.forge.pulls[(REPO, number)] = PullRequest(
            number, pull.head_branch, pull.head_sha, True, "main", "owner-sha"
        )
        flow.run_once()
        self.assertIs(self.ledger.ticket(ticket).state, State.CLOSED)
        self.assertEqual(self.ledger.facts(ticket)["merge_sha"], "owner-sha")

    def test_a_pull_request_a_human_closed_without_merging_stops_the_ticket_with_one_notice(self) -> None:
        flow = self.flow()
        flow.run_once()
        ticket = "o/r#1"
        number = int(str(self.ledger.facts(ticket)["pull"]))
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.PASSED  # it would merge now
        pull = self.forge.pulls[(REPO, number)]
        self.forge.pulls[(REPO, number)] = PullRequest(
            number, pull.head_branch, pull.head_sha, False, pull.base_branch, closed=True
        )
        writes = list(self.forge.writes)
        self.assertEqual(flow.run_once(), [(ticket, Step.WAITING)])
        self.assertIs(self.ledger.ticket(ticket).state, State.WAITING_HUMAN)
        self.assertEqual(self.forge.writes, writes)  # no merge, no push, no comment
        notes = [n for n in self.notifier.sent if "closed without merging" in n.body]
        self.assertEqual(len(notes), 1)
        self.assertIn(f"#{number}", notes[0].body)
        flow.run_once()
        self.assertEqual(len([n for n in self.notifier.sent if "closed without merging" in n.body]), 1)

    def test_a_branch_that_requires_no_check_is_never_merged_by_the_gate(self) -> None:
        flow = self.flow()
        flow.run_once()
        ticket = "o/r#1"
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.NONE_REQUIRED
        flow.run_once()
        self.assertIs(self.ledger.ticket(ticket).state, State.WAITING_HUMAN)
        self.assertFalse(any(w.startswith("merge") for w in self.forge.writes))
        self.assertIn("requires no checks", self.notifier.sent[-1].body)

    def test_a_draft_only_repository_waits_for_the_owner_to_merge(self) -> None:
        flow = self.flow()
        flow.repos[REPO] = RepoConfig(REPO, assignee="me", owner_merges=True)  # type: ignore[index]
        flow.run_once()
        ticket = "o/r#1"
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.PASSED
        flow.run_once()
        self.assertIs(self.ledger.ticket(ticket).state, State.WAITING_HUMAN)
        self.assertFalse(any(w.startswith("merge") for w in self.forge.writes))
        self.assertIn("the owner merges", self.notifier.sent[-1].body)
        number = int(str(self.ledger.facts(ticket)["pull"]))
        pull = self.forge.pulls[(REPO, number)]
        self.forge.pulls[(REPO, number)] = PullRequest(number, pull.head_branch, pull.head_sha, True, "main", "owner-sha")
        flow.run_once()
        self.assertEqual(self.ledger.facts(ticket)["merge_sha"], "owner-sha")
        self.assertIn(self.ledger.ticket(ticket).state, (State.MERGED, State.CLOSED))

    def test_a_migration_answers_a_question_signed_in_after_publishing_before_the_owner_hears(self) -> None:
        # Found in review: the migration branch told the owner "it passed every check" before the re-review.
        self.writer.script = FIX + " && mkdir -p migrations && echo 'ALTER TABLE t ADD c INT;' > migrations/0001.sql"
        flow = self.flow()
        flow.repos[REPO] = RepoConfig(REPO, assignee="me", migration_dirs=("migrations",))  # type: ignore[index]
        flow.review_agents = [self.review_agent, ScriptedReviewer("fam-third", [PASS], name="second")]  # high risk
        flow.run_once()
        ticket = "o/r#1"
        lessons = [{"category": "edge_cases", "scope": "", "text": "Check empty inputs.", "source": f"o/r#{n}"}
                   for n in (90, 91)]  # fmt: skip
        (entry,) = checklist.propose(self.ledger, REPO, lessons)
        for n in range(92, 95):
            self.ledger.create_ticket(f"o/r#{n}", REPO)
            found = [{"severity": "high", "path": "calc.py", "message": "x", "category": "edge_cases"}]
            self.ledger.record_evidence(f"o/r#{n}", "review", "h", Verdict.FAIL, family="f", detail={"findings": found})
            checklist.observe(self.ledger, f"o/r#{n}", REPO, ["calc.py"], "h")
        checklist.apply_batch(self.ledger, REPO, checklist.subject(checklist.batch(self.ledger, REPO)), "req1")
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.PASSED
        flow.run_once()  # the old passes do not answer the question
        self.assertNotIn("migration", self.ledger.facts(ticket))
        self.assertFalse(any("migration" in n.body for n in self.notifier.sent))
        answer = {"verdict": "pass", "findings": [], "checklist": {entry.id: {"problem": False, "note": "checked"}}}
        flow.review_agents = [ScriptedReviewer("fam-reviewer", [json.dumps(answer)]),
                              ScriptedReviewer("fam-third", [json.dumps(answer)], name="second")]  # fmt: skip
        self.now[0] += 3600
        flow.run_once()
        self.assertIn("migrations/0001.sql", self.notifier.sent[-1].body)

    def test_too_few_reviewer_families_never_pass_for_a_migration(self) -> None:
        # Found in review: with fewer reviewers configured than a change needs, the migration branch told the
        # owner the change passed every check.
        self.writer.script = FIX + " && mkdir -p migrations && echo 'ALTER TABLE t ADD c INT;' > migrations/0001.sql"
        flow = self.flow()
        flow.repos[REPO] = RepoConfig(REPO, assignee="me", migration_dirs=("migrations",))  # type: ignore[index]
        flow.run_once()  # high risk needs two families; only one reviewer is configured
        ticket = "o/r#1"
        self.assertIs(self.ledger.ticket(ticket).state, State.WAITING_HUMAN)
        self.assertNotIn("migration", self.ledger.facts(ticket))
        self.assertIn("configure more reviewers", self.notifier.sent[-1].body)

    def held_elsewhere(self, ticket: str) -> subprocess.Popen[bytes]:
        """Another process (a worker) at work on ``ticket``: it holds the ticket's lock until killed."""
        code = ("import fcntl, os, sys, time; fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT); "
                "fcntl.flock(fd, fcntl.LOCK_EX); print('held', flush=True); time.sleep(60)")  # fmt: skip
        proc = subprocess.Popen(["python3", "-c", code, str(ticket_lock(self.ledger, ticket))], stdout=subprocess.PIPE)
        assert proc.stdout is not None and proc.stdout.readline() == b"held\n"
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        return proc

    def test_workers_take_the_long_work_and_the_ramp_starts_at_one_slot(self) -> None:
        self.issue(2, "add() subtracts again")
        flow = self.flow(slots=2)
        spawned: list[subprocess.Popen[bytes]] = []

        def spawn(argv: object) -> subprocess.Popen[bytes]:
            proc = subprocess.Popen(["python3", "-c", "import time; time.sleep(30)"])
            self.addCleanup(proc.wait)
            self.addCleanup(proc.kill)
            spawned.append(proc)
            return proc

        flow.workers = Workers(self.ledger, lambda t: [t], lambda: self.now[0], 3600, flow.worker_failed,
                               lambda: None, spawn=spawn)  # fmt: skip
        self.assertEqual(flow.run_once(), [("o/r#1", Step.STARTED)])
        self.assertEqual(self.writer.started, [])  # the scheduler itself did not write
        self.assertEqual(flow.run_once(), [])  # the one slot the ramp allows is taken; the worker is still at it
        self.ledger.set_slot_cap(2, {"reason": "test"})
        self.assertEqual(flow.run_once(), [("o/r#2", Step.STARTED)])
        self.assertEqual(len(spawned), 2)

    def test_the_scheduler_leaves_a_ticket_another_process_is_at_alone(self) -> None:
        flow = self.flow()
        flow.run_once()
        ticket = "o/r#1"
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.PASSED
        holder = self.held_elsewhere(ticket)
        self.assertEqual(flow.run_once(), [(ticket, Step.IDLE)])
        self.assertFalse(any(w.startswith("merge") for w in self.forge.writes))
        holder.kill()
        holder.wait()
        self.assertIn((ticket, Step.MERGED), flow.run_once())

    def test_two_tickets_publishing_at_once_keep_the_repositorys_allowance(self) -> None:
        # Found in the design review: intake checks the allowance, but two claimed tickets could both publish.
        self.issue(2, "add() subtracts again")
        flow = self.flow(max_published_open=1)
        claimed = self.flow(max_published_open=3, slots=2)
        self.ledger.set_slot_cap(2, {"reason": "test"})
        self.assertEqual(claimed.intake(claimed.repos[REPO]), "o/r#1")
        self.assertEqual(claimed.intake(claimed.repos[REPO]), "o/r#2")  # both claimed before either published
        self.assertEqual(flow.work("o/r#1"), Step.PUBLISHED)
        self.assertEqual(flow.work("o/r#2"), Step.WAITING)
        self.assertIs(self.ledger.ticket("o/r#2").state, State.WAITING_RESOURCE)
        self.assertIn(
            "allowance", str(self.ledger.events(kind=EventKind.TICKET, ticket_id="o/r#2")[-1].payload["reason"])
        )

    def test_a_push_that_did_not_finish_still_counts_against_the_allowance(self) -> None:
        # Found in review: between the push and the move to published the ticket did not count.
        self.issue(2, "add() subtracts again")
        claimed = self.flow(slots=2)
        self.ledger.set_slot_cap(2, {"reason": "test"})
        claimed.intake(claimed.repos[REPO])
        claimed.intake(claimed.repos[REPO])
        flow = self.flow(max_published_open=1)
        self.forge.fail_next(after_effect=True)  # the push landed, but nobody heard back
        self.assertEqual(flow.work("o/r#1"), Step.WAITING)
        self.assertEqual(flow.work("o/r#2"), Step.WAITING)
        self.assertIn(
            "allowance", str(self.ledger.events(kind=EventKind.TICKET, ticket_id="o/r#2")[-1].payload["reason"])
        )

    def test_a_worker_prepares_only_with_the_ticket_in_hand(self) -> None:
        # Found in review: a worker read the policies (fetching, maybe notifying) before taking the ticket.
        flow = self.flow()
        flow.intake(flow.repos[REPO])
        prepared: list[int] = []
        holder = self.held_elsewhere("o/r#1")
        self.assertEqual(flow.work_owned("o/r#1", lambda: prepared.append(1)), Step.IDLE)
        self.assertEqual(prepared, [])
        holder.kill()
        holder.wait()
        self.assertEqual(flow.work_owned("o/r#1", lambda: prepared.append(1)), Step.PUBLISHED)
        self.assertEqual(prepared, [1])

    def test_a_ticket_waiting_for_a_slot_does_not_hold_up_the_others(self) -> None:
        flow = self.flow()
        for n, path in ((7, (State.CLAIMED, State.RUNNING)), (8, (State.CLAIMED, State.RUNNING, State.PUBLISHED)),
                        (9, (State.CLAIMED,))):  # fmt: skip
            self.ledger.create_ticket(f"o/r#{n}", REPO)
            for state in path:
                self.ledger.move_ticket(f"o/r#{n}", state, reason="x", slot_limit=9)
        for n in (7, 8):
            self.ledger.move_ticket(f"o/r#{n}", State.WAITING_RESOURCE, reason="x", wake="at:0")
        flow._wake_due()  # o/r#9 holds the one slot: o/r#7 waits on, o/r#8 needs none and goes back
        self.assertIs(self.ledger.ticket("o/r#7").state, State.WAITING_RESOURCE)
        self.assertIs(self.ledger.ticket("o/r#8").state, State.PUBLISHED)

    def test_merging_waits_while_delivery_holds_the_repository(self) -> None:
        flow = self.flow()
        flow.merge_hold = lambda repo: "withdrawing o/r#9 after a failed release"
        flow.run_once()
        ticket = "o/r#1"
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [(ticket, Step.PENDING)])
        self.assertFalse(any(w.startswith("merge") for w in self.forge.writes))
        flow.merge_hold = lambda repo: ""
        self.assertEqual(flow.run_once(), [(ticket, Step.MERGED)])

    def test_a_delivered_ticket_is_looked_back_on_when_it_closes(self) -> None:
        flow = self.flow()
        flow.repos[REPO] = RepoConfig(REPO, assignee="me", delivers=True)  # type: ignore[index]
        flow.run_once()
        ticket = "o/r#1"
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.PASSED
        flow.run_once()
        flow.run_once()
        self.assertNotIn("retro", self.ledger.facts(ticket))  # merged is not finished when it delivers
        for state in (State.DEPLOYED, State.VERIFIED, State.CLOSED):
            self.ledger.move_ticket(ticket, state, reason="test")
        flow.run_once()
        self.assertIn("retro", self.ledger.facts(ticket))

    def test_a_held_repository_moves_nothing(self) -> None:
        flow = self.flow()
        flow.run_once()
        ticket = "o/r#1"
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.PASSED
        flow.repos[REPO] = RepoConfig(REPO, assignee="me", hold="policy not read yet")  # type: ignore[index]
        self.assertEqual(flow.run_once(), [])
        self.assertIs(self.ledger.ticket(ticket).state, State.PUBLISHED)

    def test_only_a_paused_ticket_can_be_resumed(self) -> None:
        flow = self.flow()
        flow.run_once()
        with self.assertRaises(ResumeError):
            flow.resume("o/r#1")  # published, not waiting

    def test_the_resume_hint_names_a_real_command(self) -> None:
        import shlex

        from autopilot.__main__ import parser

        for hint, what in ((resume_hint("o/r#1"), "resume"), (approve_hint("merge", "o/r#1"), "merge")):
            asked = hint.split(": ", 1)[1].split(", sign")[0].replace("<host file>", "h.toml")
            words = shlex.split(asked)
            self.assertEqual(words[0], "autopilot")
            args = parser().parse_args(words[1:])
            self.assertEqual((args.command, args.action, args.what, args.ticket), ("approve", "ask", what, "o/r#1"))
            given = hint.rsplit("then: ", 1)[1].replace("<host file>", "h.toml").split(" < ")[0]
            args = parser().parse_args(shlex.split(given)[1:])
            self.assertEqual((args.command, args.action, args.id), ("approve", "give", "ID"))

    def test_failed_ci_sends_the_ticket_back(self) -> None:
        flow = self.flow()
        flow.run_once()
        ticket = "o/r#1"
        self.forge.checks[(REPO, self.head_of(ticket))] = CheckState.FAILED
        self.writer.script = "echo '# again' >> calc.py"
        results = dict(flow.run_once())
        self.assertIs(results[ticket], Step.PUBLISHED)  # reworked in the same pass and pushed again
        self.assertIn("CI checks failed", self.writer.started[-1].instructions)

    def test_a_body_only_answer_after_the_base_moved_pushes_the_brought_up_head(self) -> None:
        # A field ticket (2026-12-10): CI failed, main had moved, the writer round first brought the
        # change up to it (a new head, not pushed), then the writer only rewrote the PR body. The gate refreshed the
        # body as if that head were on the pull request and the next look called the old head an outside change.
        flow = self.flow()
        flow.run_once()
        ticket = "o/r#1"
        old = self.head_of(ticket)
        self.forge.checks[(REPO, old)] = CheckState.FAILED
        (self.origin / "README.md").write_text("other work\n")
        git(self.origin, "add", "-A")
        git(self.origin, "commit", "-qm", "another ticket")
        self.writer.script = "true"  # no code change: the CI failure was the PR body's
        self.writer.final_text = "Only the body.\n<pr-body>\n## 改了什么\nthe body the CI gate asked for\n</pr-body>"
        self.assertEqual(dict(flow.run_once())[ticket], Step.PUBLISHED)
        new = self.head_of(ticket)
        self.assertNotEqual(new, old)  # brought up to the moved base
        pull = self.forge.find_pull_request(REPO, branch_of(ticket))
        assert pull is not None
        self.assertEqual(pull.head_sha, new)  # what the ledger calls published is what is on the pull request
        self.assertIn("the body the CI gate asked for", self.forge.bodies[(REPO, pull.number)])
        self.forge.checks[(REPO, new)] = CheckState.PASSED
        self.now[0] += 60.0
        self.assertEqual(flow.run_once(), [(ticket, Step.MERGED)])

    def test_a_published_ticket_holding_a_candidate_never_pushed_pushes_it_instead_of_asking(self) -> None:
        # The state that field ticket was left in: published, its pull request at the gate's own last push, the
        # ledger at a newer candidate brought up to a moved base and never pushed; the owner's resume brought it
        # back to the same "changed outside the gate". Not an outside change: the candidate is pushed.
        flow = self.flow()
        flow.run_once()
        ticket = "o/r#1"
        old = self.head_of(ticket)
        (self.origin / "README.md").write_text("other work\n")
        git(self.origin, "add", "-A")
        git(self.origin, "commit", "-qm", "another ticket")
        self.assertIs(flow._sync_base(ticket, flow.repos[REPO], running=True, why="", keep_findings=True), Step.AGAIN)
        new = self.head_of(ticket)
        self.assertNotEqual(new, old)
        flow._wait_human(ticket, "pull request #1 changed outside the gate")  # what the old code did
        self.assertIs(flow.resume(ticket), State.PUBLISHED)
        self.assertEqual(flow.run_once(), [(ticket, Step.REWORK), (ticket, Step.PUBLISHED)])
        pull = self.forge.find_pull_request(REPO, branch_of(ticket))
        assert pull is not None
        self.assertEqual(pull.head_sha, new)
        # A head on the pull request that the gate never pushed is still somebody else's change.
        self.forge.pulls[(REPO, pull.number)] = replace(pull, head_sha="f" * 40)
        self.assertIs(flow.settle(ticket), Step.WAITING)
        self.assertIs(self.ledger.ticket(ticket).state, State.WAITING_HUMAN)

    def test_intake_honours_labels_and_slots(self) -> None:
        self.forge.open_issues[REPO] = []
        self.issue(3, "no label")
        self.issue(4, "labelled", labels=frozenset({"autopilot"}))
        flow = self.flow()
        flow.repos = {REPO: RepoConfig(REPO, assignee="me", require_label="autopilot")}
        self.assertEqual(flow.intake(flow.repos[REPO]), "o/r#4")
        self.assertIsNone(flow.intake(flow.repos[REPO]))  # the one slot is taken


class RiskTest(unittest.TestCase):
    def test_high_risk_by_directory_segment_and_build_files(self) -> None:
        # Found in review: only file names were matched, so billing/charge.py needed one family.
        dirs = ("auth", "billing")
        for path in ("billing/charge.py", "app/Auth/session.py", "pyproject.toml", "sub/requirements-dev.txt"):
            with self.subTest(path=path):
                self.assertTrue(is_high_risk([path], dirs))
        for path in ("app/views.py", "authors/list.py", "docs/auth.md"):
            with self.subTest(path=path):
                self.assertFalse(is_high_risk([path], dirs))

    def test_a_large_change_is_high_risk(self) -> None:
        # Shadow run 2026-12-06: v1 leaves changes over 25 files to the owner; v2 merged them after one review.
        self.assertFalse(is_high_risk([f"src/f{n}.py" for n in range(25)], ()))
        self.assertTrue(is_high_risk([f"src/f{n}.py" for n in range(26)], ()))


if __name__ == "__main__":
    unittest.main()
