"""Per-repo checks.required, trusted bot CHANGES_REQUESTED reviews, thread resolution, and PR templates."""

from __future__ import annotations

import dataclasses
import tempfile
import unittest
from pathlib import Path

from autopilot.gate.analysis import parse_tier
from autopilot.gate.doctor import Doctor, RepoSpec
from autopilot.gate.flow import Step, TicketFlow, parse_pr_body
from autopilot.gate.testcheck import TestChecker, TestRules
from autopilot.kernel.config import ConfigError, Layer, LayerInput
from autopilot.kernel.interfaces import (
    AgentResult,
    BranchProtection,
    Budget,
    CheckState,
    FailedCheck,
    ForgeRejected,
    ReviewNote,
    Sandbox,
    TaskPackage,
)
from autopilot.kernel.ledger import EventKind, Ledger
from autopilot.kernel.options import BUILTIN
from autopilot.kernel.states import State
from autopilot.plugins.fakes import FakeNotifier
from autopilot.plugins.forge_github import GitHubForge, Response
from tests import test_flow
from tests.test_owner_comments import FlowFixture

FIX = test_flow.FIX
REPO = test_flow.REPO
git = test_flow.git

TICKET = f"{REPO}#1"


class RequiredChecksTest(unittest.TestCase):
    def test_extra_required_checks_wait_for_workflow_run_and_satisfy_doctor(self) -> None:
        head = "a" * 40
        runs = [{"id": 1, "name": "typecheck", "status": "completed", "conclusion": "success", "app": {"id": 1}}]

        def transport(method: str, url: str, headers: object, data: bytes | None) -> Response:
            del method, headers, data
            if url.endswith("/protection/required_status_checks"):
                return Response(404, {"message": "Not Found"}, {})
            if url.endswith("/rules/branches/main"):
                return Response(200, [], {})
            if "/check-runs" in url:
                return Response(200, {"check_runs": runs}, {})
            if "/status" in url:
                return Response(200, {"statuses": []}, {})
            raise AssertionError(url)

        with tempfile.TemporaryDirectory() as tmp:
            token = Path(tmp) / "tok"
            token.write_text("tok", encoding="utf-8")
            forge = GitHubForge(
                token_file=token,
                mirrors=lambda r: Path(tmp),
                transport=transport,
                extra_required_checks={REPO: ("typecheck", "ai-review")},
            )
            # Only typecheck completed; ai-review has not registered yet -> PENDING (never premature PASS).
            self.assertIs(forge.check_state(REPO, head, "main"), CheckState.PENDING)
            runs.append(
                {"id": 2, "name": "ai-review", "status": "completed", "conclusion": "success", "app": {"id": 1}}
            )
            self.assertIs(forge.check_state(REPO, head, "main"), CheckState.PASSED)

            ledger = Ledger(Path(tmp) / "ledger.db")
            self.addCleanup(ledger.close)
            doc = Doctor(
                ledger,
                lambda: [RepoSpec(REPO, "main", required_checks=("typecheck", "ai-review"))],
                FakeNotifier(),
                protection=lambda r, b: BranchProtection((), 0, False, False),
                workflows=lambda r, b: {},
            )
            findings = doc.repo_findings(doc.repos()[0])
            assert findings is not None
            lines = "\n".join(f.line() for f in findings)
            self.assertIn("PASS  o/r: main requires status checks", lines)

    def test_parse_pr_body_sanitizes_closing_keywords(self) -> None:
        raw = "done\n<pr-body>\n## 改了什么\nFixes #42 and closes #99.\n</pr-body>\n"
        parsed = parse_pr_body(raw)
        self.assertIn("## 改了什么", parsed)
        self.assertNotIn("Fixes #42", parsed)
        self.assertIn("Refs #42", parsed)


class TriggerChecksTest(FlowFixture):
    """checks.trigger_comments: a PR-only required check nothing started (a repository's ai-review runs on a
    comment) is asked for once per head, through the broker, after every other required check passed."""

    def setUp(self) -> None:
        super().setUp()
        self.writer.script = FIX

    def published(self, **config: object) -> tuple[TicketFlow, str]:
        flow = self.flow(**config)
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        return flow, str(self.ledger.facts(TICKET)["head"])

    def pr_notes(self) -> list[str]:
        return list(self.forge.notes.get((REPO, 1), []))

    def test_the_comment_is_posted_once_per_head_when_only_pr_only_checks_never_started(self) -> None:
        flow, head = self.published(trigger_comments=("/review",))
        self.forge.unstarted[(REPO, head)] = ("ai-review",)
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        notes = self.pr_notes()
        self.assertEqual(len(notes), 1)
        self.assertEqual(notes[0].splitlines()[0], "/review")  # the workflow reads the first line only
        self.assertIn(head, notes[0])
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.assertEqual(len(self.pr_notes()), 1)  # never twice for one head

    def test_a_crash_after_sending_does_not_send_again(self) -> None:
        flow, head = self.published(trigger_comments=("/review",))
        self.forge.unstarted[(REPO, head)] = ("ai-review",)
        flow.run_once()
        self.ledger.record(EventKind.FACT, TICKET, {"checks_triggered": None})  # as if never recorded
        flow.run_once()
        self.assertEqual(len(self.pr_notes()), 1)  # the tag on the posted comment says it was sent

    def test_nothing_is_posted_while_other_checks_run_or_without_the_option(self) -> None:
        flow, head = self.published(trigger_comments=("/review",))
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.assertEqual(self.pr_notes(), [])  # typecheck still running: nothing to ask for yet
        self.forge.unstarted[(REPO, head)] = ("ai-review",)
        self.flow().run_once()  # the same published ticket, followed by a flow without the option
        self.assertEqual(self.pr_notes(), [])

    def test_a_refused_read_is_tried_again_and_never_breaks_the_pass(self) -> None:
        # Review 2026-12-11: a 401/403 on the read hit an unbound name in the refusal branch and broke settle.
        flow, head = self.published(trigger_comments=("/review",))

        def refused(repo: str, sha: str, base: str) -> tuple[str, ...]:
            raise ForgeRejected("GET check-runs: 403")

        self.forge.unstarted_pr_checks = refused  # type: ignore[method-assign, assignment]
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.assertNotEqual(self.ledger.facts(TICKET).get("checks_triggered"), head)  # asked again next pass
        self.assertEqual(self.pr_notes(), [])

    def test_the_option_is_off_by_default_and_only_the_host_sets_it(self) -> None:
        got = BUILTIN.resolve([LayerInput(Layer.HOST, "t", {})]).values
        self.assertEqual(got["checks.trigger_comments"], ())
        with self.assertRaises(ConfigError):
            BUILTIN.resolve([LayerInput(Layer.REPO, "policy", {"checks.trigger_comments": ["iamconfident"]})])


class BotReviewAndTemplateFlowTest(unittest.TestCase):
    def setUp(self) -> None:
        self.t = test_flow.FlowTest()
        self.t.setUp()
        self.addCleanup(self.t.doCleanups)

    def _add_pr_template(self) -> None:
        tpl = self.t.origin / ".github/pull_request_template.md"
        tpl.parent.mkdir(parents=True, exist_ok=True)
        tpl.write_text("## 改了什么\n\n## Quality pass\n- Q1：…\n", encoding="utf-8")
        git(self.t.origin, "add", ".github/pull_request_template.md")
        git(self.t.origin, "commit", "-q", "-m", "add pr template")

    def test_pr_template_and_pr_body_only_rework_with_bot_changes_requested(self) -> None:
        self._add_pr_template()
        self.t.writer.script = FIX
        self.t.writer.final_text = (
            "Implemented.\n<pr-body>\n## 改了什么\nFixes #1\n## Quality pass\n- Q1: checked — ok.\n</pr-body>"
        )
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        head = self.t.head_of(TICKET)
        self.assertIn("## Quality pass", self.t.forge.bodies[(REPO, 1)])
        self.assertIn("Refs #1", self.t.forge.bodies[(REPO, 1)])

        # While checks are pending, github-actions[bot] review waits for checks to complete.
        self.t.forge.checks[(REPO, head)] = CheckState.PENDING
        self.t.forge.reviews[(REPO, 1)] = [
            ReviewNote("review:10", "github-actions[bot]", "Update Quality pass Q1.", head, "")
        ]
        self.t.forge.blocking_reviews[(REPO, 1, head)] = [
            ReviewNote("review:10", "github-actions[bot]", "Update Quality pass Q1.", head, "")
        ]
        self.t.forge.unresolved_threads[(REPO, 1)] = [
            {"id": "T_HUMAN", "path": "calc.py", "line": 1, "author": "alice", "body": "Fix wording", "is_bot": False},
            {
                "id": "T_BOT",
                "path": "calc.py",
                "line": 2,
                "author": "github-actions[bot]",
                "body": "Bot note",
                "is_bot": True,
            },
        ]
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])

        # Checks complete with green conclusion, but CHANGES_REQUESTED triggers rework (never merges!).
        self.t.forge.checks[(REPO, head)] = CheckState.PASSED
        self.t.writer.script = "true"  # PR-body-only fix: no code diff!
        self.t.writer.final_text = (
            "Updated PR body.\n<pr-body>\n## 改了什么\nRefs #1\n## Quality pass\n- Q1: checked — revised.\n</pr-body>"
        )
        self.assertEqual(flow.run_once(), [(TICKET, Step.REWORK), (TICKET, Step.PUBLISHED)])
        self.assertIn("revised", self.t.forge.bodies[(REPO, 1)])
        # Human thread resolved before updating PR; bot thread kept for ai-review auto-resolve.
        self.assertEqual(self.t.forge.resolved_thread_ids, ["T_HUMAN", "T_BOT"])
        self.assertIs(self.t.ledger.ticket(TICKET).state, State.PUBLISHED)

        # Within settle window after PR body refresh -> PENDING.
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])

        # Past 30s settle but before bot posts APPROVED -> stays PENDING (never merges prematurely or faults).
        self.t.now[0] += 40.0
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])

        # Once bot approves (clears blocking_reviews) -> merges cleanly.
        self.t.forge.blocking_reviews.pop((REPO, 1, head), None)
        self.assertEqual(flow.run_once(), [(TICKET, Step.MERGED)])

    def test_a_bot_commented_review_when_checks_pass_does_not_rework(self) -> None:
        # 2026-12-11: an informational COMMENTED review from github-actions[bot] (e.g. "AI Review skipped via
        # iamconfident") when all required checks passed and no CHANGES_REQUESTED is active must not trigger rework.
        self.t.writer.script = FIX
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        head = self.t.head_of(TICKET)
        self.t.forge.checks[(REPO, head)] = CheckState.PASSED
        self.t.forge.reviews[(REPO, 1)] = [
            ReviewNote("review:99", "github-actions[bot]", "AI Review skipped via iamconfident.", head, "")
        ]
        self.assertEqual(flow.run_once(), [(TICKET, Step.MERGED)])

    def test_no_tests_repo_omits_add_test_instruction(self) -> None:
        self.t.writer.script = FIX
        self.t.checker = TestChecker(
            self.t.mirror, self.t.ledger, self.t.rooms, TestRules(required=False, python=False, projects=())
        )
        flow = self.t.flow()
        self.t.ledger.record(
            EventKind.FACT,
            TICKET,
            {"analysis": {"verdict": "ready", "plan": "Update calc", "files": ["calc.py"], "cases": []}},
        )
        flow.run_once()
        instructions = self.t.writer.started[0].instructions
        self.assertNotIn("add or extend a test", instructions)
        self.assertIn("do not add test files", instructions)

    def test_exhausted_on_pr_review_notes_preserves_rework_across_resume(self) -> None:
        self.t.writer.script = FIX
        flow = self.t.flow(max_writer_runs=1)
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        head = self.t.head_of(TICKET)
        self.t.forge.checks[(REPO, head)] = CheckState.PASSED
        self.t.forge.reviews[(REPO, 1)] = [
            ReviewNote("review:77", "alice", "Please add an edge-case guard.", head)
        ]
        # Rework from PR review notes transitions to RUNNING, then immediately exhausts max_writer_runs=1.
        self.assertEqual(flow.run_once(), [(TICKET, Step.REWORK), (TICKET, Step.EXHAUSTED)])
        self.assertIs(self.t.ledger.ticket(TICKET).state, State.EXHAUSTED)

        # Resuming must NOT clear the unaddressed PR-note feedback and bounce back to PUBLISHED ignoring review:77.
        self.t.writer.script = "echo '# addressed note' >> calc.py"
        flow.resume(TICKET, approval="signed-resume")
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.writer.started), 2)
        self.assertIn("Please add an edge-case guard.", "\n".join(self.t.writer.started[1].hints))
        self.assertNotEqual(self.t.head_of(TICKET), head)

    def test_pre_publish_rework_round_receives_draft_pr_body(self) -> None:
        self._add_pr_template()
        self.t.writer.script = FIX
        self.t.writer.final_text = (
            "Round 1.\n<pr-body>\n## 改了什么\nRefs #1\n## Quality pass\n- Q1: round-one-draft\n</pr-body>"
        )
        self.t.review_agent.answers = [test_flow.FAIL, test_flow.PASS]
        flow = self.t.flow()

        orig_run = self.t.writer.run
        calls = [0]

        def run_two(sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
            calls[0] += 1
            if calls[0] == 2:
                self.t.writer.script = "echo '# r2' >> calc.py"
                self.t.writer.final_text = (
                    "Round 2.\n<pr-body>\n## 改了什么\nRefs #1\n## Quality pass\n- Q1: round-two-final\n</pr-body>"
                )
            return orig_run(sandbox, task, budget)

        self.t.writer.run = run_two  # type: ignore[method-assign]
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.writer.started), 2)
        self.assertIn("round-one-draft", "\n".join(self.t.writer.started[1].hints))
        self.assertIn("git diff autopilot-base", self.t.writer.started[1].instructions)
        self.assertIn("round-two-final", self.t.forge.bodies[(REPO, 1)])

    def test_parse_tier_extracts_valid_complexity(self) -> None:
        self.assertEqual(parse_tier('{"tier": "simple", "why": "copy fix"}'), "simple")
        self.assertEqual(parse_tier('```json\n{"tier": "COMPLEX"}\n```'), "complex")
        self.assertIsNone(parse_tier('{"tier": "unknown"}'))

    def test_trigger_immediately_posts_on_publish_and_retriggers_on_pr_body_refresh(self) -> None:
        got = BUILTIN.resolve([LayerInput(Layer.HOST, "t", {})]).values
        self.assertIs(got["checks.trigger_immediately"], False)
        with self.assertRaises(ConfigError):
            BUILTIN.resolve([LayerInput(Layer.REPO, "policy", {"checks.trigger_immediately": True})])

        self._add_pr_template()
        self.t.writer.script = FIX
        self.t.writer.final_text = (
            "Implemented.\n<pr-body>\n## 改了什么\nRefs #1\n## Quality pass\n- Q1: draft\n</pr-body>"
        )
        # Make FakeForge report ai-review as unstarted on any fresh head while checks are pending.
        self.t.forge.unstarted_pr_checks = lambda repo, sha, base_branch: ("ai-review",)  # type: ignore[method-assign]
        flow = self.t.flow()
        flow.repos = {
            REPO: dataclasses.replace(
                flow.repos[REPO],
                trigger_comments=("/review",),
                trigger_immediately=True,
                pr_only_checks=("ai-review",),
            )
        }
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        head = self.t.head_of(TICKET)
        notes = list(self.t.forge.notes.get((REPO, 1), []))
        self.assertEqual(len(notes), 1)
        self.assertTrue(notes[0].startswith("/review\n"))
        self.assertIn(f"<!-- ap-trigger:0:{head} -->", notes[0])

        # Now ai-review completes green on check-run but requests a PR-body-only Q1 fix on the same head.
        self.t.forge.checks[(REPO, head)] = CheckState.PASSED
        self.t.forge.reviews[(REPO, 1)] = [
            ReviewNote("review:20", "github-actions[bot]", "Fix Q1 prefix in Quality pass.", head, "")
        ]
        self.t.forge.blocking_reviews[(REPO, 1, head)] = [
            ReviewNote("review:20", "github-actions[bot]", "Fix Q1 prefix in Quality pass.", head, "")
        ]
        self.t.writer.script = "true"  # no code change -> PR-body-only refresh on same head
        self.t.writer.final_text = (
            "Updated body.\n<pr-body>\n## 改了什么\nRefs #1\n## Quality pass\n- Q1: checked — ok.\n</pr-body>"
        )
        self.assertEqual(flow.run_once(), [(TICKET, Step.REWORK), (TICKET, Step.PUBLISHED)])
        notes = list(self.t.forge.notes.get((REPO, 1), []))
        self.assertEqual(len(notes), 2)
        self.assertIn(f"<!-- ap-trigger:0:{head}:body:1 -->", notes[1])

    def test_failed_pr_only_check_without_review_findings_retries_once_before_rework(self) -> None:
        self.t.writer.script = FIX
        flow = self.t.flow()
        flow.repos = {
            REPO: dataclasses.replace(
                flow.repos[REPO],
                trigger_comments=("/review",),
                pr_only_checks=("ai-review",),
            )
        }
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        head = self.t.head_of(TICKET)

        # ai-review check-run crashes internally (e.g. run-codex step failure) with zero review findings.
        self.t.forge.checks[(REPO, head)] = CheckState.FAILED
        self.t.forge.failures[(REPO, head)] = [FailedCheck("ai-review", "AI Review failed for PR #1.")]
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.assertEqual(len(self.t.writer.started), 1)  # no writer rework charged!
        notes = list(self.t.forge.notes.get((REPO, 1), []))
        self.assertEqual(len(notes), 1)
        self.assertIn(f"<!-- ap-trigger:0:{head}:retry:1 -->", notes[0])

        # Within 60s startup grace window before GitHub creates the new in_progress check-run -> stays PENDING.
        self.t.now[0] += 10.0
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.assertEqual(len(self.t.writer.started), 1)

        # New check-run appears as PENDING, then passes -> merges cleanly without ever waking the writer.
        self.t.forge.checks[(REPO, head)] = CheckState.PENDING
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.t.forge.checks[(REPO, head)] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [(TICKET, Step.MERGED)])
        self.assertEqual(len(self.t.writer.started), 1)

    def test_a_check_out_of_its_service_quota_waits_and_retries_and_never_wakes_the_writer(self) -> None:
        # 2026-12-17: the CI review ran out of its model quota (429); after the one retry the writer was sent back
        # to "fix" it, round after round. Nothing in the change can fix a quota: the check waits and is retried.
        self.t.writer.script = FIX
        flow = self.t.flow()
        flow.repos = {REPO: dataclasses.replace(flow.repos[REPO], trigger_comments=("/review",),
                                                pr_only_checks=("ai-review",))}  # fmt: skip
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        head = self.t.head_of(TICKET)
        quota = FailedCheck("ai-review", 'Run Codex review {"type":"error","message":"exceeded retry limit,'
                                         ' last status: 429 Too Many Requests"}\nAI Review failed for PR #1.')
        self.t.forge.checks[(REPO, head)] = CheckState.FAILED
        self.t.forge.failures[(REPO, head)] = [quota]
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])  # the usual one retry
        self.t.now[0] += 120.0
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])  # failed again, out of quota still: a wait
        self.assertEqual(len(self.t.writer.started), 1)
        self.assertEqual(len(self.t.forge.notes.get((REPO, 1), [])), 1)
        self.t.now[0] += 600.0
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])  # still within the wait: nothing is asked
        self.assertEqual(len(self.t.forge.notes.get((REPO, 1), [])), 1)
        self.t.now[0] += 600.0
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])  # the wait is over: asked again
        self.assertEqual(len(self.t.forge.notes.get((REPO, 1), [])), 2)
        self.assertEqual(len(self.t.writer.started), 1)
        self.t.forge.checks[(REPO, head)] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [(TICKET, Step.MERGED)])
        self.assertEqual(len(self.t.writer.started), 1)

    def test_transient_ci_runner_failure_reruns_once_while_compile_failure_reworks_immediately(self) -> None:
        self.t.writer.script = FIX
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        head = self.t.head_of(TICKET)

        # 1) Transient runner network glitch -> calls rerun_failed_checks once and waits.
        self.t.forge.checks[(REPO, head)] = CheckState.FAILED
        self.t.forge.failures[(REPO, head)] = [
            FailedCheck("typecheck", "ERR_PNPM_FETCH_429 ETIMEDOUT registry.npmjs.org")
        ]
        self.t.forge.rerun_count = 1
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.assertEqual(self.t.forge.reruns, [(REPO, head)])
        self.assertEqual(len(self.t.writer.started), 1)

        # If the rerun starts (PENDING) and then fails a second time -> stops retrying and reworks immediately.
        self.t.forge.checks[(REPO, head)] = CheckState.PENDING
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.t.forge.checks[(REPO, head)] = CheckState.FAILED
        self.t.writer.script = "echo '# fix2' >> calc.py"
        self.assertEqual(flow.run_once(), [(TICKET, Step.REWORK), (TICKET, Step.PUBLISHED)])
        head2 = self.t.head_of(TICKET)
        self.assertNotEqual(head2, head)

        # 2) Real TypeScript compile error on head2 -> zero rerun, immediate rework!
        self.t.forge.reruns.clear()
        self.t.forge.checks[(REPO, head2)] = CheckState.FAILED
        self.t.forge.failures[(REPO, head2)] = [
            FailedCheck(
                "typecheck", "src/app.ts(12,5): error TS2322: Type 'number' is not assignable to type 'string'."
            )
        ]
        self.t.writer.script = "echo '# fix3' >> calc.py"
        self.assertEqual(flow.run_once(), [(TICKET, Step.REWORK), (TICKET, Step.PUBLISHED)])
        self.assertEqual(self.t.forge.reruns, [])


if __name__ == "__main__":
    unittest.main()
