"""Per-repo checks.required, trusted bot CHANGES_REQUESTED reviews, thread resolution, and PR templates."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from autopilot.gate.analysis import parse_tier
from autopilot.gate.doctor import Doctor, RepoSpec
from autopilot.gate.flow import Step, parse_pr_body
from autopilot.gate.testcheck import TestChecker, TestRules
from autopilot.kernel.interfaces import BranchProtection, CheckState, ReviewNote
from autopilot.kernel.ledger import EventKind, Ledger
from autopilot.kernel.states import State
from autopilot.plugins.fakes import FakeNotifier
from autopilot.plugins.forge_github import GitHubForge, Response

from tests import test_flow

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

    def test_parse_tier_extracts_valid_complexity(self) -> None:
        self.assertEqual(parse_tier('{"tier": "simple", "why": "copy fix"}'), "simple")
        self.assertEqual(parse_tier('```json\n{"tier": "COMPLEX"}\n```'), "complex")
        self.assertIsNone(parse_tier('{"tier": "unknown"}'))


if __name__ == "__main__":
    unittest.main()
