"""The exit gates of the writer stage and of the review stage.

The writer's room runs the verify command (a type check) of every project whose dependencies it has, for the
projects the patch touches, before the three test runs: a failure the writer caused goes straight back to it, as a
writer failure, with no test room and no review round. A late rework round that raises a new high finding about code
the round did not change has it judged once by an independent adjudicator: upheld, it blocks; withdrawn, it is a
follow-up on the pull request."""

from __future__ import annotations

import io
import tarfile
import unittest
from collections.abc import Sequence
from typing import Any
from unittest import mock

from autopilot.gate import flow as flow_module
from autopilot.gate import testcheck
from autopilot.gate.flow import Step
from autopilot.gate.jsprojects import TestProject
from autopilot.gate.review import Delta, Finding, Prior, new_outside_round
from autopilot.gate.rooms import collect_patch, stage_workspace
from autopilot.gate.testcheck import TestChecker, TestRules
from autopilot.kernel.interfaces import CheckState, Role, Sandbox
from autopilot.kernel.ledger import EventKind
from autopilot.plugins.isolation_local import LocalIsolation
from tests.test_flow import FAIL, FIX, PASS, REPO
from tests.test_review_rounds import TICKET, Rounds, verdict

TIDY = FIX + " && echo '# tidy' >> calc.py"  # appended again on every run: each rework is a new head
VERIFY = "! grep -rn BAD src"  # fails, naming each place, when a file under src says BAD


def snapshot(files: dict[str, str]) -> bytes:
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        for path, text in sorted(files.items()):
            raw = text.encode()
            info = tarfile.TarInfo(path)
            info.size, info.mode = len(raw), 0o644
            archive.addfile(info, io.BytesIO(raw))
    return data.getvalue()


class WriterRoomVerifyTest(unittest.TestCase):
    """``TestChecker.writer_verify`` in a real (local) room."""

    def setUp(self) -> None:
        self.rooms = LocalIsolation()
        project = TestProject("web", "vitest", "node_modules/.bin/vitest", verify=VERIFY,
                              cache_inputs=("package.json", "package-lock.json"), install=("npm ci",))  # fmt: skip
        rules = TestRules(python=False, projects=(project,), timeout_seconds=60)
        self.checker = TestChecker(None, None, self.rooms, rules)  # type: ignore[arg-type]

    def room_with(self, base: dict[str, str], edit: str) -> tuple[Sandbox, str, bytes]:
        """A writer room on ``base`` after the writer ran ``edit``: the room, its baseline and the patch."""
        room = self.rooms.open(Role.WORK)
        self.addCleanup(room.close)
        baseline = stage_workspace(room, snapshot({"web/package.json": "{}\n", "docs/x.md": "x\n", **base}))
        done = room.run(["sh", "-c", f"cd repo && {edit}"], timeout_seconds=30)
        self.assertEqual(done.exit_code, 0, done.stderr)
        return room, baseline, collect_patch(room, baseline)

    def test_a_failing_verify_comes_back_with_the_end_of_its_output(self) -> None:
        room, baseline, patch = self.room_with({"web/src/a.ts": "ok\n"}, "echo 'BAD cast' > web/src/a.ts")
        said = self.checker.writer_verify(room, ["web"], patch, baseline)
        self.assertIn("src/a.ts:1:BAD cast", said)
        self.assertIn(VERIFY, said)
        self.assertIn("web", said)

    def test_a_credential_in_the_verify_output_never_leaves_the_room(self) -> None:
        # 2026-12-09 review: the output's tail went into the ledger and the next writer's prompt as it was.
        room, baseline, patch = self.room_with(
            {"web/src/a.ts": "ok\n"}, "echo 'BAD password=hunter2hunter2' > web/src/a.ts")
        said = self.checker.writer_verify(room, ["web"], patch, baseline)
        self.assertIn("src/a.ts:1:BAD", said)
        self.assertNotIn("hunter2", said)

    def test_a_passing_verify_says_nothing(self) -> None:
        room, baseline, patch = self.room_with({"web/src/a.ts": "ok\n"}, "echo 'fine' > web/src/a.ts")
        self.assertEqual(self.checker.writer_verify(room, ["web"], patch, baseline), "")

    def test_a_verify_that_fails_the_same_way_on_the_start_tree_is_not_the_writers(self) -> None:
        room, baseline, patch = self.room_with({"web/src/a.ts": "BAD old\n"}, "echo 'fine' > web/src/b.ts")
        self.assertEqual(self.checker.writer_verify(room, ["web"], patch, baseline), "")

    def test_a_new_error_on_a_start_tree_that_is_red_already_is_the_writers(self) -> None:
        room, baseline, patch = self.room_with({"web/src/a.ts": "BAD old\n"}, "echo 'BAD new' > web/src/b.ts")
        said = self.checker.writer_verify(room, ["web"], patch, baseline)
        self.assertIn("src/b.ts:1:BAD new", said)

    def test_the_files_of_the_end_to_end_suite_are_still_type_checked_in_the_writers_room(self) -> None:
        # The unit runs leave the suite's files to the acceptance run; its specs and fixtures still have to compile.
        self.checker.rules = TestRules(python=False, projects=self.checker.rules.projects, timeout_seconds=60,
                                       live_specs=("web/src/e2e/**/*.spec.ts",))  # fmt: skip
        for path in ("web/src/e2e/flow.spec.ts", "web/src/e2e/fixture.ts"):
            with self.subTest(path):
                edit = f"mkdir -p web/src/e2e && echo 'BAD cast' > {path}"
                room, baseline, patch = self.room_with({"web/src/a.ts": "ok\n"}, edit)
                said = self.checker.writer_verify(room, ["web"], patch, baseline)
                self.assertIn(f"{path.removeprefix('web/')}:1:BAD cast", said)

    def test_a_project_without_staged_dependencies_or_not_touched_is_not_checked(self) -> None:
        room, baseline, patch = self.room_with({"web/src/a.ts": "ok\n"}, "echo 'BAD cast' > web/src/a.ts")
        self.assertEqual(self.checker.writer_verify(room, [], patch, baseline), "")  # nothing staged
        room, baseline, patch = self.room_with({"web/src/a.ts": "BAD old\n"}, "echo more > docs/x.md")
        self.assertEqual(self.checker.writer_verify(room, ["web"], patch, baseline), "")  # web is not touched

    def test_a_patch_that_changes_the_dependency_files_is_left_to_the_test_runs(self) -> None:
        # The staged node_modules is the base's: a new dependency would fail the check for no fault of the writer.
        room, baseline, patch = self.room_with(
            {"web/src/a.ts": "ok\n"}, "echo 'BAD import' > web/src/a.ts && echo '{\"x\": 1}' > web/package.json")
        self.assertEqual(self.checker.writer_verify(room, ["web"], patch, baseline), "")

    def test_a_verify_that_runs_out_of_time_is_left_to_the_test_runs(self) -> None:
        room, baseline, patch = self.room_with({"web/src/a.ts": "ok\n"}, "echo 'BAD cast' > web/src/a.ts")
        slow = TestProject("web", "vitest", "v", verify="sleep 5; exit 1", cache_inputs=("package.json",),
                           install=("npm ci",))  # fmt: skip
        self.checker.rules = TestRules(python=False, projects=(slow,))
        with mock.patch.object(testcheck, "WRITER_VERIFY_SECONDS", 1):
            self.assertEqual(self.checker.writer_verify(room, ["web"], patch, baseline), "")


class WriterRoomFormatTest(unittest.TestCase):
    """``TestChecker.writer_format``: a project's formatter runs on the files the writer changed, in its room, so a
    formatter ``--check`` in the verify command never sends a round back to the writer (2026-12-20)."""

    def setUp(self) -> None:
        self.rooms = LocalIsolation()
        # A stand-in formatter: rewrites each file it is given to upper case, so its effect shows in the patch.
        project = TestProject("web", "none", "", verify="! grep -rln '[a-z]' src",
                              format='for f in "$@"; do [ -f "$f" ] && tr a-z A-Z < "$f" > "$f.t" && mv "$f.t" "$f"; done',
                              cache_inputs=("package.json",), install=("npm ci",))  # fmt: skip
        self.checker = TestChecker(None, None, self.rooms, TestRules(python=False, projects=(project,)))  # type: ignore[arg-type]

    def room_with(self, edit: str) -> tuple[Sandbox, str, bytes]:
        room = self.rooms.open(Role.WORK)
        self.addCleanup(room.close)
        baseline = stage_workspace(room, snapshot({"web/package.json": "{}\n", "web/src/a.ts": "OK\n",
                                                   "web/src/keep.ts": "untouched\n", "docs/x.md": "x\n"}))  # fmt: skip
        done = room.run(["sh", "-c", f"cd repo && {edit}"], timeout_seconds=30)
        self.assertEqual(done.exit_code, 0, done.stderr)
        return room, baseline, collect_patch(room, baseline)

    def test_the_formatter_runs_on_the_changed_files_only_and_the_patch_takes_its_output(self) -> None:
        room, baseline, patch = self.room_with("echo 'new code' > web/src/a.ts && echo more > docs/x.md")
        self.assertTrue(self.checker.writer_format(room, ["web"], patch))
        again = collect_patch(room, baseline).decode()
        self.assertIn("+NEW CODE", again)
        self.assertNotIn("UNTOUCHED", again)  # a file the writer did not change is not formatted

    def test_nothing_runs_without_staged_dependencies_a_format_command_or_a_touched_project(self) -> None:
        room, _, patch = self.room_with("echo 'new code' > web/src/a.ts")
        self.assertFalse(self.checker.writer_format(room, [], patch))
        room, _, patch = self.room_with("echo more > docs/x.md")
        self.assertFalse(self.checker.writer_format(room, ["web"], patch))
        self.checker.rules = TestRules(python=False, projects=(TestProject("web", "none", "", verify="true"),))
        room, _, patch = self.room_with("echo 'new code' > web/src/a.ts")
        self.assertFalse(self.checker.writer_format(room, ["web"], patch))

    def test_a_failing_formatter_changes_nothing_and_leaves_the_decision_to_verify(self) -> None:
        self.checker.rules = TestRules(python=False, projects=(
            TestProject("web", "none", "", verify="true", format="exit 3"),))  # fmt: skip
        room, baseline, patch = self.room_with("echo 'new code' > web/src/a.ts")
        self.assertTrue(self.checker.writer_format(room, ["web"], patch))
        self.assertEqual(collect_patch(room, baseline), patch)


class WriterExitGateFlowTest(Rounds):
    """The gate in the writer round (flow): what happens with what ``writer_verify`` says."""

    def gate(self, said: list[str], *, staged: bool = True) -> tuple[list[Role], list[Any]]:
        """``writer_verify`` answers the next text of ``said`` (the last repeats); returns the rooms it ran in and the
        test checks that ran."""
        checker = self.t.checker
        rooms: list[Role] = []
        checks: list[Any] = []

        def stage(room: Sandbox, tree: str, scope: Any = (), ready: list[str] | None = None) -> str:
            if staged and ready is not None:
                ready.append("web")
            return "\n\nThis room has the dependencies installed: web" if staged else ""

        def verify(room: Sandbox, ready: Sequence[str], patch: bytes, baseline: str) -> str:
            rooms.append(room.role)  # type: ignore[attr-defined]
            return said.pop(0) if len(said) > 1 else said[0]

        original = checker.check

        def check(*args: Any, **kwargs: Any) -> Any:
            checks.append(args)
            return original(*args, **kwargs)

        checker.stage_writer_deps = stage  # type: ignore[method-assign]
        if staged:
            checker.writer_verify = verify  # type: ignore[method-assign]
        else:
            checker.writer_verify = lambda *a: rooms.append(Role.WORK) or "never"  # type: ignore[method-assign,func-returns-value]
        checker.check = check  # type: ignore[method-assign]
        return rooms, checks

    def recorded(self, name: str) -> list[object]:
        return [e.payload[name] for e in self.ledger.events(kind=EventKind.FACT, ticket_id=TICKET)
                if name in e.payload]  # fmt: skip

    def test_a_failing_verify_goes_back_to_the_writer_without_a_test_run_and_counts_a_refusal(self) -> None:
        rooms, checks = self.gate(["web: `tsc --noEmit` failed: src/a.ts(3,1): error TS2322", ""])
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(rooms, [Role.WORK, Role.WORK])  # in the writer's own room, never a test room
        self.assertEqual(len(self.t.writer.started), 2)
        self.assertEqual(len(checks), 1)  # the three test runs only for the patch that passed the gate
        self.assertEqual(len(self.t.review_agent.seen), 1)  # and no review round was spent on the first
        self.assertIn("error TS2322", self.t.writer.started[1].instructions)
        self.assertIn(1, self.recorded("writer_verify_refusals"))
        self.assertNotIn(1, self.recorded("writer_failures"))  # a refusal is not one of the writer's failures
        self.assertEqual(self.ledger.facts(TICKET)["writer_verify_refusals"], 0)  # cleared by the new candidate
        self.assertEqual(self.ledger.facts(TICKET)["writer_runs"], 2)
        self.assertEqual(flow._rounds(TICKET), 1)
        decisions = [e.payload for e in self.ledger.events(kind=EventKind.GATE_DECISION)]
        self.assertIn("verify_failed_in_room", [d.get("decision") for d in decisions])

    def test_a_verify_that_keeps_failing_is_left_to_the_test_runs_after_two_tries(self) -> None:
        rooms, checks = self.gate(["web: `tsc --noEmit` failed: error TS2322"])
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(rooms), 2)  # no endless loop: the third writer run goes on to the tests
        self.assertEqual(len(self.t.writer.started), 3)
        self.assertEqual(len(checks), 1)
        self.assertEqual(self.recorded("writer_verify_refusals")[:2], [1, 2])

    def test_a_refusal_followed_by_a_failed_writer_run_still_gets_the_normal_retry(self) -> None:
        # 2026-12-09 review: the refusal counted as a writer failure, so one crash after it went to the owner.
        rooms, checks = self.gate(["web: `tsc --noEmit` failed: error TS2322", ""])
        self.writer_scripts(FIX, "exit 1", FIX)
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.writer.started), 3)
        self.assertEqual(self.recorded("writer_failures")[:1], [1])  # the crash, and only it, was a failure

    def test_a_patch_too_large_to_keep_is_not_verified_in_the_room(self) -> None:
        # 2026-12-09 review: its edits were dropped while the feedback said "your change fails the type check".
        rooms, checks = self.gate(["web: `tsc --noEmit` failed: error TS2322"])
        with mock.patch.object(flow_module, "SEED_MAX_BYTES", 10):
            self.assertEqual(self.t.flow().run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual((rooms, len(self.t.writer.started), len(checks)), ([], 1, 1))

    def test_a_patch_that_looks_like_it_holds_a_credential_is_not_verified_in_the_room(self) -> None:
        rooms, checks = self.gate(["web: `tsc --noEmit` failed: error TS2322"])
        with mock.patch.object(flow_module, "looks_secret", lambda patch: True):
            self.t.flow().run_once()
        self.assertEqual(rooms, [])

    def test_a_passing_verify_goes_on_to_the_test_runs(self) -> None:
        rooms, checks = self.gate([""])
        self.assertEqual(self.t.flow().run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual((len(rooms), len(self.t.writer.started), len(checks)), (1, 1, 1))
        self.assertEqual(self.recorded("writer_failures")[-1], 0)

    def test_without_staged_dependencies_nothing_is_verified_in_the_room(self) -> None:
        rooms, checks = self.gate(["never"], staged=False)
        self.assertEqual(self.t.flow().run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual((rooms, len(checks)), ([], 1))


class BaseRedTest(Rounds):
    def test_the_base_branch_is_red_at_once_when_a_required_check_failed_there_whatever_still_runs(self) -> None:
        # 2026-12-09 review: a failure held as pending while a long push job ran on the base made the base read not
        # red, and the change's own failure was blamed on the writer.
        flow = self.t.flow()
        self.forge.branches[(REPO, "main")] = "c" * 40
        asked: list[bool] = []

        def held_unless_told(repo: str, sha: str, base_branch: str, *, settle: bool = True) -> CheckState:
            asked.append(settle)
            return CheckState.PENDING if settle else CheckState.FAILED  # GitHub with a run still under way

        self.forge.check_state = held_unless_told  # type: ignore[method-assign]
        self.assertTrue(flow._base_checks_failed(flow.repos[REPO]))
        self.assertEqual(asked, [False])


OUTSIDE = verdict("high", "calc.py:50", "a crash in code this round did not touch", "correctness")
WITHDRAWN = "F1: WITHDRAWN - no acceptance criterion of the ticket is about it; outside this round's scope"
UPHELD = "F1: UPHELD - it breaks the ticket's criterion that add returns the sum"


class LateNewHighTest(Rounds):
    def adjudications(self) -> list[dict[str, object]]:
        return [e.payload for e in self.ledger.events(kind=EventKind.GATE_DECISION)
                if e.payload.get("decision") == "late_new_high_adjudicated"]  # fmt: skip

    def test_a_new_high_finding_outside_the_round_withdrawn_by_the_adjudicator_is_a_follow_up(self) -> None:
        self.t.review_agent.answers = [FAIL, OUTSIDE, WITHDRAWN, PASS]
        self.writer_scripts(FIX, TIDY)
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.writer.started), 2)  # it did not send the change back
        self.assertEqual(len(self.t.review_agent.seen), 3)  # two reviews and one adjudication
        judged = self.t.review_agent.seen[2].instructions
        self.assertIn("independent adjudicator", judged)
        self.assertIn("calc.py:50", judged)
        self.assertIn("acceptance criterion", judged)
        self.assertIn("a crash in code this round did not touch", self.forge.bodies[(REPO, 1)])  # a follow-up
        (decision,) = self.adjudications()
        self.assertEqual((decision["asked"], decision["withdrawn"]), (1, 1))
        head = self.t.head_of(TICKET)
        review = [e.payload for e in self.ledger.events(kind=EventKind.EVIDENCE, ticket_id=TICKET)
                  if e.payload.get("kind") == "review" and e.payload.get("head_sha") == head][-1]  # fmt: skip
        self.assertEqual(review["verdict"], "pass")
        self.assertEqual(review["adjudicated"]["withdrawn"], 1)  # type: ignore[index]
        self.assertEqual([f["severity"] for f in review["findings"]], ["low"])  # type: ignore[attr-defined]
        self.assertIn("withdrawn", str(review["findings"]))  # the record says why it is low

    def test_a_late_new_high_finding_about_code_an_earlier_round_of_the_ticket_wrote_is_judged_as_the_ticket_s_own(
        self,
    ) -> None:
        # 2026-12-09 review: the rule asked only whether "this round" caused it, so a defect the ticket's first round
        # wrote in a file the late round did not touch could be withdrawn as out of scope.
        helper = FIX + " && printf 'def sub(a, b):\\n    return a + b\\n' > helper.py"
        self.t.review_agent.answers = [FAIL, verdict("high", "helper.py:2", "sub adds"), WITHDRAWN, PASS]
        self.writer_scripts(helper, helper + " && echo '# tidy' >> calc.py")
        self.t.flow().run_once()
        self.assertEqual(len(self.adjudications()), 1)
        judged = self.t.review_agent.seen[2].instructions
        self.assertIn("introduced or broke", judged)  # the rule: the ticket's whole change, any round
        self.assertIn("the place F1 names is inside this ticket's whole change", judged)  # the gate's own check
        self.assertIn("only if it is not a real defect", judged)

    def test_a_late_new_high_finding_outside_the_ticket_s_whole_change_is_not_said_to_be_inside_it(self) -> None:
        self.t.review_agent.answers = [FAIL, OUTSIDE, WITHDRAWN, PASS]
        self.writer_scripts(FIX, TIDY)
        self.t.flow().run_once()
        judged = self.t.review_agent.seen[2].instructions
        self.assertIn("introduced or broke", judged)
        self.assertNotIn("inside this ticket's whole change", judged)

    def test_a_new_high_finding_outside_the_round_upheld_by_the_adjudicator_blocks(self) -> None:
        self.t.review_agent.answers = [FAIL, OUTSIDE, UPHELD, PASS]
        self.writer_scripts(FIX, TIDY, TIDY)
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.writer.started), 3)  # sent back with it
        self.assertIn("a crash in code this round did not touch", " ".join(self.t.writer.started[2].hints))
        self.assertEqual(len(self.t.review_agent.seen), 4)
        self.assertEqual([(d["asked"], d["withdrawn"]) for d in self.adjudications()], [(1, 0)])
        self.assertNotIn("Follow-ups", self.forge.bodies[(REPO, 1)])

    def test_a_new_high_finding_inside_what_the_round_changed_is_not_adjudicated(self) -> None:
        self.t.review_agent.answers = [FAIL, verdict("high", "calc.py:3", "the new line is wrong"), PASS]
        self.writer_scripts(FIX, TIDY, TIDY)
        self.assertEqual(self.t.flow().run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual((len(self.t.review_agent.seen), len(self.t.writer.started)), (3, 3))
        self.assertEqual(self.adjudications(), [])

    def test_an_unresolved_earlier_finding_is_not_adjudicated(self) -> None:
        # FAIL's finding is calc.py, category "other": reported again far from the change, it is still open.
        self.t.review_agent.answers = [FAIL, verdict("high", "calc.py:50", "still wrong", "other"), PASS]
        self.writer_scripts(FIX, TIDY, TIDY)
        self.assertEqual(self.t.flow().run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual((len(self.t.review_agent.seen), len(self.t.writer.started)), (3, 3))
        self.assertEqual(self.adjudications(), [])

    def test_the_first_round_never_adjudicates(self) -> None:
        self.t.review_agent.answers = [OUTSIDE, PASS]
        self.writer_scripts(FIX, TIDY)
        self.assertEqual(self.t.flow().run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(self.adjudications(), [])


class NewOutsideRoundTest(unittest.TestCase):
    def test_only_new_high_findings_with_a_place_outside_the_delta_are_picked(self) -> None:
        delta = Delta({"a.py": frozenset({10})})
        earlier = [Prior("fam", Finding("high", "b.py:3", "old", "correctness"))]
        found = [
            Finding("high", "a.py:11", "in the changed code", "correctness"),
            Finding("high", "b.py:90", "the earlier one again", "correctness"),
            Finding("high", "c.py:5", "new, elsewhere", "correctness"),
            Finding("medium", "d.py:5", "not high", "correctness"),
            Finding("high", "", "no place", "correctness"),
            Finding("high", "e.py:1", "a checklist answer", "security"),
        ]
        self.assertEqual(new_outside_round(found, delta, earlier, frozenset({"security"})), [2])


if __name__ == "__main__":
    unittest.main()
