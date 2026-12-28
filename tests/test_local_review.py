"""[repos."x".local_review]: a pull-request-only check released by the repository's own review, run locally."""

from __future__ import annotations

import dataclasses
import json
import unittest

from autopilot.gate.flow import Step, TicketFlow
from autopilot.gate.local_review import KEY, LocalReviewSpec, parse
from autopilot.kernel.interfaces import CheckState, FailedCheck, OwnerRunError
from autopilot.kernel.ledger import IntentStatus, Verdict
from autopilot.kernel.states import State
from tests import test_flow
from tests.test_investigate import FakeOwner
from tests.test_owner_comments import FlowFixture

FIX = test_flow.FIX
REPO = test_flow.REPO
TICKET = f"{REPO}#1"
SPEC = LocalReviewSpec("repo-review", "iamconfident", {"openai": "codex", "anthropic": "claude"}, other_family=False)


def verdict(head: str, word: str, report: str = "") -> dict[str, str]:
    return {"result.json": json.dumps({"head": head, "verdict": word, "report": report})}


class LocalReviewTest(FlowFixture):
    def setUp(self) -> None:
        super().setUp()
        self.writer.script = FIX
        self.owner = FakeOwner()

    def local(self) -> dict[str, object]:
        raw = self.ledger.facts(TICKET)[KEY]
        assert isinstance(raw, dict)
        return raw

    def published(self, spec: LocalReviewSpec = SPEC) -> tuple[TicketFlow, str]:
        flow = self.flow(trigger_comments=("/review",), pr_only_checks=("ai-review",))
        flow.owner, flow.local_reviews = self.owner, {REPO: spec}
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        head = str(self.ledger.facts(TICKET)["head"])
        self.forge.unstarted[(REPO, head)] = ("ai-review",)
        return flow, head

    def test_a_pass_on_the_head_is_released_with_the_exact_comment_once_and_the_cloud_is_never_asked(self) -> None:
        flow, head = self.published()
        self.owner.polls = 1
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.assertEqual(self.owner.started[0][0], "repo-review")
        self.assertEqual(self.owner.started[0][2], {"AP_PR": "1", "AP_HEAD": head, "AP_PROVIDER": "codex"})
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])  # still running
        self.assertEqual(self.notes(), [])
        self.owner.files = verdict(head, "pass")
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.assertEqual(self.notes(), ["iamconfident"])  # the workflow matches the whole text: no marker
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.assertEqual(self.notes(), ["iamconfident"])
        self.assertEqual(len(self.owner.started), 1)
        self.forge.checks[(REPO, head)] = CheckState.PASSED
        flow.run_once()  # past the checks: what follows (tests, merge) is no business of the local review
        self.assertIs(self.ledger.latest_evidence(TICKET, head).get(("checks", None)), Verdict.PASS)

    def test_a_fail_goes_back_to_the_writer_with_the_report(self) -> None:
        flow, head = self.published()
        flow.run_once()
        self.owner.files = verdict(head, "fail", "[warning] the read lock comes after the clock @ a.ts:3")
        self.assertEqual(flow.run_once()[0], (TICKET, Step.REWORK))
        self.assertEqual(self.notes(), [])
        self.assertEqual(len(self.writer.started), 2)
        self.assertIn("the read lock comes after the clock", str(self.writer.started[-1]))

    def test_with_max_reworks_a_fail_after_that_many_reworks_waits_for_a_person_and_starts_no_writer(self) -> None:
        flow, head = self.published(LocalReviewSpec("repo-review", "iamconfident", {"openai": "codex"}, max_reworks=1))
        flow.run_once()
        self.owner.files = verdict(head, "fail", "[warning] first")
        self.assertEqual(flow.run_once()[0], (TICKET, Step.REWORK))
        self.assertEqual(self.local()["reworks"], 1)
        self.owner.files = {}
        for _ in range(8):  # the writer's rework is published as a new head
            flow.run_once()
            if self.ledger.ticket(TICKET).state is State.PUBLISHED and self.ledger.facts(TICKET)["head"] != head:
                break
        second = str(self.ledger.facts(TICKET)["head"])
        self.assertNotEqual(second, head)
        self.forge.unstarted[(REPO, second)] = ("ai-review",)
        writers = len(self.writer.started)
        for _ in range(4):
            flow.run_once()
            if len(self.owner.started) == 2:
                break
        self.assertEqual(self.owner.started[1][2]["AP_HEAD"], second)
        self.owner.files = verdict(second, "fail", "[warning] second")
        flow.run_once()
        current = self.ledger.ticket(TICKET)
        self.assertIs(current.state, State.WAITING_HUMAN)
        self.assertEqual(len(self.writer.started), writers)  # no further writer run
        self.assertEqual(self.notes(), [])  # and nothing released
        flow.run_once()
        self.assertEqual(len(self.owner.started), 2)  # nor is the review run again
        self.assertEqual(self.local()["verdict"], "fail")
        # Resumed while nobody released the check: it waits for a person again, not for a check that never starts.
        self.ledger.move_ticket(TICKET, State.PUBLISHED, reason="resumed", by_owner=True)
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        # Resumed once a person released it (the check started): the flow goes on by the checks alone.
        self.forge.unstarted[(REPO, second)] = ()
        self.ledger.move_ticket(TICKET, State.PUBLISHED, reason="resumed", by_owner=True)
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.PUBLISHED)
        self.assertEqual((len(self.writer.started), len(self.owner.started), self.notes()), (writers, 2, []))

    def test_without_max_reworks_every_fail_goes_back_to_the_writer(self) -> None:
        self.assertEqual(parse({"command": "c", "release_comment": "x", "providers": {"a": "b"}}, "t").max_reworks, 0)
        with self.assertRaises(ValueError):
            parse({"command": "c", "release_comment": "x", "providers": {"a": "b"}, "max_reworks": -1}, "t")

    def test_a_tool_that_gives_no_verdict_is_run_again_then_the_cloud_check_is_asked_for(self) -> None:
        flow, head = self.published()
        flow.run_once()
        self.owner.files = {}  # crashed: no result.json
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.assertEqual(self.notes(), [])
        flow.run_once()  # started again
        self.assertEqual(len(self.owner.started), 2)
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])  # no verdict a second time
        self.assertEqual(len(self.notes()), 1)
        self.assertEqual(self.notes()[0].splitlines()[0], "/review")
        self.assertEqual(len(self.writer.started), 1)  # never the writer's to fix

    def test_a_verdict_about_another_commit_is_no_verdict(self) -> None:
        flow, head = self.published()
        flow.run_once()
        self.owner.files = verdict("b" * 40, "pass")
        flow.run_once()
        self.assertEqual(self.notes(), [])
        self.assertEqual(self.ledger.facts(TICKET)[KEY], {**self.ledger.facts(TICKET)[KEY], "failures": 1})  # type: ignore[dict-item]

    def test_a_red_cloud_check_is_decided_by_the_local_review_not_retried_in_the_cloud(self) -> None:
        flow, head = self.published()
        self.forge.unstarted[(REPO, head)] = ()
        self.forge.checks[(REPO, head)] = CheckState.FAILED
        self.forge.failures[(REPO, head)] = [FailedCheck("ai-review", "429 Too Many Requests")]
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.assertEqual(len(self.owner.started), 1)
        self.owner.files = verdict(head, "pass")
        flow.run_once()
        self.assertEqual(self.notes(), ["iamconfident"])
        self.assertEqual(len(self.writer.started), 1)

    def test_a_command_that_releases_the_check_itself_posts_nothing_and_a_still_red_check_is_waited_for(self) -> None:
        flow, head = self.published(LocalReviewSpec("repo-review", "", {"openai": "codex"}, release_wait_seconds=600))
        self.forge.unstarted[(REPO, head)] = ()
        self.forge.checks[(REPO, head)] = CheckState.FAILED  # red until the check has read what the command posted
        self.forge.failures[(REPO, head)] = [FailedCheck("ai-review", "no board for this head yet")]
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.owner.files = verdict(head, "pass")
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.assertTrue(self.local()["released"])
        self.now[0] += 300
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])  # still red, still within the wait
        self.assertEqual((self.notes(), len(self.owner.started), len(self.writer.started)), ([], 1, 1))
        self.assertNotIn("cloud", self.local())
        self.forge.checks[(REPO, head)] = CheckState.PASSED
        self.forge.failures[(REPO, head)] = []
        flow.run_once()
        self.assertIs(self.ledger.latest_evidence(TICKET, head).get(("checks", None)), Verdict.PASS)
        self.assertEqual(self.notes(), [])

    def test_a_check_still_red_after_the_wait_is_no_longer_the_local_reviews(self) -> None:
        flow, head = self.published(LocalReviewSpec("repo-review", "", {"openai": "codex"}, release_wait_seconds=600))
        self.forge.unstarted[(REPO, head)] = ()
        self.forge.checks[(REPO, head)] = CheckState.FAILED
        self.forge.failures[(REPO, head)] = [FailedCheck("ai-review", "no board for this head yet")]
        flow.run_once()
        self.owner.files = verdict(head, "pass")
        flow.run_once()
        self.now[0] += 599
        flow.run_once()
        self.assertNotIn("cloud", self.local())
        self.now[0] += 2
        flow.run_once()
        self.assertTrue(self.local()["cloud"])
        self.assertEqual(len(self.owner.started), 1)

    def test_a_check_that_turned_before_the_run_was_read_frees_the_runs_place(self) -> None:
        flow, head = self.published(LocalReviewSpec("repo-review", "", {"openai": "codex"}))
        self.owner.polls = 5
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.assertTrue(self.local()["run_id"])
        self.forge.unstarted[(REPO, head)] = ()
        self.forge.checks[(REPO, head)] = CheckState.PASSED  # the command's own release was read at once
        flow.run_once()
        self.assertEqual(self.local()["run_id"], "")

    def test_a_red_code_check_is_not_the_local_reviews(self) -> None:
        flow, head = self.published()
        self.forge.checks[(REPO, head)] = CheckState.FAILED
        self.forge.failures[(REPO, head)] = [FailedCheck("typecheck", "src/a.ts(1,1): error TS2322: bad")]
        self.assertEqual(flow.run_once()[0], (TICKET, Step.REWORK))
        self.assertEqual(self.owner.started, [])

    def test_pr_only_check_is_omitted_from_writer_feedback_when_code_check_also_fails(self) -> None:
        flow, head = self.published()
        self.forge.checks[(REPO, head)] = CheckState.FAILED
        self.forge.failures[(REPO, head)] = [
            FailedCheck("ai-review", "Missing current PASS Scoreboard"),
            FailedCheck("typecheck", "src/a.ts(1,1): error TS2322: bad"),
        ]
        self.assertEqual(flow.run_once()[0], (TICKET, Step.REWORK))
        self.assertEqual(self.owner.started, [])
        rework_task = self.writer.started[-1]
        self.assertNotIn("ai-review", rework_task.instructions)
        self.assertNotIn("Missing current PASS Scoreboard", " ".join(rework_task.hints))
        self.assertIn("typecheck", rework_task.instructions)

    def test_failed_checks_is_read_once_and_pr_only_never_reworks_writer_after_fallback(self) -> None:
        flow, head = self.published(LocalReviewSpec("repo-review", "", {"openai": "codex"}, release_wait_seconds=60))
        self.forge.unstarted[(REPO, head)] = ()
        self.forge.checks[(REPO, head)] = CheckState.FAILED
        calls = [0]
        real_failed = self.forge.failed_checks

        def counted(repo: str, sha: str, base_branch: str) -> list[FailedCheck]:
            calls[0] += 1
            if calls[0] == 1:
                return [FailedCheck("ai-review", "Missing current PASS Scoreboard")]
            return list(real_failed(repo, sha, base_branch))

        self.forge.failed_checks = counted  # type: ignore[method-assign]
        # Force cloud fallback state with no trigger comment so _retry_failed_ci returns False.
        flow.repos = {REPO: dataclasses.replace(flow.repos[REPO], trigger_comments=())}
        flow._fact(TICKET, **{KEY: {"head": head, "cloud": True}})
        writers = len(self.writer.started)
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual(calls[0], 1)
        self.assertEqual(len(self.writer.started), writers)
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)

    def test_runs_at_once_are_limited_and_a_failed_start_counts_as_no_verdict(self) -> None:
        flow, head = self.published()
        self.owner.start_error = OwnerRunError("helper not reachable")
        self.assertEqual(flow.run_once(), [(TICKET, Step.PENDING)])
        self.assertEqual(self.ledger.facts(TICKET)[KEY], {**self.ledger.facts(TICKET)[KEY], "failures": 1})  # type: ignore[dict-item]
        self.assertEqual(flow._local_running(REPO), 0)

    def test_the_provider_skips_a_family_out_of_quota_and_with_other_family_the_writers(self) -> None:
        flow, _ = self.published(LocalReviewSpec("repo-review", "iamconfident",
                                                 {"openai": "codex", "anthropic": "claude"}))  # fmt: skip
        wrote = flow._wrote_all(self.ledger.facts(TICKET))
        family, name = flow._local_provider(TICKET, flow.local_reviews[REPO])
        self.assertNotIn(family, wrote)
        flow._quota_out("openai", "try again in 2 hours")
        flow.local_reviews = {REPO: SPEC}
        self.assertEqual(flow._local_provider(TICKET, SPEC), ("anthropic", "claude"))
        del name

    def test_a_crash_after_the_release_was_sent_does_not_send_it_again(self) -> None:
        flow, head = self.published()
        flow.run_once()
        self.owner.files = verdict(head, "pass")
        original = self.forge.comment

        def lost(repo: str, number: int, body: str) -> None:
            original(repo, number, body)
            from autopilot.kernel.interfaces import ForgeTemporaryError

            raise ForgeTemporaryError("timeout after the write")

        self.forge.comment = lost  # type: ignore[method-assign]
        flow.run_once()
        self.forge.comment = original  # type: ignore[method-assign]
        flow.broker.reconcile()
        self.assertEqual(self.notes(), ["iamconfident"])
        statuses = [i.status for i in self.ledger.unresolved_intents() if i.kind == "command"]
        self.assertNotIn(IntentStatus.NEEDS_HUMAN, statuses)
        flow.run_once()
        self.assertEqual(self.notes(), ["iamconfident"])
        self.assertIs(self.ledger.ticket(TICKET).state, State.PUBLISHED)


class ParseTest(unittest.TestCase):
    def test_a_table_is_validated(self) -> None:
        got = parse({"command": "c", "release_comment": "iamconfident", "providers": {"openai": "codex"},
                     "other_family": False, "max_running": 3}, "t")  # fmt: skip
        self.assertEqual((got.command, got.max_running, got.other_family), ("c", 3, False))
        self.assertEqual(parse({"command": "c", "providers": {"a": "b"}}, "t").release_comment, "")
        for bad in ({"release_comment": "x", "providers": {"a": "b"}},
                    {"command": "c", "release_comment": "two\nlines", "providers": {"a": "b"}},
                    {"command": "c", "release_comment": "x", "providers": {}},
                    {"command": "c", "release_comment": "x", "providers": {"a": "b"}, "surprise": 1}):  # fmt: skip
            with self.assertRaises(ValueError):
                parse(bad, "t")


if __name__ == "__main__":
    unittest.main()
