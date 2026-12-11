"""Telling the environment's trouble from the writer's, and what a writer may say about it (v1: diagnose before
retrying), plus the flow's use of it: waits that grow, a budget per class, signals in the writer's last lines."""

from __future__ import annotations

import tomllib
import unittest
from collections.abc import Callable

from autopilot.gate import diagnosis, quota
from autopilot.gate.diagnosis import FailureClass, classify, evidence, signature_of, wait_seconds, writer_signal
from autopilot.gate.flow import Step, TicketFlow
from autopilot.kernel.interfaces import (
    AgentResult,
    Budget,
    EndReason,
    IsolationError,
    Sandbox,
    TaskPackage,
    Usage,
)
from autopilot.kernel.ledger import EventKind
from autopilot.kernel.states import State
from autopilot.plugins.fakes import FakeAgent, FakeForge
from tests import test_flow

TICKET = "o/r#1"


class ClassifyTest(unittest.TestCase):
    def test_each_class_is_told_from_the_end_of_the_text(self) -> None:
        cases = {
            "room command failed (1): b'bwrap: Creating new namespace failed'": FailureClass.ROOM,
            "tar: repo/x: Cannot write: No space left on device": FailureClass.DISK,
            "OSError: [Errno 28] ENOSPC": FailureClass.DISK,
            "curl: (6) Could not resolve host: registry.example": FailureClass.NETWORK,
            "npm ERR! code ECONNRESET": FailureClass.NETWORK,
            "HTTP 429 Too Many Requests": FailureClass.RATE_LIMIT,
            "Error: not logged in, please run login": FailureClass.LOGIN,
            "fatal: Unable to create '/x/.git/index.lock': File exists": FailureClass.GIT_TRANSIENT,
            "Segmentation fault (core dumped)": FailureClass.TOOL_CRASH,
            "AssertionError: 3 != 4": FailureClass.UNKNOWN,
            "": FailureClass.UNKNOWN,
        }
        for text, kind in cases.items():
            with self.subTest(text):
                self.assertIs(classify(text), kind)
        self.assertTrue(FailureClass.NETWORK.environment)
        self.assertFalse(FailureClass.UNKNOWN.environment)

    def test_a_dropped_connection_or_a_replaced_runtime_is_the_environments(self) -> None:
        # meme-sticker#1960 / #1846 (2026-12-10): codex died on a dropped stream or a restarted exec runtime and the
        # ticket went to the owner as the writer's failure.
        cases = {
            "ERROR codex_api: h2 protocol error: error reading a body from connection": FailureClass.NETWORK,
            "Error: Io(Os { code: 32, kind: BrokenPipe, message: \"Broken pipe\" })": FailureClass.NETWORK,
            "error=stream closed because of a broken pipe": FailureClass.NETWORK,
            "stream disconnected before completion: error sending request": FailureClass.NETWORK,
            "ERROR codex_core::tools::router: error=The exec runtime was replaced. Stored values and running cells "
            "were lost.": FailureClass.TOOL_CRASH,
        }
        for text, kind in cases.items():
            with self.subTest(text):
                self.assertIs(classify(text), kind)

    def test_a_stream_cut_by_a_request_the_model_refuses_is_not_waited_for(self) -> None:
        # Review of 23b4bd0: codex says "stream disconnected" also for a request that can never succeed; waiting
        # for it would idle about nine hours before the owner hears.
        for text in (
            "stream disconnected before completion: Your input exceeds the context window of this model",
            "stream disconnected before completion: invalid_request_error: prompt is too long",
            "stream closed: maximum context length is 400000 tokens",
        ):
            with self.subTest(text):
                self.assertIs(classify(text), FailureClass.UNKNOWN)
        self.assertIs(classify("stream disconnected before completion: error sending request"), FailureClass.NETWORK)

    def test_an_oversized_input_with_codex_sandbox_banner_is_not_a_room_error(self) -> None:
        # 2026-12-11 (meme-sticker#1960): codex prints "outside the sandbox" right above input_too_large;
        # waiting 9h as a transient room fault never shrinks the prompt.
        text = (
            "crashed: warning: Untrusted project-local configuration is disabled. Run `codex exec --trust` to allow "
            "project configuration and MCP servers for this and future chats in the project, including MCP commands "
            "outside the sandbox.\n"
            'Error: turn/start: turn/start failed: Input exceeds the maximum length of 1048576 characters. '
            '(code -32602), data: {"input_error_code":"input_too_large","max_chars":1048576,"actual_chars":1285601}'
        )
        self.assertIs(classify(text), FailureClass.UNKNOWN)

    def test_only_the_end_counts_and_a_bare_number_is_no_status(self) -> None:
        long_log = "\n".join(["could not resolve host (an old line)"] + [f"step {n} ok" for n in range(30)])
        self.assertIs(classify(long_log), FailureClass.UNKNOWN)  # an early mention is not the failure
        self.assertIs(classify("tests failed at line 429 of test_x.py"), FailureClass.UNKNOWN)
        frames = 'Traceback (most recent call last):\n  File "x.py", line 3, in f\nValueError: bad'
        self.assertIs(classify(frames + '\n  File "/tmp/no space left on device.py", line 1'), FailureClass.UNKNOWN)

    def test_the_signature_ignores_what_changes_between_runs(self) -> None:
        a = "room command failed (1): cannot write /tmp/tmpab12cd/repo/x at 1234 (deadbeefcafe)"
        b = "room command failed (7): cannot write /tmp/tmpzz99yy/repo/x at 99 (0123456789ab)"
        self.assertEqual(signature_of(a), signature_of(b))
        self.assertNotEqual(signature_of(a), signature_of("room command failed (1): another thing"))
        self.assertEqual(len(signature_of("")), 12)

    def test_evidence_is_the_end_of_the_text_without_control_characters(self) -> None:
        text = "\n".join(f"line {n}" for n in range(100)) + "\nlast\x1b[31m red\x07"
        shown = evidence(text)
        self.assertLessEqual(len(shown), diagnosis.EVIDENCE_CHARS)
        self.assertIn("last", shown)
        self.assertNotIn("line 1\n", shown)
        self.assertFalse(any(ord(c) < 32 and c != "\n" for c in shown))

    def test_the_waits_grow_and_then_stay_at_the_last(self) -> None:
        self.assertEqual([wait_seconds(n) for n in range(7)], [300, 600, 1200, 2400, 3600, 3600, 3600])


class ModelUnavailableTest(unittest.TestCase):
    def test_a_model_the_cli_cannot_use_is_named(self) -> None:
        # 2026-12-11: the codex family went down at once when gpt-6.2-sol was withdrawn for ChatGPT accounts.
        cases = {
            "ERROR: The 'gpt-6.2-sol' model is not supported when using Codex with a ChatGPT account.": "gpt-6.2-sol",
            '404 {"error":{"type":"not_found_error","message":"model: claude-x-9"}} model_not_found': "claude-x-9",
            "Error: The model `o9-mini` does not exist or you do not have access to it.": "o9-mini",
            "You do not have access to model \"gemini-9-pro\"": "gemini-9-pro",
            "Error: the model 'gpt-4.9' has been deprecated": "gpt-4.9",
            "The model `claude-3-opus` has been removed": "claude-3-opus",
        }
        for text, model in cases.items():
            with self.subTest(text):
                self.assertEqual(diagnosis.model_unavailable(text), model)

    def test_other_failures_are_not_a_model_problem(self) -> None:
        for text in ("usage limit reached", "Error: not logged in", "connection reset by peer",
                     "AssertionError: 3 != 4", "the data model was not updated", "",
                     # a warning a run that completes also prints (CI: deepseek-v4.1-flash), never a withdrawn model
                     "Model metadata for `deepseek-v4.1-flash` not found. Defaulting to fallback",
                     # passing states: the model comes back by itself, nothing to change in the configuration
                     "The model 'gpt-6.2-sol' is not available right now, try again later",
                     "Error: model gpt-6.2-sol is unknown to this region for now"):  # fmt: skip
            with self.subTest(text):
                self.assertIsNone(diagnosis.model_unavailable(text))
        # Not the environment's to wait out either: it is a configuration that fails the same way every time.
        self.assertIs(classify("ERROR: The 'gpt-6.2-sol' model is not supported"), FailureClass.UNKNOWN)


class WriterSignalTest(unittest.TestCase):
    def test_a_signal_is_a_line_of_its_own_among_the_last_lines(self) -> None:
        sig = writer_signal("I looked.\nNEEDS_HUMAN_DECISION: round or truncate?")
        assert sig is not None
        self.assertEqual((sig.kind, sig.text), ("NEEDS_HUMAN_DECISION", "round or truncate?"))
        env = writer_signal("ENVIRONMENT: pytest is not installed\n\n")
        assert env is not None
        self.assertEqual(env.kind, "ENVIRONMENT")

    def test_a_signal_that_says_there_is_none_is_no_signal(self) -> None:
        for text in ("NEEDS_HUMAN_DECISION: none. The PR should state the finding.", "NEEDS_HUMAN_DECISION: None",
                     "NEEDS_HUMAN_DECISION: **none** - nothing to ask", "NEEDS_HUMAN_DECISION: 无。",
                     "ENVIRONMENT: n/a", "NEEDS_HUMAN_DECISION: None needed.",
                     "NEEDS_HUMAN_DECISION: None needed — the PR states the finding",
                     "NEEDS_HUMAN_DECISION: None required",
                     "NEEDS_HUMAN_DECISION: No human decision needed.", "NEEDS_HUMAN_DECISION: Not needed",
                     "NEEDS_HUMAN_DECISION: Not applicable", "NEEDS_HUMAN_DECISION: N/A — the change is complete",
                     "NEEDS_HUMAN_DECISION: no decision is needed", "NEEDS_HUMAN_DECISION: 无需。"):  # fmt: skip
            with self.subTest(text):
                self.assertIsNone(writer_signal(text))
        self.assertIsNotNone(writer_signal("ENVIRONMENT: no network access to the registry"))
        self.assertIsNotNone(writer_signal("NEEDS_HUMAN_DECISION: Nonetheless, which market should X use?"))
        for real in ("NEEDS_HUMAN_DECISION: Not sure whether X or Y: which market?",
                     "NEEDS_HUMAN_DECISION: No default exists: should it be 30 or 90 days?",
                     "NEEDS_HUMAN_DECISION: Needed: which plan gets the feature?",
                     "NEEDS_HUMAN_DECISION: None needed, but which database should it use?",
                     "NEEDS_HUMAN_DECISION: 无。要用哪个数据库？"):  # fmt: skip
            self.assertIsNotNone(writer_signal(real), real)

    def test_anything_looser_is_no_signal(self) -> None:
        for text in (
            "",
            "I would write NEEDS_HUMAN_DECISION: here if it were so",
            "- NEEDS_HUMAN_DECISION: in a list",
            "needs_human_decision: lower case",
            "NEEDS_HUMAN_DECISION:",
            "NEEDS_HUMAN_DECISION: early\n" + "\n".join(f"line {n}" for n in range(diagnosis.SIGNAL_LINES)),
        ):
            with self.subTest(text):
                self.assertIsNone(writer_signal(text))

    def test_the_text_is_cut_and_the_last_signal_wins(self) -> None:
        sig = writer_signal("ENVIRONMENT: " + "x" * 5000)
        assert sig is not None
        self.assertEqual(len(sig.text), diagnosis.SIGNAL_CHARS)
        both = writer_signal("ENVIRONMENT: a\nNEEDS_HUMAN_DECISION: b")
        assert both is not None
        self.assertEqual(both.kind, "NEEDS_HUMAN_DECISION")

    def test_a_note_the_rules_do_not_know_is_the_rooms(self) -> None:
        self.assertIs(diagnosis.environment_class("pytest is not installed"), FailureClass.ROOM)
        self.assertIs(diagnosis.environment_class("temporary failure in name resolution"), FailureClass.NETWORK)


class Harness(unittest.TestCase):
    """The flow test's setUp, without its tests."""

    def setUp(self) -> None:
        self.h = test_flow.FlowTest("test_issue_to_merge")
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)
        self.forge: FakeForge = self.h.forge
        self.ledger = self.h.ledger
        self.writer = self.h.writer
        self.now = self.h.now

    def flow(self) -> TicketFlow:
        return self.h.flow()

    def reason(self) -> str:
        """Why the ticket last moved."""
        return str(self.ledger.events(kind=EventKind.TICKET, ticket_id=TICKET)[-1].payload["reason"])

    def facts(self) -> dict[str, object]:
        return dict(self.ledger.facts(TICKET))

    def writer_says(self, text: str, *, script: str = "true") -> None:
        """The writer ends with ``text`` and (by default) changes nothing."""
        self.writer.script = script
        self.writer.final_text = text

    def writer_fails(self, error: str) -> Callable[..., AgentResult]:
        def run(sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
            self.writer.started.append(task)
            return AgentResult(EndReason.CRASHED, Usage(known=False), "", error)

        self.writer.run = run  # type: ignore[method-assign]
        return run


class EnvironmentWaitTest(Harness):
    def test_a_room_that_fails_is_waited_for_and_never_charged_to_the_writer(self) -> None:
        def broken(sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
            raise IsolationError("room command failed (1): b'No space left on device'")

        self.writer.run = broken  # type: ignore[method-assign]
        flow = self.flow()
        waits = []
        for _ in range(6):
            self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
            waits.append(int(str(self.ledger.ticket(TICKET).wake)[3:]) - int(self.now[0]))
            self.now[0] += waits[-1]
        self.assertEqual(waits, [300, 600, 1200, 2400, 3600, 3600])
        facts = self.facts()
        self.assertIn(facts.get("writer_failures"), (0, None))
        self.assertIn(facts.get("writer_runs"), (0, None))  # the runs were handed back
        self.assertEqual(facts["env_waits.disk"], 6)
        self.assertEqual([n.title for n in self.h.notifier.sent], [f"{TICKET}: environment disk"])  # told once

    def test_after_the_budget_the_owner_hears_with_the_evidence_and_a_resume_starts_over(self) -> None:
        error = "room command failed (1): b'bwrap: Creating new namespace failed'"

        def broken(sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
            raise IsolationError(error)

        self.writer.run = broken  # type: ignore[method-assign]
        flow = self.flow()
        for _ in range(diagnosis.ENVIRONMENT_MAX_WAITS):
            self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
            self.now[0] += 4000
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        why = self.reason()
        self.assertIn("'room'", why)
        self.assertIn(signature_of(f"work room failed: {error}"), why)
        self.assertIn("Creating new namespace failed", why)
        flow.resume(TICKET)
        self.assertEqual(self.facts()["env_waits.room"], 0)

    def test_each_class_has_its_own_budget_and_progress_resets_them(self) -> None:
        errors = ["curl: Could not resolve host: x", "room command failed (1): b'bwrap: nope'"]
        flow = self.flow()
        for error in errors:
            self.writer_fails(error)
            flow.run_once()
            self.now[0] += 4000
        self.assertEqual((self.facts()["env_waits.network"], self.facts()["env_waits.room"]), (1, 1))
        del self.writer.run
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual((self.facts()["env_waits.network"], self.facts()["env_waits.room"]), (0, 0))

    def test_an_error_text_of_a_writer_run_that_names_the_environment_is_waited_for_too(self) -> None:
        self.writer_fails("npm ERR! code ECONNRESET")
        flow = self.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)
        self.assertIn("network", self.reason())
        self.assertIn(self.facts().get("writer_failures"), (0, None))

    def test_a_writer_cut_off_by_a_dropped_stream_is_waited_for_and_never_charged(self) -> None:
        # meme-sticker#1960: codex ended "crashed" with these last lines and the ticket went to the owner.
        self.writer_fails(
            "2026-12-11T09:01:02Z ERROR codex_api::endpoint: h2 protocol error: error reading a body from connection\n"
            "2026-12-11T09:01:02Z WARN codex_exec: stream closed because of a broken pipe (BrokenPipe)\n"
            "2026-12-11T09:01:03Z ERROR codex_core::tools::router: error=The exec runtime was replaced. Stored "
            "values and running cells were lost. You may continue with a fresh exec call."
        )
        flow = self.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)
        self.assertEqual(len(self.writer.started), 1)  # no blind second try: a growing wait instead
        self.assertIn(self.facts().get("writer_failures"), (0, None))
        self.assertIn(self.facts().get("writer_runs"), (0, None))  # the run was handed back

    def test_a_claude_five_hour_limit_is_a_quota_wait_not_the_owners(self) -> None:
        # meme-sticker#1868-#1871 (2026-12-10 06:11): this text, as claude -p reports it, went to the owner.
        self.writer_fails("You've hit your 5-hour limit \u00b7 resets 10:10am (America/Los_Angeles)")
        flow = self.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)
        self.assertIn("out of quota", self.reason())
        # Until the reset it named, with no run spent, no failure counted and nothing sent to the owner.
        reset = quota.reset_time("resets 10:10am (America/Los_Angeles)", self.h.now[0])
        self.assertIsNotNone(reset)
        self.assertEqual(self.ledger.ticket(TICKET).wake, f"at:{reset:.0f}")
        self.assertIn(self.facts().get("writer_runs"), (0, None))
        self.assertIn(self.facts().get("writer_failures"), (0, None))
        self.assertEqual(self.h.notifier.sent, [])

    def test_a_claude_five_hour_limit_through_the_shipped_cli_rules_is_quota(self) -> None:
        # The same incident one step earlier: claude -p reports the limit in its result (is_error, exit 1). The
        # quota rule shipped in agents.example.toml read "hit your (\\w+ ){0,3}limit" and missed "5-hour".
        from autopilot.plugins.agent_cli import spec_from_mapping
        from tests.test_agent_cli import EXAMPLE

        spec = spec_from_mapping("claude", tomllib.loads(EXAMPLE.read_text())["agents"]["claude"])
        said = "You've hit your 5-hour limit \u00b7 resets 10:10am (America/Los_Angeles)"
        own = [rule.reason for rule in spec.errors if rule.pattern.search(said)]
        self.assertEqual(own[:1], [EndReason.QUOTA])

    def test_an_unknown_failure_is_tried_once_more_then_the_owner_hears_the_end_of_it(self) -> None:
        self.writer_fails("boom: an odd thing nobody has seen")
        flow = self.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertEqual(len(self.writer.started), 2)  # as before: one retry
        self.assertIn("boom: an odd thing", self.reason())
        self.assertEqual(self.facts()["writer_failures"], 2)


class ModelUnavailableFlowTest(Harness):
    WORDS = "ERROR: The 'gpt-6.2-sol' model is not supported when using Codex with a ChatGPT account."

    def test_a_writer_whose_model_is_gone_is_benched_and_the_next_writer_goes_on(self) -> None:
        self.writer_fails(self.WORDS)
        backup = FakeAgent(name="backup", family="backup-family", script=test_flow.FIX)
        flow = self.flow()
        flow.backup_writers = [backup]
        flow.run_once()
        self.assertEqual(len(self.writer.started), 1)
        self.assertEqual(len(backup.started), 1)  # the ticket goes on with the next writer in the same pass
        self.assertIsNot(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertIn(self.facts().get("writer_failures"), (0, None))
        told = [n for n in self.h.notifier.sent if "gpt-6.2-sol" in n.body]
        self.assertEqual(len(told), 1)
        self.assertIn(self.writer.name, told[0].body)
        self.assertIn("agents.toml", told[0].body)
        self.assertGreater(flow._benched(self.writer.name, "work"), self.h.now[0])
        # Another ticket does not try it again, and the owner is not told twice.
        self.h.issue(2, "second")
        flow.run_once()
        self.assertEqual(len(self.writer.started), 1)
        self.assertEqual(len([n for n in self.h.notifier.sent if "gpt-6.2-sol" in n.body]), 1)

    def test_a_metadata_warning_before_another_failure_benches_nobody(self) -> None:
        self.writer_fails("warning: Model metadata for `gpt-6.2-sol` not found. Defaulting to fallback metadata\n"
                          "Error: connection reset by peer")  # fmt: skip
        flow = self.flow()
        flow.run_once()
        self.assertFalse(flow._benched(self.writer.name, "work"))
        self.assertEqual([n for n in self.h.notifier.sent if "cannot be used" in n.title], [])
        self.assertIn("network", self.reason())  # the real failure: a network wait

    def test_a_quota_end_that_also_names_the_model_is_a_quota_wait(self) -> None:
        self.writer_fails("usage limit reached: the model 'gpt-6.2-sol' is not supported on this plan until the reset")
        flow = self.flow()
        flow.run_once()
        self.assertFalse(flow._benched(self.writer.name, "work"))
        self.assertIn("out of quota", self.reason())

    def test_a_bench_ends_when_the_agents_configuration_changes(self) -> None:
        self.writer_fails(self.WORDS)
        flow = self.flow()
        flow.run_once()
        self.assertTrue(flow._benched(self.writer.name, "work"))
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)
        self.writer.config = "gpt-6.3"  # the operator changed its model in the agents file and restarted
        del self.writer.run
        self.assertFalse(flow._benched(self.writer.name, "work"))
        # Parked tickets wake right away instead of sleeping out the 24h bench.
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])

    def test_the_owner_hears_again_for_another_model_but_once_across_roles(self) -> None:
        flow = self.flow()
        flow._bench_model(TICKET, "codex", "work", self.WORDS)
        flow._bench_model(TICKET, "codex", "review", self.WORDS)
        self.assertEqual(len([n for n in self.h.notifier.sent if "gpt-6.2-sol" in n.body]), 1)
        flow._bench_model(TICKET, "codex", "analysis", self.WORDS.replace("gpt-6.2-sol", "gpt-6.3"))
        self.assertEqual(len([n for n in self.h.notifier.sent if "gpt-6.3" in n.body]), 1)
        # Even when the error omits the model name ("?"), a new config notifies again while roles still dedupe.
        self.writer.config = "cfg-1"
        flow._bench_model(TICKET, self.writer.name, "work", "Error: unsupported model")
        flow._bench_model(TICKET, self.writer.name, "review", "Error: unsupported model")
        self.assertEqual(len([n for n in self.h.notifier.sent if "unsupported model" in n.body]), 1)
        self.writer.config = "cfg-2"
        flow._bench_model(TICKET, self.writer.name, "work", "Error: unsupported model")
        self.assertEqual(len([n for n in self.h.notifier.sent if "unsupported model" in n.body]), 2)

    def test_an_analyst_that_finished_and_quoted_such_a_line_is_not_benched(self) -> None:
        flow, analyst = self.h.analysed(["I looked at it.\nThe log says: model 'gpt-6.2-sol' is not supported"])
        flow.run_once()
        self.assertFalse(flow._benched("analyst", "analysis"))
        self.assertEqual([n for n in self.h.notifier.sent if "cannot be used" in n.title], [])

    def test_an_analyst_quota_crash_that_also_names_the_model_is_not_benched(self) -> None:
        class QuotaCrashAnalyst(test_flow.ScriptedReviewer):
            def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
                return AgentResult(
                    EndReason.CRASHED, Usage(known=False), "",
                    "usage limit reached: the model 'gpt-6.2-sol' is not supported on this plan",
                )

        flow, _ = self.h.analysed(["unused"])
        flow.analysts = [QuotaCrashAnalyst("analyst-family", [], name="analyst")]
        flow.run_once()
        self.assertFalse(flow._benched("analyst", "analysis"))
        self.assertEqual([n for n in self.h.notifier.sent if "cannot be used" in n.title], [])

    def test_with_no_other_writer_it_waits_and_spends_no_run(self) -> None:
        self.writer_fails(self.WORDS)
        flow = self.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)
        self.assertIn(self.facts().get("writer_runs"), (0, None))
        self.assertIn(self.facts().get("writer_failures"), (0, None))

    def test_a_reviewer_whose_model_is_gone_is_benched_and_another_reviews(self) -> None:
        class Gone(test_flow.ScriptedReviewer):
            def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
                self.seen.append(task)
                return AgentResult(EndReason.CRASHED, Usage(known=False), "", ModelUnavailableFlowTest.WORDS)

        gone = Gone("other-family", [test_flow.PASS], name="codex")
        spare = test_flow.ScriptedReviewer("spare-family", [test_flow.PASS], name="spare")
        flow = self.flow()
        flow.review_agents = [gone, spare]
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(gone.seen), 1)  # no retry: it fails the same way every time
        self.assertGreater(flow._benched("codex", "review"), self.h.now[0])
        self.assertEqual(len([n for n in self.h.notifier.sent if "gpt-6.2-sol" in n.body]), 1)


class WriterSignalFlowTest(Harness):
    def test_a_question_for_the_owner_waits_once_and_is_no_failure(self) -> None:
        self.writer_says("I could not decide.\nNEEDS_HUMAN_DECISION: Should add() round or truncate floats?")
        flow = self.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertEqual(len(self.h.notifier.sent), 1)
        self.assertIn("Should add() round or truncate floats?", self.h.notifier.sent[0].body)
        facts = self.facts()
        self.assertIn(facts.get("writer_failures"), (0, None))
        self.assertIn(facts.get("writer_runs"), (0, None))
        self.assertEqual(flow.run_once(), [])  # waiting for the owner: nothing is asked again

    def test_the_owner_answers_by_resuming_and_the_writer_goes_on(self) -> None:
        self.writer_says("NEEDS_HUMAN_DECISION: which one?")
        flow = self.flow()
        flow.run_once()
        self.writer_says("done", script=test_flow.FIX)
        flow.resume(TICKET)
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])

    def test_the_writers_environment_note_is_the_environments_trouble(self) -> None:
        self.writer_says("ENVIRONMENT: getaddrinfo failed: temporary failure in name resolution")
        flow = self.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)
        self.assertEqual(self.ledger.ticket(TICKET).wake, f"at:{self.now[0] + 300:.0f}")
        facts = self.facts()
        self.assertEqual(facts["env_waits.network"], 1)
        self.assertIn(facts.get("writer_failures"), (0, None))
        self.assertIn(facts.get("writer_runs"), (0, None))

    def test_a_note_the_rules_do_not_know_counts_as_the_room(self) -> None:
        self.writer_says("ENVIRONMENT: pytest is not installed in this room")
        self.assertEqual(self.flow().run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual(self.facts()["env_waits.room"], 1)

    def test_an_environment_note_from_a_writer_that_did_change_something_is_ignored(self) -> None:
        self.writer_says("ENVIRONMENT: could not run the tests, no network", script=test_flow.FIX)
        self.assertEqual(self.flow().run_once(), [(TICKET, Step.PUBLISHED)])

    def test_the_writer_is_told_about_both_lines(self) -> None:
        self.flow().run_once()
        prompt = self.writer.started[0].instructions
        self.assertIn("NEEDS_HUMAN_DECISION: <the question>", prompt)
        self.assertIn("ENVIRONMENT: <what was missing>", prompt)




class WriterPromptTest(unittest.TestCase):
    def test_tests_that_cannot_run_in_the_room_are_no_reason_to_stop(self) -> None:
        # app #327 (2026-12-07): a writer whose sandbox had no network for npm changed nothing and answered
        # ENVIRONMENT, so the ticket only waited; the gate runs the tests itself in a room with the dependencies.
        from autopilot.gate.flow import WRITER_PROMPT

        text = " ".join(WRITER_PROMPT.split())
        self.assertIn("still make the change and its tests", text)
        self.assertIn("Tests or tools that cannot run here are never a reason for this line.", text)


if __name__ == "__main__":
    unittest.main()
