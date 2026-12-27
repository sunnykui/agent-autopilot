"""A reviewer or analyst that fails again and again is benched for a day in that role instead of being asked (and paid)
again on every pass (2026-12-09: one reviewer timed out 27 times in a row, about 46 USD). A benched agent is skipped
exactly like an agent out of quota: a stand-in may take its place, and a review the policy still needs waits."""

from __future__ import annotations

import threading
from types import SimpleNamespace
from typing import Any, cast

from autopilot.gate.flow import BENCH_SECONDS, Step, TicketFlow
from autopilot.kernel.ledger import EventKind, Ledger
from autopilot.kernel.states import State
from tests.test_flow import PASS, ScriptedReviewer
from tests.test_review_rounds import TICKET, Rounds

NO_VERDICT = "I looked but cannot say."  # no final JSON: a reviewer fault


class ReviewerBenchTest(Rounds):
    def benched(self) -> list[dict[str, object]]:
        return [d for d in self.decisions() if d.get("decision") == "agent_benched"]

    def bench_fact(self, name: str, role: str = "review") -> dict[str, object]:
        return self.ledger.facts(f"bench:{role}:{name}")

    def test_three_faults_in_a_row_bench_the_reviewer_for_a_day_and_the_review_waits(self) -> None:
        # One fault of another ticket first: a bench needs faults from at least two tickets.
        self.ledger.record(EventKind.FACT, "bench:review:scripted-reviewer",
                           {"faults": [{"at": self.now[0], "ticket": "o/r#9"}]})  # fmt: skip
        self.t.review_agent.answers = [NO_VERDICT]
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual(len(self.t.review_agent.seen), 2)  # the run and its one retry, counted as one fault
        self.assertEqual(len(self.bench_fact("scripted-reviewer")["faults"]), 2)  # type: ignore[arg-type]
        self.assertEqual(self.benched(), [])
        self.now[0] += 1801
        flow.run_once()
        self.assertEqual(len(self.t.review_agent.seen), 3)  # the third fault in a row: benched, not retried
        (decided,) = self.benched()
        self.assertEqual((decided["agent"], decided["role"], decided["faults"]), ("scripted-reviewer", "review", 3))
        self.assertEqual(decided["until"], self.now[0] + BENCH_SECONDS)
        # Like a family out of quota: the ticket waits for the bench to end, it is not passed and not the owner's.
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)
        self.assertIn("benched", str(self.ledger.events(kind=EventKind.TICKET, ticket_id=TICKET)[-1].payload["reason"]))
        self.assertEqual(self.ledger.review_families_passed(TICKET, self.t.head_of(TICKET)), set())
        for _ in range(5):  # nobody asks it again before the bench ends
            self.now[0] += 1801
            flow.run_once()
        self.assertEqual(len(self.t.review_agent.seen), 3)
        self.now[0] = float(decided["until"]) + 1  # type: ignore[arg-type]
        self.t.review_agent.answers = [PASS]
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(len(self.t.review_agent.seen), 4)

    def test_a_benched_reviewer_gives_way_to_a_stand_in_of_another_family(self) -> None:
        flow = self.t.flow()
        stand_in = ScriptedReviewer("third-family", [PASS], name="stand-in")
        flow.review_agents = [self.t.review_agent, stand_in]
        self.ledger.record(EventKind.FACT, "bench:review:scripted-reviewer", {"until": self.now[0] + 100})
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual((len(self.t.review_agent.seen), len(stand_in.seen)), (0, 1))

    def test_a_benched_reviewer_gives_way_to_another_agent_of_its_own_family(self) -> None:
        flow = self.t.flow()
        sibling = ScriptedReviewer("other-family", [PASS], name="sibling")
        flow.review_agents = [self.t.review_agent, sibling]
        self.ledger.record(EventKind.FACT, "bench:review:scripted-reviewer", {"until": self.now[0] + 100})
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual((len(self.t.review_agent.seen), len(sibling.seen)), (0, 1))

    def test_a_reviewer_benched_during_the_review_gives_way_to_another_agent_of_its_own_family(self) -> None:
        self.ledger.record(EventKind.FACT, "bench:review:scripted-reviewer",
                           {"faults": [{"at": self.now[0], "ticket": "o/r#8"}, {"at": self.now[0], "ticket": "o/r#9"}]})
        self.t.review_agent.answers = [NO_VERDICT]
        flow = self.t.flow()
        sibling = ScriptedReviewer("other-family", [PASS], name="sibling")
        flow.review_agents = [self.t.review_agent, sibling]
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual((len(self.t.review_agent.seen), len(sibling.seen)), (1, 1))
        self.assertEqual(len(self.benched()), 1)

    def test_a_benched_required_family_makes_the_ticket_wait_never_pass(self) -> None:
        flow = self.t.flow()
        self.ledger.record(EventKind.FACT, "bench:review:scripted-reviewer", {"until": self.now[0] + 100})
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)
        self.assertEqual(len(self.t.review_agent.seen), 0)
        self.assertEqual(self.ledger.review_families_passed(TICKET, self.t.head_of(TICKET)), set())

    def test_a_success_resets_the_count(self) -> None:
        self.t.review_agent.answers = [NO_VERDICT, PASS]
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(self.bench_fact("scripted-reviewer")["faults"], [])
        self.assertEqual(self.benched(), [])

    def test_only_faults_in_a_row_within_a_day_count_and_zero_never_benches(self) -> None:
        flow = self.t.flow()
        self.ledger.create_ticket(TICKET, "o/r")
        self.assertEqual(flow._agent_fault(TICKET, "x", "review", "timeout"), 0.0)
        self.assertEqual(flow._agent_fault("o/r#2", "x", "review", "timeout"), 0.0)
        self.now[0] += BENCH_SECONDS + 1  # the two before are older than a day
        self.assertEqual(flow._agent_fault(TICKET, "x", "review", "timeout"), 0.0)
        self.assertEqual(len(self.bench_fact("x")["faults"]), 1)  # type: ignore[arg-type]
        self.assertEqual(flow._agent_fault(TICKET, "x", "review", "timeout"), 0.0)
        until = flow._agent_fault("o/r#2", "x", "review", "password=hunter2hunter2 timed out")
        self.assertEqual(until, self.now[0] + BENCH_SECONDS)
        self.assertEqual(flow._benched("x", "review"), until)
        self.assertEqual(flow._benched("x", "analysis"), 0.0)  # per role
        self.assertEqual(flow._benched("x"), until)  # any role
        self.assertNotIn("hunter2", str(self.benched()))
        self.assertEqual(self.bench_fact("x")["faults"], [])  # bounded: kept short, started over
        off = self.t.flow(bench_after_faults=0)  # off: nothing is counted
        for _ in range(5):
            self.assertEqual(off._agent_fault(TICKET, "y", "review", "timeout"), 0.0)
        self.assertEqual(self.bench_fact("y"), {})

    def test_faults_of_one_ticket_alone_never_bench_the_reviewer(self) -> None:
        flow = self.t.flow()
        self.ledger.create_ticket(TICKET, "o/r")
        for _ in range(6):  # one hard ticket is not the model's fault
            self.assertEqual(flow._agent_fault(TICKET, "x", "review", "timeout"), 0.0)
        self.assertEqual(flow._benched("x"), 0.0)
        self.assertGreater(flow._agent_fault("o/r#2", "x", "review", "timeout"), 0.0)  # a second ticket: benched

    def test_the_environment_s_trouble_is_never_counted_against_the_model(self) -> None:
        flow = self.t.flow()
        self.ledger.create_ticket(TICKET, "o/r")
        for n, why in enumerate(("curl: (6) Could not resolve host: api.example.com",
                                 "bwrap: setting up uid map: Permission denied",
                                 "Error: not logged in, please run /login")):  # fmt: skip
            self.assertEqual(flow._agent_fault(f"o/r#{n + 2}", "x", "review", why), 0.0)
        self.assertEqual(self.bench_fact("x"), {})

    def test_an_attempt_and_its_failed_retry_count_once(self) -> None:
        self.t.review_agent.answers = [NO_VERDICT]
        flow = self.t.flow()
        flow.run_once()
        self.assertEqual(len(self.t.review_agent.seen), 2)
        self.assertEqual(len(self.bench_fact("scripted-reviewer")["faults"]), 1)  # type: ignore[arg-type]

    def test_a_success_written_by_another_worker_is_not_overwritten_by_an_older_list(self) -> None:
        # Two workers share the bench record: one counts a fault while the other records a success. Without the
        # bench lock the fault's write is based on the list it read before the success, and the success is lost.
        flow = self.t.flow()
        self.ledger.create_ticket(TICKET, "o/r")
        self.ledger.record(EventKind.FACT, "bench:review:x", {"faults": [{"at": self.now[0], "ticket": "o/r#8"}]})
        path, reads = self.ledger.path, self.ledger.facts
        other = threading.Thread(target=self.other_worker_succeeds, args=(path,))

        def facts(ticket_id: str) -> dict[str, object]:
            found = reads(ticket_id)
            if ticket_id == "bench:review:x" and not other.is_alive() and other.ident is None:
                other.start()  # the other worker's success, while this one has read the list
                other.join(timeout=0.5)
            return found

        flow.ledger.facts = facts  # type: ignore[method-assign]
        flow._agent_fault(TICKET, "x", "review", "timeout")
        other.join(timeout=10)
        self.assertFalse(other.is_alive())
        flow.ledger.facts = reads  # type: ignore[method-assign]
        self.assertEqual(self.bench_fact("x")["faults"], [])  # the success waited for the fault: it has the last word

    @staticmethod
    def other_worker_succeeds(path: object) -> None:
        ledger = Ledger(str(path))
        try:
            TicketFlow._agent_ok(cast(Any, SimpleNamespace(ledger=ledger)), "x", "review")
        finally:
            ledger.close()


class AnalystBenchTest(Rounds):
    def test_analysts_without_an_answer_are_counted_and_a_benched_one_is_not_asked(self) -> None:
        flow = self.t.flow()
        self.ledger.create_ticket(TICKET, "o/r")
        for n in range(3):
            mark = max(e.seq for e in self.ledger.events())
            ticket = TICKET if n != 1 else "o/r#2"  # faults of two tickets
            self.ledger.record(EventKind.COST, ticket, {"stage": "analysis", "agent": "a1", "usd": 1.0})
            self.ledger.record(EventKind.GATE_DECISION, ticket, {"gate": "analysis", "decision": "no_answer",
                                                                 "agent": "a1", "note": "timeout: no answer"})
            self.ledger.record(EventKind.GATE_DECISION, ticket, {"gate": "analysis", "decision": "no_answer",
                                                                 "agent": "a2", "note": "quota: limit reached"})
            flow._analysts_ran(ticket, mark, answered=False)
            self.assertEqual(bool(flow._benched("a1", "analysis")), n == 2)
        self.assertEqual(flow._benched("a2", "analysis"), 0.0)  # out of quota is no fault

    def test_an_analyst_failing_twice_in_one_analysis_counts_once(self) -> None:
        flow = self.t.flow()
        self.ledger.create_ticket(TICKET, "o/r")
        mark = max(e.seq for e in self.ledger.events())
        for _ in range(3):
            self.ledger.record(EventKind.GATE_DECISION, TICKET, {"gate": "analysis", "decision": "no_answer",
                                                                 "agent": "a1", "note": "timeout: no answer"})
        flow._analysts_ran(TICKET, mark, answered=False)
        self.assertEqual(len(self.ledger.facts("bench:analysis:a1")["faults"]), 1)  # type: ignore[arg-type]

    def test_when_every_analyst_is_benched_the_ticket_waits_for_the_first_bench_end_and_counts_no_failure(
        self,
    ) -> None:
        flow, analyst = self.t.analysed([PASS])
        self.ledger.record(EventKind.FACT, "bench:analysis:analyst", {"until": self.now[0] + 5000})
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual(len(analyst.seen), 0)
        self.assertEqual(len(self.t.writer.started), 0)  # no work starts without its analysis
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_RESOURCE)
        self.assertEqual(self.ledger.ticket(TICKET).wake, f"at:{self.now[0] + 5000:.0f}")
        self.assertNotIn("analysis_failures", self.ledger.facts(TICKET))

    def test_a_benched_analyst_is_skipped(self) -> None:
        flow, analyst = self.t.analysed([PASS])
        other = ScriptedReviewer("analyst-family", [PASS], name="other-analyst")
        flow.analysts = [analyst, other]
        self.ledger.record(EventKind.FACT, "bench:analysis:analyst", {"until": self.now[0] + 100})
        flow.run_once()
        self.assertEqual(len(analyst.seen), 0)
