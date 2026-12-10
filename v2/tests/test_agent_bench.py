"""A reviewer or analyst that fails again and again is benched for a day in that role instead of being asked (and paid)
again on every pass (2026-12-09: one reviewer timed out 27 times in a row, about 46 USD). A benched agent is skipped
exactly like an agent out of quota: a stand-in may take its place, and a review the policy still needs waits."""

from __future__ import annotations

from autopilot.gate.flow import BENCH_SECONDS, Step
from autopilot.kernel.ledger import EventKind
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
        self.t.review_agent.answers = [NO_VERDICT]
        flow = self.t.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual(len(self.t.review_agent.seen), 2)  # the run and its one retry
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
        self.assertEqual(flow._agent_fault(TICKET, "x", "review", "timeout"), 0.0)
        self.now[0] += BENCH_SECONDS + 1  # the two before are older than a day
        self.assertEqual(flow._agent_fault(TICKET, "x", "review", "timeout"), 0.0)
        self.assertEqual(len(self.bench_fact("x")["faults"]), 1)  # type: ignore[arg-type]
        self.assertEqual(flow._agent_fault(TICKET, "x", "review", "timeout"), 0.0)
        until = flow._agent_fault(TICKET, "x", "review", "password=hunter2hunter2 timed out")
        self.assertEqual(until, self.now[0] + BENCH_SECONDS)
        self.assertEqual(flow._benched("x", "review"), until)
        self.assertEqual(flow._benched("x", "analysis"), 0.0)  # per role
        self.assertEqual(flow._benched("x"), until)  # any role
        self.assertNotIn("hunter2", str(self.benched()))
        self.assertEqual(self.bench_fact("x")["faults"], [])  # bounded: kept short, started over
        off = self.t.flow(bench_after_faults=0)
        for _ in range(5):
            self.assertEqual(off._agent_fault(TICKET, "y", "review", "timeout"), 0.0)
        self.assertEqual(self.bench_fact("y"), {})


class AnalystBenchTest(Rounds):
    def test_analysts_without_an_answer_are_counted_and_a_benched_one_is_not_asked(self) -> None:
        flow = self.t.flow()
        self.ledger.create_ticket(TICKET, "o/r")
        for n in range(3):
            mark = max(e.seq for e in self.ledger.events())
            self.ledger.record(EventKind.COST, TICKET, {"stage": "analysis", "agent": "a1", "usd": 1.0})
            self.ledger.record(EventKind.GATE_DECISION, TICKET, {"gate": "analysis", "decision": "no_answer",
                                                                 "agent": "a1", "note": "timeout: no answer"})
            self.ledger.record(EventKind.GATE_DECISION, TICKET, {"gate": "analysis", "decision": "no_answer",
                                                                 "agent": "a2", "note": "quota: limit reached"})
            flow._analysts_ran(TICKET, mark, answered=False)
            self.assertEqual(bool(flow._benched("a1", "analysis")), n == 2)
        self.assertEqual(flow._benched("a2", "analysis"), 0.0)  # out of quota is no fault

    def test_a_benched_analyst_is_skipped(self) -> None:
        flow, analyst = self.t.analysed([PASS])
        self.ledger.record(EventKind.FACT, "bench:analysis:analyst", {"until": self.now[0] + 100})
        flow.run_once()
        self.assertEqual(len(analyst.seen), 0)
