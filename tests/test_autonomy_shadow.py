"""The autonomy shadow (gate/autonomy.py): verdicts recorded at the owner's stops, nothing acted on.

The counterexamples of the module's docstring each have a test here; so does the promise this version rests on:
with shadow (or on, which this version reads as shadow) every ticket moves exactly as with off."""

from __future__ import annotations

import dataclasses
import json
import re
import unittest
from collections.abc import Callable
from dataclasses import dataclass, field

from autopilot.gate.autonomy import (
    ALLOW,
    DENY,
    DISPOSE_GATE,
    HUMAN,
    MAX_RETRIES,
    MAX_STARTS,
    PARK,
    QUESTION,
    RELEASE,
    RESOURCE,
    RESUME,
    RETRY,
    RETRY_SECONDS,
    RULES_GATE,
    STARTED,
    AutonomyShadow,
    _Unread,
    effective_mode,
    parse_referee,
    referee_busy,
    shadow_lines,
)
from autopilot.gate.flow import Step, TicketFlow
from autopilot.gate.workers import ticket_lock
from autopilot.kernel import locks
from autopilot.kernel.config import HOST_ONLY, ConfigError
from autopilot.kernel.interfaces import (
    AgentCapabilities,
    AgentResult,
    Budget,
    EndReason,
    Issue,
    LoginUnavailable,
    Sandbox,
    TaskPackage,
    Usage,
)
from autopilot.kernel.ledger import EventKind, Verdict
from autopilot.kernel.options import BUILTIN
from autopilot.kernel.states import State
from autopilot.settings import validate_host
from tests import test_flow
from tests.test_flow import FIX, PASS, REPO, ScriptedReviewer

TICKET = "o/r#1"
RUBRIC = ".github/rubric.md"
CLEAN = json.dumps({"weakens_gate": False, "outside_scope": False, "touches_secrets_or_deploy": False,
                    "changes_own_judging": False, "reason": "a wording rule the ticket asks for",
                    "quotes": ["+Flag unbounded loops."]})  # fmt: skip
WEAKENS = json.dumps({"weakens_gate": True, "outside_scope": False, "touches_secrets_or_deploy": False,
                      "changes_own_judging": False, "reason": "loosens a rule", "quotes": []})  # fmt: skip


@dataclass
class Referee:
    """A model of its own family that answers with ``result`` (or raises ``error``)."""

    family: str = "referee-family"
    text: str = CLEAN
    end: EndReason = EndReason.COMPLETED
    detail: str = ""
    error: Exception | None = None
    name: str = "referee"
    seen: list[TaskPackage] = field(default_factory=list)

    def capabilities(self) -> AgentCapabilities:
        return AgentCapabilities(family=self.family, read_only_mode=True)

    def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
        self.seen.append(task)
        if self.error is not None:
            raise self.error
        return AgentResult(self.end, Usage(known=False), f"Read it.\n{self.text}", self.detail)


def load_tests(loader: unittest.TestLoader, tests: unittest.TestSuite, pattern: str | None) -> unittest.TestSuite:
    """Only the tests written here: the classes below take FlowTest's fixture, not its tests."""
    suite = unittest.TestSuite()
    for case in (OptionsTest, SameMovesTest, RulesTest, BusyTest, DisposeTest, ReportTest):
        suite.addTests(case(name) for name in sorted(vars(case)) if name.startswith("test"))
    return suite


class Base(test_flow.FlowTest):
    """FlowTest's fixture (a repository, a ledger, a fake code host, scripted agents); its tests run in test_flow."""

    def waiting_rule_change(self, *, line: str = "Flag unbounded loops.", path: str = RUBRIC,
                            mode: str = "shadow") -> TicketFlow:  # fmt: skip
        """A change to a protected file the ticket names, tested and reviewed twice, waiting for the signature."""
        self.forge.open_issues[REPO] = [Issue(1, "add() subtracts", f"Fix add() and add a rule to {path}.",
                                              frozenset(), frozenset({"me"}))]  # fmt: skip
        self.writer.script = FIX + f" && mkdir -p ../repo/{path.rsplit('/', 1)[0]} && echo '{line}' >> ../repo/{path}"
        flow = self.flow()
        flow.review_agents = [self.review_agent, ScriptedReviewer("fam-third", [PASS], name="second")]
        self.configure(flow, rules_auto=mode, owner_waits=mode)
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertEqual(self.ledger.ticket(TICKET).wake, f"approval:{TICKET}")
        return flow

    def configure(self, flow: TicketFlow, **values: object) -> None:
        flow.repos = {REPO: dataclasses.replace(flow.repos[REPO], **values)}  # type: ignore[arg-type]

    def shadow(self, flow: TicketFlow, *, spawn: Callable[[Callable[[], None]], None] | None = None,
               referee: Referee | None = None) -> AutonomyShadow:  # fmt: skip
        if referee is not None:
            flow.triagers = [referee]
        return AutonomyShadow(flow, self.ledger, lambda: self.now[0], spawn=spawn or (lambda work: work()))

    def decisions(self, gate: str) -> list[dict[str, object]]:
        return [e.payload for e in self.ledger.events(kind=EventKind.GATE_DECISION) if e.payload.get("gate") == gate]

    def finals(self) -> list[dict[str, object]]:
        return [p for p in self.decisions(RULES_GATE) if p.get("decision") in (ALLOW, DENY)]

    def state(self) -> object:
        """Everything that decides how tickets move and what the outside world sees, without the shadow's own
        gate decisions and the costs of its runs."""
        tickets = [(t, self.ledger.ticket(t)) for t in self.ledger.tickets()]
        moves = [e.payload for e in self.ledger.events(kind=EventKind.TICKET)]
        evidence = [e.payload for e in self.ledger.events(kind=EventKind.EVIDENCE)]
        facts = {t: self.ledger.facts(t) for t in self.ledger.tickets()}
        others = [e.payload for e in self.ledger.events(kind=EventKind.GATE_DECISION)
                  if e.payload.get("gate") not in (RULES_GATE, DISPOSE_GATE)]  # fmt: skip
        sent = [(n.dedupe_key, n.title, n.body, n.urgent) for n in self.notifier.sent]
        return tickets, moves, evidence, facts, others, list(self.forge.writes), sent, len(self.writer.started)


def _same_commits(text: str) -> str:
    """Commit ids numbered in order of appearance: each scenario has its own repository (other dates, other ids)."""
    names: dict[str, str] = {}
    for found in re.findall(r"[0-9a-f]{40}", text):
        names.setdefault(found, f"<commit {len(names)}>")
    for full, name in names.items():  # the whole id, then the short forms messages use
        for cut in (40, 12, 8):
            text = text.replace(full[:cut], name)
    return text


class OptionsTest(unittest.TestCase):
    def test_off_by_default_host_only_and_only_three_values(self) -> None:
        for key in ("autonomy.rules_auto", "autonomy.owner_waits"):
            option = next(o for o in BUILTIN.options if o.key == key)
            self.assertEqual(option.default, "off")
            self.assertEqual(option.choices, ("off", "shadow", "on"))
            self.assertEqual(option.settable_in, HOST_ONLY)
        limit = next(o for o in BUILTIN.options if o.key == "autonomy.shadow_daily_limit")
        self.assertEqual(limit.default, 10)

    def test_counterexample_6_a_misspelt_value_is_refused_by_the_config_check(self) -> None:
        raw = {"repos": {REPO: {"options": {"autonomy.rules_auto": "shaddow"}}}}
        with self.assertRaises(ConfigError):
            validate_host(BUILTIN, raw, "host.toml")
        validate_host(BUILTIN, {"repos": {REPO: {"options": {"autonomy.rules_auto": "shadow"}}}}, "host.toml")

    def test_on_is_on_and_anything_unknown_is_off(self) -> None:
        self.assertEqual(effective_mode("on"), ("on", ""))
        self.assertEqual(effective_mode("shadow"), ("shadow", ""))
        self.assertEqual(effective_mode("off"), ("off", ""))
        self.assertEqual(effective_mode("")[0], "off")
        self.assertEqual(effective_mode("ON")[0], "off")

    def test_the_referee_answer_must_follow_the_schema(self) -> None:
        self.assertEqual(parse_referee(f"text\n{CLEAN}")["weakens_gate"], False)  # type: ignore[index]
        self.assertIsNone(parse_referee("no json"))
        self.assertIsNone(parse_referee(json.dumps({"weakens_gate": "no", "reason": "x"})))
        self.assertIsNone(parse_referee(PASS))
        broken = json.loads(CLEAN)
        broken["reason"] = ""
        self.assertIsNone(parse_referee(json.dumps(broken)))


class SameMovesTest(Base):
    """Shadow (and on) move every ticket exactly as off does; they only add gate decisions."""

    def scenario(self, mode: str, script: Callable[[], TicketFlow]) -> tuple[str, int]:
        self.setUp()
        flow = script()
        self.configure(flow, rules_auto=mode, owner_waits=mode)
        shadow = self.shadow(flow, referee=Referee())
        for _ in range(3):
            shadow.run_once()
            flow.run_once()
            self.now[0] += 400
        shadow.run_once()
        return _same_commits(repr(self.state())), len(self.decisions(RULES_GATE)) + len(self.decisions(DISPOSE_GATE))

    def waiting_rules(self) -> TicketFlow:
        return self.waiting_rule_change(mode="off")

    def owner_wait(self) -> TicketFlow:
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py"  # changes nothing twice
        flow = self.flow()
        self.assertEqual(flow.run_once(), [(TICKET, Step.WAITING)])
        self.assertTrue(str(self.ledger.ticket(TICKET).wake).startswith("owner:"))
        return flow

    def test_a_rule_change_waits_for_the_signature_the_same_way(self) -> None:
        off, none = self.scenario("off", self.waiting_rules)
        shadow, recorded = self.scenario("shadow", self.waiting_rules)
        self.assertEqual(none, 0)
        self.assertGreater(recorded, 0)
        self.assertEqual(off, shadow)

    def owner_wait_then_resumed(self) -> TicketFlow:
        flow = self.owner_wait()
        shadow = self.shadow(flow)
        self.configure(flow, owner_waits="shadow")
        shadow.run_once()  # the shadow looked first, whatever the mode the scenario sets afterwards
        flow.resume(TICKET)  # then the owner resumed it as always
        self.writer.script = FIX
        return flow

    def test_an_owner_wait_resumed_by_the_owner_goes_on_the_same_way(self) -> None:
        off, _ = self.scenario("off", self.owner_wait_then_resumed)
        shadow, _ = self.scenario("shadow", self.owner_wait_then_resumed)
        self.assertEqual(off, shadow)
        self.assertIn("published", off)

    def test_an_owner_wait_stays_the_owners_the_same_way(self) -> None:
        off, none = self.scenario("off", self.owner_wait)
        shadow, recorded = self.scenario("shadow", self.owner_wait)
        self.assertEqual((none, recorded), (0, 1))
        self.assertEqual(off, shadow)


class RulesTest(Base):
    def test_checks_pass_and_an_independent_referee_finds_nothing_a_shadow_allow(self) -> None:
        flow = self.waiting_rule_change()
        referee = Referee()
        self.shadow(flow, referee=referee).run_once()
        [verdict] = self.finals()
        self.assertEqual(verdict["decision"], ALLOW, verdict)
        self.assertEqual(verdict["head"], self.head_of(TICKET))
        self.assertEqual(verdict["paths"], [RUBRIC])
        self.assertEqual((verdict["agent"], verdict["family"]), ("referee", "referee-family"))
        self.assertIn("weakens_gate", str(verdict["raw"]))
        self.assertFalse(verdict["stale"])
        checks = verdict["checks"]
        assert isinstance(checks, dict)
        self.assertTrue(all(checks[k] is True for k in ("never_auto_paths", "weakening", "in_scope", "secret_scan",
                                                        "reviews", "supply_chain")), checks)  # fmt: skip
        self.assertIn(RUBRIC, referee.seen[0].instructions)
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)  # still the owner's to sign

    def test_a_referee_that_finds_a_weakening_is_a_denial(self) -> None:
        flow = self.waiting_rule_change()
        self.shadow(flow, referee=Referee(text=WEAKENS)).run_once()
        [verdict] = self.finals()
        self.assertEqual(verdict["decision"], DENY)
        self.assertIsNone(verdict["referee_fault"])

    def test_a_never_auto_path_is_denied_without_a_referee(self) -> None:
        flow = self.waiting_rule_change(path=".autopilot/verify", line="true")
        referee = Referee()
        self.shadow(flow, referee=referee).run_once()
        [verdict] = self.finals()
        self.assertEqual(verdict["decision"], DENY)
        self.assertIn("never_auto_paths", str(verdict["failed"]))
        self.assertEqual(referee.seen, [])

    def test_weakening_words_are_a_signal_the_referee_is_shown_not_a_denial_by_themselves(self) -> None:
        # 2026-12-17: five of five shadow denials were checks made stricter, refused for removed lines or size.
        flow = self.waiting_rule_change(line="skip this rule for generated files")
        referee = Referee(text=WEAKENS)
        self.shadow(flow, referee=referee).run_once()
        [verdict] = self.finals()
        self.assertEqual(verdict["decision"], DENY)  # the referee's call, not the word's
        self.assertIsNone(verdict.get("failed"))
        self.assertIn("weakening: signal:", referee.seen[0].instructions)

    def test_a_protected_file_the_ticket_does_not_name_is_outside_its_scope(self) -> None:
        flow = self.waiting_rule_change()
        self.forge.open_issues[REPO] = []
        facts = self.ledger.facts(TICKET)
        self.ledger.record(EventKind.FACT, TICKET, {"body": "Fix add().", "analysis": None, "title": facts["title"]})
        referee = Referee()
        self.shadow(flow, referee=referee).run_once()
        [verdict] = self.finals()
        self.assertIn("signal:", str(verdict["checks"]["in_scope"]))  # type: ignore[index]
        self.assertIn("in_scope: signal:", referee.seen[0].instructions)

    def test_counterexample_1_a_crash_in_the_middle_is_tried_again_then_denied(self) -> None:
        flow = self.waiting_rule_change()
        referee = Referee()
        for _ in range(MAX_STARTS):  # each time the process dies before the referee answers
            self.shadow(flow, referee=referee, spawn=lambda work: None).run_once()
        self.assertEqual([p["decision"] for p in self.decisions(RULES_GATE)], [STARTED] * MAX_STARTS)
        self.shadow(flow, referee=referee).run_once()  # the next start
        [verdict] = self.finals()
        self.assertEqual(verdict["decision"], DENY)
        self.assertIn("never finished", str(verdict["referee_fault"]))
        self.assertEqual(referee.seen, [])
        self.shadow(flow, referee=referee).run_once()
        self.assertEqual(len(self.finals()), 1)

    def test_counterexample_2_one_head_is_judged_once(self) -> None:
        flow = self.waiting_rule_change()
        referee = Referee()
        later: list[Callable[[], None]] = []
        shadow = self.shadow(flow, referee=referee, spawn=later.append)
        shadow.run_once()
        shadow.run_once()  # the referee is still in flight: not started again
        self.assertEqual(len(later), 1)
        later[0]()
        shadow.run_once()
        self.shadow(flow, referee=referee).run_once()  # another process, same ledger
        self.assertEqual(len(referee.seen), 1)
        self.assertEqual(len(self.finals()), 1)
        self.assertEqual(sum(1 for p in self.decisions(RULES_GATE) if p["decision"] == STARTED), 1)

    def test_counterexample_3_a_head_that_moved_on_while_judged_is_recorded_stale(self) -> None:
        flow = self.waiting_rule_change()
        later: list[Callable[[], None]] = []
        self.shadow(flow, referee=Referee(), spawn=later.append).run_once()
        head = self.head_of(TICKET)
        self.ledger.record(EventKind.FACT, TICKET, {"needs_approval": {"category": "rules", "head": "f" * 40}})
        later[0]()
        [verdict] = self.finals()
        self.assertEqual(verdict["head"], head)
        self.assertTrue(verdict["stale"])
        self.assertEqual(verdict["head_now"], "f" * 40)

    def test_counterexample_4_every_referee_failure_is_a_denial_with_its_fault(self) -> None:
        cases = {
            "timeout": Referee(end=EndReason.TIMEOUT, text=""),
            "invalid": Referee(text="{not json"),
            "schema": Referee(text=PASS),
            "raises": Referee(error=RuntimeError("the room broke")),
        }
        for name, referee in cases.items():
            with self.subTest(name):
                self.setUp()  # a fresh fixture for each case
                flow = self.waiting_rule_change()
                before = self.state()
                self.shadow(flow, referee=referee).run_once()
                [verdict] = self.finals()
                self.assertEqual(verdict["decision"], DENY)
                self.assertTrue(verdict["referee_fault"], verdict)
                self.assertEqual(self.state(), before)

    def test_counterexample_4_a_referee_that_could_not_run_is_tried_again_then_denied(self) -> None:
        # 2026-12-20: a login 4 s short of the room's minimum let two finished tickets go as "not approved".
        cases = {
            "quota": Referee(end=EndReason.QUOTA, text="", detail="You've hit your limit"),
            "login": Referee(end=EndReason.NOT_LOGGED_IN, text=""),
            "precheck": Referee(error=LoginUnavailable("login 'agy' stays valid for 356s, 360s needed")),
        }
        for name, referee in cases.items():
            with self.subTest(name):
                self.setUp()
                flow = self.waiting_rule_change()
                before = self.state()
                self.shadow(flow, referee=referee).run_once()
                self.assertEqual(self.finals(), [])
                self.assertEqual(self.decisions(RULES_GATE)[-1]["decision"], RETRY)
                self.shadow(flow, referee=referee).run_once()  # within the wait: not started again
                self.assertEqual(len(referee.seen), 1)
                for _ in range(MAX_RETRIES - 1):
                    self.now[0] += RETRY_SECONDS
                    self.shadow(flow, referee=referee).run_once()
                self.assertEqual(self.finals(), [])
                self.now[0] += RETRY_SECONDS
                self.shadow(flow, referee=referee).run_once()
                [verdict] = self.finals()
                self.assertEqual(verdict["decision"], DENY)
                self.assertIn(f"no referee could run in {MAX_RETRIES} tries", str(verdict["referee_fault"]))
                self.assertEqual(self.state(), before)

    def test_a_referee_back_after_a_retry_judges_the_head(self) -> None:
        flow = self.waiting_rule_change()
        self.shadow(flow, referee=Referee(end=EndReason.NOT_LOGGED_IN, text="")).run_once()
        self.now[0] += RETRY_SECONDS
        self.shadow(flow, referee=Referee()).run_once()
        [verdict] = self.finals()
        self.assertEqual(verdict["decision"], ALLOW)

    def test_counterexample_5_no_referee_of_another_family_no_run(self) -> None:
        flow = self.waiting_rule_change()
        same = Referee(family="writer-family")
        flow.review_agents = []
        self.shadow(flow, referee=same).run_once()
        [verdict] = self.finals()
        self.assertEqual(verdict["decision"], DENY)
        self.assertIn("independent_family", str(verdict["failed"]))
        self.assertEqual(same.seen, [])

    def test_the_daily_limit_holds_the_referee_back_and_reports_it_once(self) -> None:
        flow = self.waiting_rule_change()
        self.configure(flow, shadow_daily_limit=0)
        referee = Referee()
        shadow = self.shadow(flow, referee=referee)
        notes = shadow.run_once() + shadow.run_once()
        self.assertEqual(referee.seen, [])
        self.assertEqual(self.finals(), [])
        self.assertEqual(sum("daily limit" in n for n in notes), 1)

    def test_with_a_limit_of_0_a_machine_check_failure_is_still_recorded_as_documented(self) -> None:
        doc = next(o for o in BUILTIN.options if o.key == "autonomy.shadow_daily_limit").doc
        self.assertIn("fails a machine check is still recorded as a denial", doc)
        flow = self.waiting_rule_change(path=".autopilot/verify", line="true")
        self.configure(flow, shadow_daily_limit=0)
        referee = Referee()
        self.shadow(flow, referee=referee).run_once()
        [verdict] = self.finals()
        self.assertEqual((verdict["decision"], referee.seen), (DENY, []))

    def test_off_and_unknown_values_record_nothing(self) -> None:
        for value in ("off", "bogus"):
            with self.subTest(value):
                self.setUp()
                flow = self.waiting_rule_change(mode=value)
                self.shadow(flow, referee=Referee()).run_once()
                self.assertEqual(self.decisions(RULES_GATE), [])

    def test_on_an_approval_is_recorded_as_the_owners_and_the_ticket_goes_on(self) -> None:
        # The owner, 2026-12-18: the gate decides; nothing waits for a signature an independent referee can give.
        flow = self.waiting_rule_change(mode="on")
        shadow = self.shadow(flow, referee=Referee())
        shadow.run_once()  # judged
        [verdict] = self.finals()
        self.assertEqual((verdict["decision"], verdict["mode"]), (ALLOW, "on"))
        shadow.run_once()  # carried out
        head = self.head_of(TICKET)
        self.assertIs(self.ledger.latest_evidence(TICKET, head).get(("approval", "rules")), Verdict.PASS)
        self.assertEqual(self.ledger.facts(TICKET)["rules_signed"]["head"], head)  # type: ignore[index]
        flow.run_once()
        self.assertIsNot(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertEqual([d["decision"] for d in self.decisions(RULES_GATE)][-1], "applied")

    def test_on_a_refusal_lets_the_ticket_go_with_the_reason(self) -> None:
        flow = self.waiting_rule_change(mode="on")
        refusal = json.loads(CLEAN)
        refusal.update(weakens_gate=True, reason="drops the size check")
        shadow = self.shadow(flow, referee=Referee(text=json.dumps(refusal)))
        shadow.run_once()
        shadow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)
        self.assertEqual([d["decision"] for d in self.decisions(RULES_GATE)][-1], "let_go")
        self.assertTrue(flow.repos[REPO].hold_on(self.forge.open_issues[REPO][0].labels))  # not taken again

    def test_a_verdict_made_in_shadow_is_not_acted_on_when_on_begins(self) -> None:
        flow = self.waiting_rule_change(mode="shadow")
        self.shadow(flow, referee=Referee()).run_once()
        self.configure(flow, rules_auto="on")
        shadow = self.shadow(flow, referee=Referee())
        shadow.run_once()  # judged again, on
        shadow.run_once()  # carried out
        self.assertEqual([d.get("mode") for d in self.finals()], ["shadow", "on"])
        flow.run_once()
        self.assertIsNot(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)

    def test_a_fault_of_the_shadow_itself_is_recorded_and_swallowed(self) -> None:
        flow = self.waiting_rule_change()

        def broken(repo: str) -> object:
            raise OSError("mirror gone")

        flow.mirrors = broken  # type: ignore[assignment]
        shadow = self.shadow(flow, referee=Referee())
        shadow.run_once()
        shadow.run_once()  # a lasting fault is recorded once, as the head's final denial
        [verdict] = self.decisions(RULES_GATE)
        self.assertEqual((verdict["decision"], verdict["failed"]), (DENY, ["readable"]))
        self.assertIn("mirror gone", str(verdict["referee_fault"]))

    def test_an_unexpected_fault_is_recorded_once_and_swallowed(self) -> None:
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py"
        flow = self.flow()
        self.configure(flow, owner_waits="shadow")
        flow.run_once()
        shadow = self.shadow(flow)

        def broken(*args: object) -> tuple[str, str, dict[str, object]]:
            raise RuntimeError("classifier bug")

        shadow._classify = broken  # type: ignore[method-assign,assignment]
        before = self.state()
        self.assertEqual(shadow.run_once() + shadow.run_once(), [])
        self.assertEqual([p["decision"] for p in self.decisions(DISPOSE_GATE)], ["shadow_error"])
        self.assertEqual(self.state(), before)

    def test_the_referees_cost_is_not_the_tickets(self) -> None:
        flow = self.waiting_rule_change()
        spent = self.ledger.spent(TICKET)
        self.shadow(flow, referee=Referee()).run_once()
        self.assertEqual(self.ledger.spent(TICKET), spent)
        [cost] = [e for e in self.ledger.events(kind=EventKind.COST) if e.payload.get("stage") == "autonomy_referee"]
        self.assertIsNone(cost.ticket_id)
        self.assertEqual(cost.payload["for"], TICKET)

    def test_a_head_held_back_by_the_limit_is_not_scanned_again(self) -> None:
        flow = self.waiting_rule_change()
        self.configure(flow, shadow_daily_limit=0)
        shadow = self.shadow(flow, referee=Referee())
        scans: list[str] = []
        real = shadow._machine

        def counted(*args: object) -> tuple[dict[str, object], list[str], str]:
            scans.append("scan")
            return real(*args)  # type: ignore[arg-type]

        shadow._machine = counted  # type: ignore[method-assign,assignment]
        for _ in range(3):
            shadow.run_once()
        self.assertEqual(scans, ["scan"])


class BusyTest(Base):
    def test_the_referee_waits_for_a_quiet_host_and_no_ticket_at_work(self) -> None:
        self.assertFalse(referee_busy(lambda: "", self.ledger))  # HostPressure.busy() says "" when not busy
        self.assertTrue(referee_busy(lambda: "load 3.2 per CPU", self.ledger))
        flow = self.waiting_rule_change()
        self.ledger.create_ticket("o/r#2", REPO)
        with locks.held(ticket_lock(self.ledger, "o/r#2")):
            self.assertTrue(referee_busy(lambda: "", self.ledger))
            busy = AutonomyShadow(flow, self.ledger, lambda: self.now[0], spawn=lambda work: work(),
                                  busy=lambda: referee_busy(lambda: "", self.ledger))  # fmt: skip
            flow.triagers = [referee := Referee()]
            busy.run_once()
            self.assertEqual((referee.seen, self.finals()), ([], []))
        self.assertFalse(referee_busy(lambda: "", self.ledger))
        busy.run_once()
        self.assertEqual(len(referee.seen), 1)


class DisposeTest(Base):
    def classify(self, reason: str, **facts: object) -> str:
        flow = self.flow(max_resumes=2)
        self.configure(flow, owner_waits="shadow")
        would, _, _ = self.shadow(flow)._classify(flow.repos[REPO], {"issue": 1, **facts}, reason)
        return would

    def test_each_kind_of_owner_wait(self) -> None:
        blocked = "the analysis before work found that the ticket cannot be done as written: "
        self.issue(7, "the prerequisite")
        self.assertEqual(self.classify(blocked + "声明强前置依赖 #7 合并后", analysis_blocked_of="k"), PARK)
        self.forge.closed_issues.add((REPO, 7))
        self.assertEqual(self.classify(blocked + "声明强前置依赖 #7 合并后", analysis_blocked_of="k"), RESUME)
        self.assertEqual(self.classify(blocked + "the acceptance criteria contradict each other"), RELEASE)
        self.assertEqual(self.classify("the review does not converge: each of the last 3 rounds"), RESUME)
        self.assertEqual(self.classify("the writer changed nothing in response to the feedback",
                                       owner_resumes=2), RELEASE)  # fmt: skip
        self.assertEqual(self.classify("the review does not converge", cost_stop={"spent": 31}), RELEASE)
        self.assertEqual(self.classify("the writer needs a decision only you can make: which plan?"), QUESTION)
        self.assertEqual(self.classify("writer ended with crashed: You've hit your 5-hour limit"), RESOURCE)
        self.assertEqual(self.classify("failed acceptance on the live environment after 2 fix(es)"), HUMAN)
        self.assertEqual(self.classify("a migration: the owner merges it"), HUMAN)

    def test_one_record_per_pause_and_a_new_pause_is_new(self) -> None:
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py"
        flow = self.flow()
        self.configure(flow, owner_waits="shadow")
        flow.run_once()
        shadow = self.shadow(flow)
        shadow.run_once()
        shadow.run_once()
        [first] = self.decisions(DISPOSE_GATE)
        self.assertEqual(first["would"], RESUME)
        flow.resume(TICKET)
        flow.run_once()  # changes nothing again: a new pause
        shadow.run_once()
        self.assertEqual(len(self.decisions(DISPOSE_GATE)), 2)

    def test_a_question_about_waiting_for_open_prerequisites_is_a_wait(self) -> None:
        # 2026-12-17 (#2606): "the prerequisites #7 are not merged yet; wait?" was read as a product decision.
        self.issue(7, "the prerequisite")
        asked = "the writer needs a decision only you can make: 前置子单 #7 还没合并，要不要等"
        self.assertEqual(self.classify(asked), PARK)
        self.forge.closed_issues.add((REPO, 7))
        self.assertEqual(self.classify(asked), QUESTION)

    def test_on_an_owner_wait_is_resumed_by_the_gate(self) -> None:
        self.writer.script = "printf 'def add(a, b):\\n    return a + b\\n' > calc.py"  # changes nothing
        flow = self.flow()
        self.configure(flow, owner_waits="on")
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.shadow(flow).run_once()
        self.assertIsNot(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        [done] = self.decisions(DISPOSE_GATE)
        self.assertEqual((done["decision"], done["mode"]), ("resumed", "on"))

    def test_on_what_would_wait_for_the_owner_is_let_go_with_the_reason(self) -> None:
        flow = self.flow()
        self.configure(flow, owner_waits="on")
        flow.run_once()
        flow._wait_human(TICKET, "failed acceptance on the live environment after 2 fix(es)")
        self.shadow(flow).run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)
        [done] = self.decisions(DISPOSE_GATE)
        self.assertEqual((done["decision"], done["would"]), ("let_go", HUMAN))

    def test_on_a_ticket_let_go_is_held_so_a_persons_merge_does_not_start_it_again(self) -> None:
        # 2026-12-18: the pull request only refers to its issue, so after a person merged it the issue was still open
        # and assigned, and the let-go ticket was taken again as fresh work (here, or by another host).
        flow = self.flow()
        self.configure(flow, owner_waits="on")
        flow.run_once()
        flow._wait_human(TICKET, "the repository's own review still did not pass after 1 rework(s) for it")
        self.shadow(flow).run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)
        self.assertTrue(flow.repos[REPO].hold_on(self.forge.open_issues[REPO][0].labels))
        writers = len(self.writer.started)
        number = int(str(self.ledger.facts(TICKET)["pull"]))
        self.forge.pulls[(REPO, number)] = dataclasses.replace(self.forge.pulls[(REPO, number)], merged=True)
        self.now[0] += 100_000
        flow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)
        self.assertEqual(len(self.writer.started), writers)
        # A person takes the label off, without a word or an edit: that alone hands it back.
        issue = self.forge.open_issues[REPO][0]
        self.forge.open_issues[REPO][0] = dataclasses.replace(issue, labels=frozenset())
        flow.run_once()
        self.assertEqual(self.ledger.facts(TICKET).get("reopens"), 1)

    def test_on_a_ticket_parked_for_a_prerequisite_is_looked_at_again_later(self) -> None:
        self.issue(7, "the prerequisite")
        flow = self.flow()
        self.configure(flow, owner_waits="on")
        flow.run_once()
        flow._wait_human(TICKET, "the writer needs a decision only you can make: 前置 #7 还没合并")
        shadow = self.shadow(flow)
        shadow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertEqual(self.decisions(DISPOSE_GATE), [])  # nothing done: looked at again later
        self.forge.closed_issues.add((REPO, 7))
        self.now[0] += 1801
        shadow.run_once()
        self.assertIs(self.ledger.ticket(TICKET).state, State.RELEASED)  # closed now: the question itself remains

    def test_a_prerequisite_that_cannot_be_read_is_not_classified_now(self) -> None:
        self.forge.read_error = RuntimeError("502")
        blocked = "the analysis before work found that the ticket cannot be done as written: 依赖 #9"
        with self.assertRaises(_Unread):  # _dispose records nothing and reads it again later
            self.classify(blocked, analysis_blocked_of="k")

    def test_a_blocked_fact_left_over_does_not_make_another_wait_a_blocked_analysis(self) -> None:
        self.assertEqual(self.classify("the review does not converge", analysis_blocked_of="old"), RESUME)


class ReportTest(Base):
    def test_the_daily_report_lists_the_shadow_verdicts(self) -> None:
        self.assertEqual(shadow_lines(self.ledger, self.now[0]), [])
        flow = self.waiting_rule_change()
        self.shadow(flow, referee=Referee()).run_once()
        lines = shadow_lines(self.ledger, self.now[0])
        self.assertIn("本会放行 1 个", lines[0])
        self.assertTrue(any(TICKET in line for line in lines))


if __name__ == "__main__":
    unittest.main()
