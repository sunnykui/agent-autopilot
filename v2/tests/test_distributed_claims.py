"""Two hosts watch one repository (gate/claims.py, SPEC §4.5): each ticket is worked by one of them, a merge on the
host without the acceptance is handed to the host with it, and finished tickets leave no claim behind.

Two independent flows and ledgers share one code host (a FakeForge): ``vps1`` runs the acceptance, ``vps2`` hands
its merged tickets off."""

from __future__ import annotations

import dataclasses
import json
import unittest

from autopilot.gate.acceptance import Acceptance, AcceptSpec
from autopilot.gate.claims import (
    CLAIMED,
    HEARTBEAT_SECONDS,
    LEASE_SECONDS,
    MERGED,
    SKEW_SECONDS,
    Claim,
    ClaimBook,
    decode,
)
from autopilot.gate.flow import Limits, Step, TicketFlow
from autopilot.gate.workers import ticket_lock
from autopilot.kernel import locks
from autopilot.kernel.interfaces import CheckState, ClaimRef, IssueView, PullRequest
from autopilot.kernel.ledger import EventKind, LedgerError
from autopilot.kernel.states import State
from autopilot.plugins.fakes import FakeNotifier
from tests import test_flow
from tests.test_flow import REPO
from tests.test_routines import FakeOwner

TICKET = f"{REPO}#1"


class TwoHosts(unittest.TestCase):
    def setUp(self) -> None:
        self.one = self.host()
        self.two = self.host()
        self.forge = self.one.forge
        self.two.forge = self.forge  # one code host for both
        self.flow1 = self.flow(self.one, "vps1", delivers=True)
        self.flow2 = self.flow(self.two, "vps2", handoff=True)

    def host(self) -> test_flow.FlowTest:
        h = test_flow.FlowTest("test_issue_to_merge")
        h.setUp()
        self.addCleanup(h.doCleanups)
        return h

    def flow(self, h: test_flow.FlowTest, name: str, *, delivers: bool = False, handoff: bool = False) -> TicketFlow:
        flow = h.flow()
        flow.claims = ClaimBook(self.forge, name, clock=lambda: h.now[0])
        flow.repos = {REPO: dataclasses.replace(flow.repos[REPO], delivers=delivers, handoff=handoff)}
        return flow

    def later(self, seconds: float) -> None:
        self.one.now[0] += seconds
        self.two.now[0] += seconds

    def claim(self, number: int = 1) -> Claim | None:
        ref = self.forge.claims.get((REPO, number))
        return decode(REPO, number, ref) if ref is not None else None

    def merge_on(self, h: test_flow.FlowTest, flow: TicketFlow) -> None:
        self.forge.checks[(REPO, h.head_of(TICKET))] = CheckState.PASSED
        flow.run_once()

    def acceptance(self, **more: object) -> tuple[Acceptance, FakeOwner]:
        owner = FakeOwner()
        spec = AcceptSpec("accept", interval=600, max_failures=2, **more)  # type: ignore[arg-type]
        return Acceptance(self.one.ledger, owner, {REPO: spec}, FakeNotifier(), clock=lambda: self.one.now[0],
                          slots=2), owner  # fmt: skip

    def accept_round(self, acceptance: Acceptance, owner: FakeOwner, **summary: object) -> str:
        self.later(601)
        acceptance.run_once()
        owner.results["accept"] = 0
        owner.files["accept"] = {"summary.json": json.dumps(summary)}
        notes = " ".join(acceptance.run_once())
        owner.results.pop("accept")
        return notes


class MalformedSummaryTest(TwoHosts):
    def test_a_summary_whose_passed_issues_are_not_a_list_decides_nothing_and_does_not_stop_acceptance(self) -> None:
        # 2026-12-09 review: a number crashed every pass; a string was read digit by digit ("12" -> #1 and #2).
        self.assertEqual(self.flow1.run_once(), [(TICKET, Step.PUBLISHED)])
        self.forge.checks[(REPO, self.one.head_of(TICKET))] = CheckState.PASSED
        self.flow1.run_once()
        acceptance, owner = self.acceptance()
        for odd in (1, "12"):
            self.assertNotIn("accepted", self.accept_round(acceptance, owner, passedIssues=odd))
        self.assertIs(self.one.ledger.ticket(TICKET).state, State.MERGED)


class OneHostPerTicketTest(TwoHosts):
    def test_the_first_host_to_claim_works_it_and_the_other_never_touches_it(self) -> None:
        self.assertEqual(self.flow1.run_once(), [(TICKET, Step.PUBLISHED)])
        claim = self.claim()
        assert claim is not None
        self.assertEqual((claim.host, claim.state), ("vps1", CLAIMED))
        self.assertEqual(self.flow2.run_once(), [])
        with self.assertRaises(LedgerError):
            self.two.ledger.ticket(TICKET)  # vps2 never even made a ticket of it
        self.assertEqual(self.two.writer.started, [])

    def test_a_claim_race_has_one_winner_and_the_loser_turns_away_cleanly(self) -> None:
        cfg = self.flow1.repos[REPO]
        assert self.flow1.claims is not None and self.flow2.claims is not None
        self.flow1.claims.new_pass()
        self.flow1.claims.of(REPO)  # vps1 read the claims: none yet
        self.flow2.claims.new_pass()
        self.assertTrue(self.flow2._claim_remote(cfg, 1))  # vps2 wins meanwhile
        self.assertFalse(self.flow1._claim_remote(cfg, 1))  # vps1's compare-and-swap fails: it turns away
        claim = self.claim()
        assert claim is not None
        self.assertEqual(claim.host, "vps2")

    def test_tickets_worked_before_claims_are_claimed_and_kept(self) -> None:
        book = self.flow1.claims
        self.flow1.claims = None
        self.flow1.run_once()  # one host, as before
        self.assertIsNone(self.claim())
        self.flow1.claims = book
        self.flow1.run_once()  # the claims are on: its ticket in work is claimed for it
        claim = self.claim()
        assert claim is not None
        self.assertEqual(claim.host, "vps1")
        self.flow2.run_once()
        self.assertEqual(self.two.writer.started, [])

    def test_the_heartbeat_keeps_a_waiting_ticket_from_being_taken(self) -> None:
        self.flow1.run_once()
        first = self.claim()
        assert first is not None
        for _ in range(int(LEASE_SECONDS / HEARTBEAT_SECONDS) + 2):
            self.later(HEARTBEAT_SECONDS)
            self.flow1.run_once()
            self.flow2.run_once()
        claim = self.claim()
        assert claim is not None
        self.assertEqual(claim.host, "vps1")
        self.assertGreater(claim.heartbeat_at, first.heartbeat_at)
        self.assertEqual(self.two.writer.started, [])

    def test_open_work_of_the_other_host_counts_against_the_repository_allowance(self) -> None:
        self.one.issue(2, "mul() adds")
        self.flow2.repos = {REPO: dataclasses.replace(self.flow2.repos[REPO], limits=Limits(
            max_published_open=1, max_writer_runs=4))}  # fmt: skip
        self.flow1.run_once()  # vps1 has #1
        self.flow2.run_once()  # vps2 would take #2, but vps1's open work fills the allowance of one
        self.assertIsNone(self.claim(2))


class LoadedHostTest(TwoHosts):
    def test_a_loaded_host_with_work_leaves_new_issues_to_the_free_peer(self) -> None:
        # 2026-12-08: a loaded or draining host kept claiming and the idle peer got nothing. Nothing already
        # claimed is let go (that would count as a reopen); new issues are just not taken.
        self.one.issue(2, "second")
        cfg1, cfg2 = self.flow1.repos[REPO], self.flow2.repos[REPO]
        self.flow1.limits = dataclasses.replace(self.flow1.limits, slots=4)
        assert self.flow1.claims is not None and self.flow2.claims is not None
        self.flow1.claims.new_pass()
        self.assertEqual(self.flow1.intake(cfg1), TICKET)
        self.flow1.pressure = lambda: "a new version of the gate is being installed"
        self.flow1.claims.new_pass()
        self.assertIsNone(self.flow1.intake(cfg1))  # busy with work: takes nothing new
        self.flow2.claims.new_pass()
        self.assertEqual(self.flow2.intake(cfg2), f"{REPO}#2")  # the free peer does
        self.flow1.pressure = lambda: ""
        self.assertIs(self.one.ledger.ticket(TICKET).state, State.CLAIMED)  # its own work stays its own

    def test_an_idle_loaded_host_still_takes_work(self) -> None:
        self.flow1.pressure = lambda: "the host is busy: load 9.0 on 4 CPUs"
        cfg1 = self.flow1.repos[REPO]
        assert self.flow1.claims is not None
        self.flow1.claims.new_pass()
        self.assertEqual(self.flow1.intake(cfg1), TICKET)  # no work here: the load is someone else's


class HandOffTest(TwoHosts):
    def test_a_merge_on_the_worker_is_accepted_and_closed_by_the_acceptance_host(self) -> None:
        self.assertEqual(self.flow2.run_once(), [(TICKET, Step.PUBLISHED)])  # vps2 claims and works it
        self.merge_on(self.two, self.flow2)
        self.assertIs(self.two.ledger.ticket(TICKET).state, State.CLOSED)  # finished there ...
        self.assertNotIn((REPO, 1), self.forge.closed_issues)  # ... without closing the issue
        decisions = [e.payload.get("decision") for e in self.two.ledger.events(kind=EventKind.GATE_DECISION)]
        self.assertIn("handed_off_to_acceptance", decisions)
        claim = self.claim()
        assert claim is not None
        self.assertEqual((claim.host, claim.state), ("vps2", MERGED))
        self.assertTrue(claim.merge_sha.startswith("merge-of-"))
        self.flow1.run_once()  # vps1 adopts it as merged
        self.assertIs(self.one.ledger.ticket(TICKET).state, State.MERGED)
        facts = self.one.ledger.facts(TICKET)
        self.assertEqual((facts["merge_sha"], facts["issue"], facts["adopted_from"]), (claim.merge_sha, 1, "vps2"))
        self.assertEqual(self.one.writer.started, [])
        acceptance, owner = self.acceptance()
        self.assertIn("#1 accepted", self.accept_round(acceptance, owner, passedIssues=[1]))
        self.forge.closed_issues.add((REPO, 1))  # the owner's acceptance command closed it (its receipt)
        self.assertIs(self.one.ledger.ticket(TICKET).state, State.CLOSED)
        self.flow1.run_once()
        self.assertIsNone(self.claim())  # finished: no claim is left behind
        self.later(10_000)
        self.flow1.run_once()
        self.flow2.run_once()  # the issue is still open in the fake's listing: neither host takes it again
        self.assertIs(self.one.ledger.ticket(TICKET).state, State.CLOSED)

    def test_a_failed_acceptance_is_fixed_on_the_acceptance_host_which_takes_the_claim(self) -> None:
        self.flow2.run_once()
        self.merge_on(self.two, self.flow2)
        self.flow1.run_once()
        acceptance, owner = self.acceptance(max_fix_forwards=1)
        notes = self.accept_round(acceptance, owner, passedIssues=[], failedIssues={"1": "the total is wrong"})
        self.assertIn("sent back to work", notes)
        self.assertIs(self.one.ledger.ticket(TICKET).state, State.RUNNING)
        self.flow1.run_once()  # the claim becomes vps1's, and vps1 works the fix
        claim = self.claim()
        assert claim is not None
        self.assertEqual((claim.host, claim.state), ("vps1", CLAIMED))
        self.assertEqual(len(self.one.writer.started), 1)
        self.later(10_000)
        self.flow2.run_once()
        self.assertIs(self.two.ledger.ticket(TICKET).state, State.CLOSED)  # vps2 stays out of it
        self.assertEqual(len(self.two.writer.started), 1)

    def test_a_restart_between_the_claim_and_the_finish_hands_off_once(self) -> None:
        self.flow2.run_once()
        real = self.flow2._hand_off
        moves: list[str] = []

        def crash_after_claim(ticket: str) -> Step:
            assert self.flow2.claims is not None
            claim = self.flow2.claims.of(REPO).get(1)
            facts = self.two.ledger.facts(ticket)
            self.flow2.claims.hand_off(claim, REPO, 1, int(str(facts["pull"])), str(facts["merge_sha"]))
            moves.append("claimed")
            return Step.IDLE  # the gate stopped here: the claim says merged, the ticket was not walked to the end

        self.flow2._hand_off = crash_after_claim  # type: ignore[method-assign]
        self.merge_on(self.two, self.flow2)
        self.assertEqual(moves, ["claimed"])
        self.assertIs(self.two.ledger.ticket(TICKET).state, State.MERGED)
        self.flow2._hand_off = real  # type: ignore[method-assign]
        before = self.claim()
        self.flow2.run_once()
        self.assertIs(self.two.ledger.ticket(TICKET).state, State.CLOSED)
        after = self.claim()
        assert before is not None and after is not None
        self.assertEqual(before.oid, after.oid)  # not written again


class LeaseTest(TwoHosts):
    def test_a_host_that_stopped_long_ago_is_taken_over(self) -> None:
        now = int(self.one.now[0])
        dead = Claim("vps2", REPO, 1, CLAIMED, now - LEASE_SECONDS - 60, now - LEASE_SECONDS - 60)
        self.forge.claims[(REPO, 1)] = ClaimRef("f" * 40, dead.text())
        self.assertEqual(self.flow1.run_once(), [(TICKET, Step.PUBLISHED)])
        claim = self.claim()
        assert claim is not None
        self.assertEqual(claim.host, "vps1")
        decisions = [e.payload.get("decision") for e in self.one.ledger.events(kind=EventKind.GATE_DECISION)]
        self.assertIn("taken_over", decisions)

    def test_a_fresh_claim_or_a_stale_one_with_an_open_pull_request_is_left_alone(self) -> None:
        self.flow2.run_once()  # vps2 works #1 and opens its pull request
        assert self.flow2.claims is not None
        self.later(LEASE_SECONDS + 60)  # then vps2 stops renewing
        self.flow1.run_once()
        claim = self.claim()
        assert claim is not None
        self.assertEqual(claim.host, "vps2")  # its pull request is open: not taken over
        self.assertEqual(self.one.writer.started, [])

    def test_a_released_ticket_leaves_no_claim(self) -> None:
        self.flow1.run_once()
        self.assertIsNotNone(self.claim())
        self.forge.threads[(REPO, 1)] = IssueView(1, "t", "b", "closed")  # its issue was closed
        self.flow1.run_once()
        self.assertIs(self.one.ledger.ticket(TICKET).state, State.RELEASED)
        self.assertIsNone(self.claim())

    def test_a_host_whose_claim_was_taken_stops_and_asks_the_owner(self) -> None:
        self.flow1.run_once()
        now = int(self.one.now[0])
        other = Claim("vps2", REPO, 1, CLAIMED, now, now)
        self.forge.claims[(REPO, 1)] = ClaimRef("e" * 40, other.text())  # vps2 took it while vps1 was cut off
        self.forge.checks.pop((REPO, self.one.head_of(TICKET)), None)
        self.flow1.run_once()
        self.assertIs(self.one.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        reasons = [str(e.payload.get("reason", "")) for e in self.one.ledger.events(kind=EventKind.TICKET)]
        self.assertIn("host vps2 claims this ticket too", reasons[-1])


class SingleHostTest(unittest.TestCase):
    def test_without_a_host_id_no_claim_is_read_or_written(self) -> None:
        h = test_flow.FlowTest("test_issue_to_merge")
        h.setUp()
        self.addCleanup(h.doCleanups)
        h.forge.claim_error = AssertionError("claims read in single-host mode")
        self.assertEqual(h.flow().run_once(), [(TICKET, Step.PUBLISHED)])
        self.assertEqual(h.forge.claims, {})


class ConfigTest(unittest.TestCase):
    def build(self, gate_extra: str, repo_extra: str) -> object:
        import tempfile
        from pathlib import Path

        from autopilot import wiring

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        v2 = Path(__file__).resolve().parent.parent
        host = root / "host.toml"
        host.write_text(
            "[gate]\n"
            f'ledger = "{root}/ledger.db"\nmirrors = "{root}/mirrors"\n{gate_extra}'
            f'forge = {{ plugin = "autopilot.plugins.forge_github:GitHubForge", token_file = "{root}/t" }}\n'
            'isolation = { plugin = "autopilot.plugins.isolation_local:LocalIsolation" }\n'
            f'notifier = {{ plugin = "autopilot.plugins.notify_log:LogNotifier", path = "{root}/notices.log" }}\n'
            '[team]\nwriter = "claude"\nreviewers = ["codex"]\n'
            f'agents = "{v2 / "install" / "agents.example.toml"}"\n'
            '[repos."o/r".options]\n"intake.assignee" = "me"\n' + repo_extra
        )
        return wiring.build(host)

    def test_a_handoff_host_hands_acceptance_off_and_runs_none_itself(self) -> None:
        from autopilot.kernel.config import ConfigError

        handoff = '[repos."o/r".acceptance]\nhandoff = true\ne2e_specs = ["web/e2e/**/*.spec.ts"]\n'
        gate = self.build('host_id = "vps2"\n', handoff)
        flow = gate.flow  # type: ignore[attr-defined]
        self.assertEqual(flow.claims.host, "vps2")
        cfg = flow.repos[REPO]
        self.assertTrue(cfg.handoff)
        self.assertFalse(cfg.delivers)
        self.assertTrue(cfg.e2e_rules.on)  # the writers still add the specs the acceptance host runs
        self.assertIsNone(gate.acceptance)  # type: ignore[attr-defined]
        self.assertIsNone(self.build("", "").flow.claims)  # type: ignore[attr-defined]
        with self.assertRaises(ConfigError):
            self.build("", handoff)  # nobody would accept: a host id (shared claims) is needed
        with self.assertRaises(ConfigError):
            self.build('host_id = "VPS 2"\n', "")
        with self.assertRaises(ValueError):
            from autopilot.gate.acceptance import parse

            parse({"handoff": True, "command": "accept"}, "x")


class ReviewFixesTest(TwoHosts):
    """What an outside review of the claims found (2026-12-08), each pinned."""

    def take_away(self, host: str = "vps2") -> Claim:
        now = int(self.one.now[0])
        other = Claim(host, REPO, 1, CLAIMED, now, now)
        self.forge.claims[(REPO, 1)] = ClaimRef("e" * 40, other.text())
        return decode(REPO, 1, self.forge.claims[(REPO, 1)])

    def test_a_stop_a_busy_worker_blocked_is_tried_again(self) -> None:
        self.flow1.run_once()
        self.take_away()
        self.forge.checks.pop((REPO, self.one.head_of(TICKET)), None)
        with locks.held(ticket_lock(self.one.ledger, TICKET), wait=0):  # a worker of vps1 is at the ticket
            self.flow1.run_once()
        self.assertIsNot(self.one.ledger.ticket(TICKET).state, State.WAITING_HUMAN)
        self.assertIsNone(self.one.ledger.facts(TICKET).get("claimed_elsewhere"))  # not taken as done
        self.flow1.run_once()
        self.assertIs(self.one.ledger.ticket(TICKET).state, State.WAITING_HUMAN)

    def test_a_write_for_a_ticket_another_host_claimed_stops_before_it_happens(self) -> None:
        self.flow1.run_once()
        claim = self.take_away()
        cfg = self.flow1.repos[REPO]
        self.assertEqual(self.flow1._halt(TICKET, cfg), Step.WAITING)  # a worker's next write stops here
        self.assertEqual(self.one.ledger.facts(TICKET).get("claimed_elsewhere"), claim.oid)
        self.assertIsNone(self.flow1._halt(TICKET, cfg))  # stopped once for this claim: resumed, it goes on

    def test_a_claim_won_but_no_slot_free_is_given_back(self) -> None:
        from autopilot.kernel.ledger import SlotsFull

        real = self.one.ledger.move_ticket

        def full(ticket: str, to: State, **kw: object) -> object:
            if to is State.CLAIMED:
                raise SlotsFull("full")
            return real(ticket, to, **kw)  # type: ignore[arg-type]

        self.one.ledger.move_ticket = full  # type: ignore[method-assign,assignment]
        self.flow1.run_once()  # another process took the last slot between intake's count and its move
        self.assertIs(self.one.ledger.ticket(TICKET).state, State.ELIGIBLE)
        self.assertIsNone(self.claim())  # vps2 may take it now
        self.one.ledger.move_ticket = real  # type: ignore[method-assign]
        self.assertEqual(self.flow2.run_once(), [(TICKET, Step.PUBLISHED)])

    def test_a_forged_merged_claim_is_never_accepted_or_closed(self) -> None:
        now = int(self.one.now[0])
        forged = Claim("vps2", REPO, 1, MERGED, now, now, pull=9, merge_sha="abc")
        self.forge.claims[(REPO, 1)] = ClaimRef("d" * 40, forged.text())
        self.forge.pulls[(REPO, 9)] = PullRequest(9, "some-other-branch", "h", merged=True, base_branch="main",
                                                  merge_sha="abc")  # fmt: skip
        self.flow1.repos = {REPO: dataclasses.replace(self.flow1.repos[REPO], limits=Limits(
            max_published_open=0, max_writer_runs=4))}  # fmt: skip  # vps1 takes nothing new itself
        self.flow1.run_once()
        with self.assertRaises(LedgerError):
            self.one.ledger.ticket(TICKET)  # not adopted
        self.assertTrue(any("merged claim not taken" in n.title for n in self.one.notifier.sent))

    def test_heartbeats_from_the_future_and_odd_refs_hold_nothing(self) -> None:
        book = self.flow1.claims
        assert book is not None
        now = int(self.one.now[0])
        self.assertFalse(book.fresh(Claim("vps2", REPO, 1, CLAIMED, now, now + SKEW_SECONDS + 1)))
        self.assertTrue(book.fresh(Claim("vps2", REPO, 1, CLAIMED, now, now + 5)))
        for text in ('{"v":1,"host":"vps2","state":"claimed","claimed_at":1e400,"heartbeat_at":1}',
                     '{"v":1,"host":"Bad Host","state":"claimed","claimed_at":1,"heartbeat_at":1}',
                     '{"v":1,"host":"vps2","state":"claimed","claimed_at":true,"heartbeat_at":1}', ""):  # fmt: skip
            claim = decode(REPO, 1, ClaimRef("c" * 40, text))
            self.assertEqual(claim.host, "?")
            self.assertFalse(book.fresh(claim))

    def test_a_hand_off_whose_claim_the_acceptance_host_already_removed_finishes_quietly(self) -> None:
        self.flow2.run_once()
        real = self.flow2._hand_off
        self.flow2._hand_off = lambda ticket: Step.IDLE  # type: ignore[method-assign]  # vps2 stops before handing off
        self.merge_on(self.two, self.flow2)
        self.flow2._hand_off = real  # type: ignore[method-assign]
        facts = self.two.ledger.facts(TICKET)
        assert self.flow2.claims is not None
        self.flow2.claims.new_pass()
        mine = self.flow2.claims.of(REPO)[1]
        self.flow2.claims.hand_off(mine, REPO, 1, int(str(facts["pull"])), str(facts["merge_sha"]))
        del self.forge.claims[(REPO, 1)]  # vps1 accepted, closed the issue and removed the claim meanwhile
        self.forge.closed_issues.add((REPO, 1))
        self.flow2.run_once()
        self.assertIs(self.two.ledger.ticket(TICKET).state, State.CLOSED)
        self.assertIsNone(self.claim())  # no merged claim written again (it would be adopted a second time)

    def test_a_merged_claim_of_a_ticket_merged_here_is_not_adopted_again(self) -> None:
        self.flow1.run_once()
        self.merge_on(self.one, self.flow1)
        sha = str(self.one.ledger.facts(TICKET)["merge_sha"])
        self.one.ledger.move_ticket(TICKET, State.DEPLOYED, reason="t")
        self.one.ledger.move_ticket(TICKET, State.VERIFIED, reason="t")
        self.one.ledger.move_ticket(TICKET, State.CLOSED, reason="t")
        now = int(self.one.now[0])
        stale = Claim("vps2", REPO, 1, MERGED, now, now, pull=1, merge_sha=sha)
        self.forge.claims[(REPO, 1)] = ClaimRef("b" * 40, stale.text())
        self.flow1.run_once()
        self.assertIs(self.one.ledger.ticket(TICKET).state, State.CLOSED)
        self.assertIsNone(self.claim())  # only the stale claim went


if __name__ == "__main__":
    unittest.main()


class PeerScopeTest(TwoHosts):
    """2026-12-11: intake serialised issues touching one module only against this host's own tickets; the other
    host's claim on the same module ran in parallel and the two pull requests conflicted."""

    def setUp(self) -> None:
        super().setUp()
        self.forge.open_issues[REPO] = []
        self.one.issue(1, "fix(knowledge-client): Sheet title is cut")
        self.one.issue(2, "fix(knowledge-client): Sheet loses focus")
        self.one.issue(3, "fix(knowledge-backend): search rate limit")

    def test_the_other_hosts_claim_on_the_same_scope_is_waited_for(self) -> None:
        self.flow1.limits = dataclasses.replace(self.flow1.limits, slots=1)
        self.assertEqual(self.flow1.run_once(), [(TICKET, Step.PUBLISHED)])  # vps1 has #1 (knowledge-client)
        self.flow2.run_once()
        self.assertIsNone(self.claim(2))  # same scope as vps1's #1: not claimed while vps1 works it
        claim = self.claim(3)
        assert claim is not None  # another scope goes on in parallel
        self.assertEqual(claim.host, "vps2")


    def test_a_claim_of_the_other_host_that_waits_holds_no_scope(self) -> None:
        # Review of 06842b1: vps1 renews the claim of a ticket waiting for the owner; its scope blocked vps2 for good.
        self.flow1.limits = dataclasses.replace(self.flow1.limits, slots=1)
        self.flow1.run_once()  # vps1 has #1 (knowledge-client), published: active
        self.one.ledger.move_ticket(TICKET, State.WAITING_HUMAN, reason="the owner decides", wake="owner:x")
        self.flow1.repos = {REPO: dataclasses.replace(self.flow1.repos[REPO], paused="takes nothing new")}
        self.flow1.run_once()  # its claim now says it waits (at once, not at the next heartbeat)
        claim = self.claim(1)
        assert claim is not None
        self.assertEqual(claim.phase, "waiting")
        self.flow2.run_once()
        mine = self.claim(2)
        assert mine is not None  # the same scope, but vps1 is not working on it now
        self.assertEqual(mine.host, "vps2")

    def test_an_old_claim_without_a_phase_still_counts_as_active(self) -> None:
        old = Claim("vps1", REPO, 1, CLAIMED, int(self.two.now[0]), int(self.two.now[0]))
        text = json.loads(old.text())
        text.pop("phase", None)
        self.forge.claims[(REPO, 1)] = ClaimRef("0" * 40, json.dumps(text))
        self.assertEqual(decode(REPO, 1, self.forge.claims[(REPO, 1)]).phase, "")
        self.flow2.run_once()
        self.assertIsNone(self.claim(2))  # as before: an unknown phase holds the scope
