"""Multi-host claim coordination, issue lifecycle, signed approvals, and owner issue comments."""

from __future__ import annotations

import contextlib
import hashlib
from collections.abc import Mapping, Sequence

from autopilot.gate.approvals import RULES, ApprovalError, Request, approve_hint
from autopilot.gate.broker import OutcomeUnknown, Refused, branch_of
from autopilot.gate.claims import ACTIVE, CLAIMED, MERGED, Claim
from autopilot.gate.claims import WAITING as WAITING_PHASE
from autopilot.gate.executor import (
    APPROVAL,
    is_protected,
)
from autopilot.gate.flow_types import (
    HOLD_LABEL,
    _BEFORE_MERGE,
    _FINISH_WALK,
    INTAKE_TROUBLE_PASSES,
    INTAKE_TROUBLE_SECONDS,
    RepoConfig,
    Step,
    _claimed_why,
    _FlowBase,
    _int,
    _kind,
    _shown,
    resume_hint,
)
from autopilot.kernel.interfaces import (
    ForgeRejected,
    ForgeTemporaryError,
    Issue,
    Notice,
)
from autopilot.kernel.ledger import EventKind, LedgerError, SlotsFull, Verdict
from autopilot.kernel.redact import redact
from autopilot.kernel.states import _AFTER_MERGE, TERMINAL, WAITING, State, TransitionError


class FlowClaimsMixin(_FlowBase):
    # -- several hosts (gate/claims.py) ------------------------------------------------------------------------

    def _peer_claims(self, cfg: RepoConfig) -> int:
        """Tickets of ``cfg`` other hosts work: they count against the repository's allowance of open work."""
        if self.claims is None:
            return 0
        try:
            found = self.claims.of(cfg.repo)
        except (ForgeTemporaryError, ForgeRejected):
            return 0
        return sum(1 for c in found.values() if c.state == CLAIMED and not self.claims.mine(c) and self.claims.fresh(c))

    def _claim_remote(self, cfg: RepoConfig, number: int) -> bool:
        """Before this host claims issue ``number``: its claim on the code host, won by compare-and-swap. False when
        another host has it (or had it, and left a pull request open), or the claims cannot be read or written."""
        assert self.claims is not None
        try:
            claim = self.claims.of(cfg.repo).get(number)
            if claim is not None and self.claims.mine(claim):
                return claim.state == CLAIMED  # merged and handed off: the accepting host has it now
            if claim is not None and (claim.state == MERGED or self.claims.fresh(claim)):
                return False
            # No claim, or one a host stopped renewing long ago: claimed (taken over), unless a pull request of the
            # ticket is open that was not handed back to this host from a hold (a host may still be at it, or worked
            # it before claims were on; the owner decides).
            ticket = f"{cfg.repo}#{number}"
            open_pr = self.forge.find_pull_request(cfg.repo, branch_of(ticket))
            if open_pr is not None and not self._handed_back(ticket, open_pr):
                return False
            taken = self.claims.take(cfg.repo, number, expected=claim)
            if claim is None:
                return taken is not None
        except (ForgeTemporaryError, ForgeRejected):
            return False
        if taken is not None:
            self.ledger.record(EventKind.GATE_DECISION, f"{cfg.repo}#{number}", {
                "gate": "claims", "decision": "taken_over", "from": claim.host, "heartbeat_at": claim.heartbeat_at})
        return taken is not None

    def _sync_claims(self) -> None:
        """Once a pass, per repository: renew the claims of the tickets this host works (and claim those it worked
        before claims were on), remove its claims of finished tickets, notice a ticket another host claimed as
        well, and adopt the tickets another host merged for this host to accept. One repository's trouble with the
        code host stops nothing else."""
        if self.claims is None:
            return
        for cfg in self.repos.values():
            try:
                self._sync_repo_claims(cfg)
            except (ForgeTemporaryError, LedgerError, TransitionError):
                continue

    def _sync_repo_claims(self, cfg: RepoConfig) -> None:
        book = self.claims
        assert book is not None
        remote = dict(book.of(cfg.repo))
        accepts = cfg.delivers and not cfg.handoff  # this host accepts the repository's merged tickets
        prefix = f"{cfg.repo}#"
        local = {int(t[len(prefix):]): t for t in self.ledger.tickets() if t.startswith(prefix)
                 and t[len(prefix):].isdigit() and self.ledger.ticket_repo(t) == cfg.repo}  # fmt: skip
        for number, ticket in local.items():
            try:
                self._sync_ticket_claim(cfg, number, ticket, remote.get(number), accepts)
            except (ForgeTemporaryError, ForgeRejected) as error:
                self._claims_failed(cfg, error)
        if accepts:
            for number, claim in remote.items():
                if claim.state != MERGED or book.mine(claim):
                    continue
                try:
                    self._adopt_if_due(cfg, number, claim, local.get(number))
                except (ForgeTemporaryError, ForgeRejected) as error:
                    self._claims_failed(cfg, error)

    def _claims_failed(self, cfg: RepoConfig, error: Exception) -> None:
        """A claim could not be written (or checked): told once a day per repository, never urgent; the ticket
        is tried again next pass."""
        day = int(self.clock() // 86400)
        self.notifier.notify(Notice(f"{cfg.repo}:claims:{day}", f"{cfg.repo}: claims on the code host fail",
                                    f"writing a claim ref (refs/autopilot/claims/*) failed: {redact(str(error))[:300]}."
                                    " A rule of the code host that refuses these refs stops several hosts from sharing"
                                    " the repository safely.", False))  # fmt: skip

    def _sync_ticket_claim(self, cfg: RepoConfig, number: int, ticket: str, claim: Claim | None,
                           accepts: bool) -> None:  # fmt: skip
        book = self.claims
        assert book is not None
        state = self.ledger.ticket(ticket).state
        adopted = claim is not None and self.ledger.facts(ticket).get("adopted_claim") == claim.oid
        if state in TERMINAL or state is State.ELIGIBLE:
            if claim is not None and ((book.mine(claim) and claim.state == CLAIMED)
                                      or (state in TERMINAL and claim.state == MERGED and accepts
                                          and adopted)):  # fmt: skip
                book.drop(claim)  # finished here (or never claimed here after all): the claim goes
            return
        if cfg.handoff and state in _FINISH_WALK:
            return  # being handed off (_hand_off)
        # Waiting or out of budget here holds no scope on the other host (as here: intake counts only active work).
        phase = WAITING_PHASE if state in WAITING or state is State.EXHAUSTED else ACTIVE
        if claim is None:
            book.take(cfg.repo, number, phase=phase)  # worked here from before claims, or the claim was lost
        elif book.mine(claim) and claim.state == CLAIMED:
            book.beat(claim, phase)
        elif claim.state == MERGED and accepts and adopted:
            if state not in _FINISH_WALK:  # its acceptance failed and it is fixed here: this host works it now
                book.take(cfg.repo, number, expected=claim)
        else:
            self._claimed_elsewhere(ticket, claim, state)

    def _adopt_if_due(self, cfg: RepoConfig, number: int, claim: Claim, known: str | None) -> None:
        """A merged claim of another host, on the accepting host: adopted unless the ticket is in work here, was
        adopted from this claim already, or was itself merged here with the same commit (a hand-off that crashed
        half way): then only the stale claim goes."""
        assert self.claims is not None
        if known is not None:
            state = self.ledger.ticket(known).state
            facts = self.ledger.facts(known)
            if state not in TERMINAL and state is not State.ELIGIBLE:
                return
            if facts.get("adopted_claim") == claim.oid:
                return
            if state in TERMINAL and claim.merge_sha and facts.get("merge_sha") == claim.merge_sha:
                self.claims.drop(claim)
                return
        self._adopt_merged(cfg, number, claim)

    def _claimed_elsewhere(self, ticket: str, claim: Claim, state: State) -> None:
        """Another host holds the claim of a ticket this host works (it took over a claim this host could not renew
        for hours): two hosts must not both write. Work stops here; the owner decides which host goes on."""
        facts = self.ledger.facts(ticket)
        if facts.get("claimed_elsewhere") == claim.oid:
            return  # stopped in WAITING_HUMAN for this claim once already (and the owner may have resumed it since)
        why = _claimed_why(claim)
        if state is State.WAITING_RESOURCE:
            # Auto-waking resource wait: notify once, but do NOT record claimed_elsewhere yet so _halt() stops it
            # into WAITING_HUMAN as soon as the resource wait wakes, before any write can happen.
            if facts.get("notified_foreign_claim") == claim.oid:
                return
            self.ledger.record_all([
                (EventKind.FACT, ticket, {"notified_foreign_claim": claim.oid}),
                (EventKind.GATE_DECISION, ticket, {
                    "gate": "claims", "decision": "claimed_elsewhere", "host": claim.host
                }),
            ])
            self._notify(ticket, "claimed elsewhere", why, urgent=True)
            return
        along: list[tuple[EventKind, Mapping[str, object]]] = [
            (EventKind.FACT, {"claimed_elsewhere": claim.oid}),
            (EventKind.GATE_DECISION, {"gate": "claims", "decision": "claimed_elsewhere", "host": claim.host}),
        ]
        if state in WAITING or state in _FINISH_WALK:  # owner-paused or post-merge: told once, never auto-writes
            for kind, payload in along:
                self.ledger.record(kind, ticket, payload)
            self._notify(ticket, "claimed elsewhere", why, urgent=True)
            return
        # Recorded only with the stop itself: a stop that could not happen now (a worker at the ticket) is tried
        # again next pass; the worker's own next write stops at _halt meanwhile.
        if self._owned(ticket, lambda t: self._try_wait(t, lambda: self._wait_human(t, why, along))) is Step.WAITING:
            self._notify(ticket, "claimed elsewhere", why, urgent=True)

    def _foreign_claim(self, ticket: str, cfg: RepoConfig) -> Claim | None:
        """Read now, before a write for a ticket being worked: a live claim of another host that this host has not
        stopped for yet. None when the claims are off, cannot be read (the write itself goes on), or are this
        host's; also for the merged claim of a ticket adopted here, and once the owner resumed it after a stop."""
        if self.claims is None:
            return None
        facts = self.ledger.facts(ticket)
        try:
            claim = self.claims.of(cfg.repo, fresh=True).get(_int(facts.get("issue")))
        except (ForgeTemporaryError, ForgeRejected):
            return None
        if claim is None or self.claims.mine(claim) or facts.get("claimed_elsewhere") == claim.oid:
            return None
        if facts.get("adopted_claim") == claim.oid:
            return None  # merged elsewhere, accepted (and fixed forward) here: the sync takes it over
        return claim if claim.state == MERGED or self.claims.fresh(claim) else None

    def _adopt_merged(self, cfg: RepoConfig, number: int, claim: Claim) -> None:
        """A ticket another host merged (and does not accept): it starts here at merged, and the acceptance runs."""
        ticket = f"{cfg.repo}#{number}"
        try:
            view = self.forge.issue_view(cfg.repo, number)
            pull = self.forge.pull_request(cfg.repo, claim.pull) if claim.pull else None
        except (ForgeTemporaryError, ForgeRejected):
            return  # read again next pass
        if view is None:
            return
        # A claim is a ref anyone with push access can write: nothing is accepted (or closed) on its word alone.
        # The pull request must be the ticket's own, merged into the base branch with the commit the claim names,
        # and the issue one this host would take itself.
        assigned = cfg.assignee.casefold() in {name.casefold() for name in view.assignees}
        genuine = (pull is not None and pull.merged and bool(claim.merge_sha) and pull.merge_sha == claim.merge_sha
                   and pull.base_branch == cfg.base_branch and pull.head_branch == branch_of(ticket))  # fmt: skip
        if view.is_pull or not assigned or (cfg.require_label and cfg.require_label not in view.labels) or not genuine:
            self.notifier.notify(Notice(f"{ticket}:adoption:{claim.oid[:12]}", f"{ticket}: merged claim not taken",
                                        f"host {claim.host} says it merged #{claim.pull} ({claim.merge_sha[:12]}) for"
                                        " this issue, but the pull request or the issue does not match: nothing is"
                                        " accepted or closed for it here.", False))  # fmt: skip (told once: its key)
            return
        issue = Issue(number, view.title, view.body, view.labels, view.assignees, view.author)
        facts: dict[str, object] = {
            "issue": number, "title": view.title, "body": view.body, "kind": _kind(issue), "pull": claim.pull or "",
            "merge_sha": claim.merge_sha, "branch": branch_of(ticket), "head": "", "base": "", "feedback": [],
            "hints": [], "fix_forwards": 0, "fix_forward_wait": "", "adopted": True, "adopted_claim": claim.oid,
            "adopted_from": claim.host, "claimed_elsewhere": None,
            "acceptance_failures": 0, "receipt_missing": 0, "acceptance_round": "", "acceptance_failed": "",
        }  # fmt: skip
        self.ledger.adopt_merged(
            ticket, cfg.repo, reason=f"merged by host {claim.host} in #{claim.pull}: accepted here",
            along=[(EventKind.FACT, facts),
                   (EventKind.GATE_DECISION, {"gate": "claims", "decision": "adopted_merged", "from": claim.host,
                                              "pull": claim.pull, "merge_sha": claim.merge_sha})],
        )  # fmt: skip

    def _hand_off(self, ticket: str) -> Step:
        """Merged on a host that does not accept this repository: the claim says so, for the host that does; the
        issue stays open (that host closes it after the acceptance) and the ticket is finished here."""
        current = self.ledger.ticket(ticket).state
        if current not in _FINISH_WALK or self.claims is None:
            return Step.IDLE
        cfg = self.repos[self.ledger.ticket_repo(ticket)]
        if cfg.paused or cfg.hold or self._held(ticket):
            return Step.IDLE
        facts = self.ledger.facts(ticket)
        number = _int(facts.get("issue"))
        merge_sha = str(facts.get("merge_sha") or "")
        pull = _int(facts.get("pull")) or None
        try:
            claim = self.claims.of(cfg.repo).get(number)
            if claim is not None and not self.claims.mine(claim):
                self._claimed_elsewhere(ticket, claim, current)
                return Step.IDLE
            # After a restart: the merged claim is there already, or was there and the accepting host has finished
            # (accepted, closed the issue and removed the claim): nothing is written again either way.
            done = (claim is not None and claim.state == MERGED and claim.merge_sha == merge_sha) or (
                claim is None and self.forge.issue_closed(cfg.repo, number))
            if not done and self.claims.hand_off(claim, cfg.repo, number, pull, merge_sha) is None:
                return Step.IDLE  # changed meanwhile: read again next pass
        except (ForgeTemporaryError, ForgeRejected):
            return Step.IDLE
        self.ledger.record(EventKind.GATE_DECISION, ticket, {"gate": "claims", "decision": "handed_off_to_acceptance",
                                                             "pull": pull, "merge_sha": merge_sha})  # fmt: skip
        for target in _FINISH_WALK[_FINISH_WALK.index(current) + 1 :]:
            self.ledger.move_ticket(ticket, target, reason="merged; handed to the host that runs the acceptance")
        return Step.MERGED

    def _finish_undelivered(self, ticket: str) -> Step:
        """Comment (once: its tag shows an earlier one), close the issue, then walk the ticket to its end. Every step
        is safe to repeat after a crash; the walk follows the state machine, which has no shortcut out of merged."""
        current = self.ledger.ticket(ticket).state
        if current not in _FINISH_WALK:
            return Step.IDLE
        cfg = self.repos[self.ledger.ticket_repo(ticket)]
        if cfg.paused or cfg.hold or self._held(ticket):
            return Step.IDLE  # a hold stops every write the gate would make, closing the issue too
        facts = self.ledger.facts(ticket)
        number = facts.get("issue")
        if isinstance(number, int):
            tag = f"<!-- ap-notice:{hashlib.sha256(f'{ticket}:merged'.encode()).hexdigest()[:16]} -->"
            generation = self.ledger.generation()
            text = f"The change merged in PR #{facts.get('pull')}; there is nothing more for autopilot to do."
            try:
                if not any(tag in body for body in self.forge.comments(cfg.repo, number)):
                    with contextlib.suppress(Refused):  # words the code host refuses: the close below still tells it
                        self.broker.comment(cfg.repo, number, f"{text}\n\n{tag}", ticket_id=ticket,
                                            generation=generation)  # fmt: skip
                self.broker.close_issue(cfg.repo, number, ticket_id=ticket, generation=generation)
                if not self.forge.issue_closed(cfg.repo, number):
                    return Step.IDLE
            except (ForgeTemporaryError, OutcomeUnknown, LedgerError):
                return Step.IDLE  # reconciliation settles it; the ticket finishes on a later pass
        for target in _FINISH_WALK[_FINISH_WALK.index(current) + 1 :]:
            self.ledger.move_ticket(ticket, target, reason="merged; this repository has no delivery to follow")
        return Step.MERGED

    # -- an issue that is closed, taken away or held while its ticket is worked --------------------------

    def _gone(self, cfg: RepoConfig, ticket: str, *, fresh: bool) -> str:
        """Why the ticket's issue no longer asks for work ("" when it still does, or when that cannot be told).
        Closed, or no longer assigned to the owner. Read once per pass unless ``fresh``."""
        number = _int(self.ledger.facts(ticket).get("issue"))
        key = (cfg.repo, number)
        if fresh or key not in self._views:
            try:
                self._views[key] = self.forge.issue_view(cfg.repo, number)
            except (ForgeTemporaryError, ForgeRejected):
                return ""  # not knowing is not a reason to let go of work
        view = self._views[key]
        if view is None:
            return ""
        if view.state == "closed":
            return "its issue was closed"
        if cfg.assignee.casefold() not in {name.casefold() for name in view.assignees}:
            return f"its issue is no longer assigned to {cfg.assignee}"
        return ""

    def _repo_held(self, ticket: str) -> bool:
        """Repository-level pause/hold only (distinct from an issue's own hold labels)."""
        cfg = self.repos.get(self.ledger.ticket_repo(ticket))
        return cfg is None or bool(cfg.hold)

    def _issue_closed_on_host(self, cfg: RepoConfig, ticket: str) -> bool:
        number = _int(self.ledger.facts(ticket).get("issue"))
        if number <= 0:
            return False
        key = (cfg.repo, number)
        if key not in self._views:
            try:
                self._views[key] = self.forge.issue_view(cfg.repo, number)
            except (ForgeTemporaryError, ForgeRejected):
                return False
        view = self._views[key]
        return view is not None and view.state == "closed"

    def _close_owner_settled(self, ticket: str) -> Step:
        """Self-heal a post-merge ticket parked in WAITING_HUMAN (e.g. after live acceptance failure reopened its
        issue) once the owner has resolved and closed the issue on the code host."""
        current = self.ledger.ticket(ticket)
        if current.state is not State.WAITING_HUMAN or current.position not in _AFTER_MERGE:
            return Step.IDLE
        cfg = self.repos.get(self.ledger.ticket_repo(ticket))
        if cfg is None or bool(cfg.hold) or not self._issue_closed_on_host(cfg, ticket):
            return Step.IDLE
        why = "its issue was closed on the code host while waiting for the owner after merge"
        try:
            self.ledger.move_ticket(
                ticket, State.CLOSED, reason=why, by_owner=True,
                along=[(EventKind.GATE_DECISION, {"gate": "flow", "decision": "closed_by_owner", "note": why})],
            )
        except (TransitionError, LedgerError):
            return Step.IDLE
        return Step.MERGED

    def _let_go(self) -> None:
        """Tickets whose change is not on the main branch yet and whose issue was closed or taken from the
        owner are let go (released) locally even if the closed/unassigned issue still carries a hold label
        (no remote write is made). Also self-heals post-merge WAITING_HUMAN tickets whose issue the owner closed."""
        for ticket in self.ledger.tickets(State.CLAIMED, State.RUNNING, State.PUBLISHED, State.ENQUEUED,
                                          State.WAITING_HUMAN, State.WAITING_RESOURCE, State.EXHAUSTED):  # fmt: skip
            if self._repo_held(ticket):
                continue
            current = self.ledger.ticket(ticket)
            if current.state is State.WAITING_HUMAN and current.position in _AFTER_MERGE:
                self._owned(ticket, self._close_owner_settled)
                continue
            if current.position not in _BEFORE_MERGE | {State.EXHAUSTED}:
                continue
            self._owned(ticket, self._release_if_gone)

    def issue_gone(self, ticket: str) -> str:
        """Why a ticket whose change is not merged yet has no issue asking for it any more (closed, or taken from the
        owner); "" when it still does, cannot be told, or the change is merged. The report leaves such a ticket out."""
        cfg = self.repos.get(self.ledger.ticket_repo(ticket))
        if cfg is None or self.ledger.ticket(ticket).position not in _BEFORE_MERGE | {State.EXHAUSTED}:
            return ""
        if self._on_main(ticket):
            return ""  # a fix-forward: its broken change is on the base branch, the owner decides (``_halt``)
        return self._gone(cfg, ticket, fresh=False)

    def _on_main(self, ticket: str) -> bool:
        """An earlier change of the ticket is on the base branch (it failed live acceptance and is being fixed
        forward): the ticket is never let go as if nothing of it were out."""
        return _int(self.ledger.facts(ticket).get("fix_forwards")) > 0

    def _release_if_gone(self, ticket: str) -> Step:
        why = self.issue_gone(ticket)
        if not why or self._merge_may_have_landed(ticket):
            return Step.IDLE  # a merge that may have landed is recorded by ``settle`` / ``_owner_merged`` first
        return self._release(ticket, why)

    def _merge_may_have_landed(self, ticket: str) -> bool:
        """The change may be on the main branch already without the ledger knowing: a merge request whose outcome
        is unsettled, or a pull request the host shows as merged (the gate crashed before recording it, or the
        owner merged it). Such a ticket is never released: it is followed to ``MERGED``. A pull request that
        cannot be read counts as possibly merged (not knowing is no reason to let go)."""
        facts = self.ledger.facts(ticket)
        if not facts.get("pull"):
            return False
        if any(i.ticket_id == ticket and i.kind == "merge" for i in self.ledger.unresolved_intents()):
            return True
        try:
            pull = self.forge.pull_request(self.ledger.ticket_repo(ticket), _int(facts["pull"]))
        except (ForgeTemporaryError, ForgeRejected):
            return True
        return pull is not None and pull.merged

    def _release(self, ticket: str, why: str) -> Step:
        try:
            # A ticket that used up its rounds is only the owner's to take over; closing or unassigning the issue is
            # that decision, so it frees what the ticket held (the allowance of open pull requests).
            self.ledger.move_ticket(ticket, State.RELEASED, reason=why,
                                    by_owner=self.ledger.ticket(ticket).state is State.EXHAUSTED,
                                    along=[(EventKind.GATE_DECISION, {"gate": "flow", "decision": "released",
                                                                      "note": why})])  # fmt: skip
        except (TransitionError, LedgerError):
            return Step.IDLE  # it moved on meanwhile
        self._notify(ticket, "released", f"let go: {why}. Nothing more is written for it; a pull request it has "
                     "open is left as it is", urgent=False)  # fmt: skip
        return Step.RELEASED

    def hold_and_release(self, ticket: str, why: str = "taken over by the owner") -> Step:
        """Put the repository's hold label on the issue, move the ticket to ``RELEASED``, and drop this host's
        remote claim so neither this host nor any peer host re-claims the open issue while the owner works it.
        The label alone decides: taken off, the issue is handed back, with no edit or comment needed."""
        repo = self.ledger.ticket_repo(ticket)
        cfg = self.repos[repo]
        facts = self.ledger.facts(ticket)
        number = _int(facts.get("issue"))
        label = cfg.hold_labels[0] if cfg.hold_labels else HOLD_LABEL
        if number > 0:
            self.broker.add_label(cfg.repo, number, label, ticket_id=ticket, generation=self.ledger.generation())
        current = self.ledger.ticket(ticket).state
        if current not in TERMINAL:
            self.ledger.move_ticket(
                ticket,
                State.RELEASED,
                reason=why,
                by_owner=True,
                along=[
                    (EventKind.GATE_DECISION, {"gate": "flow", "decision": "released", "note": why, "hold_label": label}),
                ],
            )
        if number > 0:
            self._unclaim_remote(cfg, number)
        self._notify(
            ticket,
            "released",
            f"held with {label} and let go: {why}. Remove {label} on the issue to hand it back.",
            urgent=False,
        )
        return Step.RELEASED

    def _halt(self, ticket: str, cfg: RepoConfig) -> Step | None:
        """Before the gate writes anything for a ticket being worked: its issue is read afresh. Closed or taken
        from the owner: the ticket is let go. A hold label: nothing is written until it is removed."""
        why = self._gone(cfg, ticket, fresh=True)
        if why and self._on_main(ticket):  # an earlier change of it failed live and is on the base branch
            return self._wait_human(ticket, f"{why}, but an earlier change of it is already on {cfg.base_branch} and "
                                            "failed acceptance: it is not let go; you decide what happens to it")
        if why and self._merge_may_have_landed(ticket):  # the owner merged it by hand: followed, never let go
            if self._owner_merged(ticket) is Step.MERGED:
                return Step.MERGED
            return self._wait_human(ticket, f"{why}, but its pull request may be merged already: it is followed to "
                                            "the merge, not let go")  # fmt: skip
        if why:
            return self._release(ticket, why)
        number = _int(self.ledger.facts(ticket).get("issue"))
        try:
            held = any(self.forge.held(cfg.repo, number, label) for label in cfg.holds())
        except Exception:  # noqa: BLE001 - not knowing means held, as everywhere else
            held = True
        if held:
            return self._park_held(ticket)
        other = self._foreign_claim(ticket, cfg)
        if other is not None:
            along = [(EventKind.FACT, {"claimed_elsewhere": other.oid}),
                     (EventKind.GATE_DECISION, {"gate": "claims", "decision": "claimed_elsewhere",
                                                "host": other.host})]  # fmt: skip
            step = self._wait_human(ticket, _claimed_why(other), along)
            self._notify(ticket, "claimed elsewhere", _claimed_why(other), urgent=True)
            return step
        return None

    # -- intake that keeps failing --------------------------------------------------------------------------

    def _intake_failed(self, cfg: RepoConfig, error: Exception) -> None:
        """The issue list of a repository could not be read. A few passes (or minutes) of that is weather; more
        is news, told once with the cause."""
        if "rate limit" in str(error).lower():
            return
        now = self.clock()
        since, passes, told = self._trouble.setdefault(cfg.repo, [now, 0.0, 0.0])
        self._trouble[cfg.repo][1] = passes = passes + 1
        if not told and (passes >= INTAKE_TROUBLE_PASSES or now - since >= INTAKE_TROUBLE_SECONDS):
            self._trouble[cfg.repo][2] = 1.0
            minutes = max(1, round((now - since) / 60))
            self.notifier.notify(Notice(
                f"{cfg.repo}:intake-stuck:{since:.0f}", f"{cfg.repo}: intake keeps failing",
                f"The issue list of {cfg.repo} could not be read in {passes:.0f} passes over {minutes} minutes "
                f"({type(error).__name__}: {error})"[:300] + ". No new ticket is taken from it until this works again.",
                True,
            ))  # fmt: skip

    def _intake_worked(self, cfg: RepoConfig) -> None:
        """The issue list could be read: a trouble that was told is over (told once, too)."""
        trouble = self._trouble.pop(cfg.repo, None)
        if trouble is not None and trouble[2]:
            minutes = max(1, round((self.clock() - trouble[0]) / 60))
            self.notifier.notify(Notice(f"{cfg.repo}:intake-recovered:{trouble[0]:.0f}",
                                        f"{cfg.repo}: intake works again",
                                        f"The issue list of {cfg.repo} can be read again after {minutes} minutes.",
                                        False))  # fmt: skip

    # -- the owner's approvals (SPEC §3) -------------------------------------

    def _mark_rules(self, ticket: str, cfg: RepoConfig, head: str, paths: Sequence[str]) -> bool:
        """Whether ``head`` waits for the owner's approval of a rule change. Judged on the whole change from
        the ticket's base, so a rule change made in an earlier round and kept is never missed; the mark it
        leaves is what the broker checks before any push or merge."""
        protected = [p for p in paths if is_protected(p, cfg.protected)]
        if protected and (APPROVAL, RULES) not in self.ledger.latest_evidence(ticket, head):
            self.ledger.record_evidence(
                ticket, APPROVAL, head, Verdict.FAIL, family=RULES, detail={"paths": protected[:50]}
            )
        return self._needs_approval(ticket, head, RULES)

    def _needs_approval(self, ticket: str, head: str, category: str) -> bool:
        verdict = self.ledger.latest_evidence(ticket, head).get((APPROVAL, category))
        return verdict is not None and verdict is not Verdict.PASS

    def _wait_approval(self, ticket: str, category: str, head: str, why: str) -> Step:
        self._fact(ticket, needs_approval={"category": category, "head": head})
        self.ledger.move_ticket(ticket, State.WAITING_HUMAN, reason=why, wake=f"approval:{ticket}")
        self._notify(ticket, f"approval:{category}:{head[:12]}", f"{why.rstrip('.')}. {approve_hint('merge', ticket)}",
                     urgent=True)  # fmt: skip
        return Step.WAITING

    def merge_subject(self, ticket: str) -> tuple[str, str, str, str]:
        """What a merge approval for ``ticket`` binds: (category, repo, branch merged into, head)."""
        current = self.ledger.ticket(ticket)
        wanted = self.ledger.facts(ticket).get("needs_approval")
        if current.state is not State.WAITING_HUMAN or not isinstance(wanted, dict):
            raise ApprovalError(f"{ticket} does not wait for an approval to merge")
        category, head = str(wanted.get("category")), str(wanted.get("head"))
        if not self._needs_approval(ticket, head, category):
            raise ApprovalError(f"{ticket}: {head[:12]} needs no approval now")
        cfg = self.repos[self.ledger.ticket_repo(ticket)]
        return category, cfg.repo, cfg.base_branch, head

    def grant(self, request: Request) -> None:
        """Record the owner's used-up signed approval of one head, if it still waits for exactly that (the
        scheduler applies approvals; the move back to work follows in the same pass)."""
        if request.action != "merge":
            raise ApprovalError(f"not a merge approval: {request.action}")
        category, repo, branch, head = self.merge_subject(request.ticket)
        if (category, repo, branch, head) != (request.category, request.repo, request.target, request.subject):
            raise ApprovalError(f"{request.ticket} has moved on since the approval was asked for; ask again")
        self.ledger.record_evidence(
            request.ticket, APPROVAL, head, Verdict.PASS, family=category,
            detail={"approval": request.id, "repo": repo, "target": branch},
        )  # fmt: skip
        if category == RULES:
            base = str(self.ledger.facts(request.ticket).get("base") or "")
            if base:
                self._fact(request.ticket, rules_signed={"base": base, "head": head})

    def _approved(self, ticket: str) -> bool:
        wanted = self.ledger.facts(ticket).get("needs_approval")
        if not isinstance(wanted, dict):
            return False
        head, category = str(wanted.get("head")), str(wanted.get("category"))
        return self.ledger.latest_evidence(ticket, head).get((APPROVAL, category)) is Verdict.PASS

    def _carry_on(self, ticket: str) -> Step:
        """An approved ticket goes back to where it waited (also after a crash between approval and move)."""
        current = self.ledger.ticket(ticket)
        target = current.resume_to
        if target is None:
            return Step.IDLE
        try:
            self.ledger.move_ticket(ticket, target, reason="approved by the owner", by_owner=True,
                                    slot_limit=self.limits.slots)  # fmt: skip
        except SlotsFull:
            return Step.PENDING
        self._fact(ticket, needs_approval=None)
        return Step.APPROVED

    def _wait_human(self, ticket: str, why: str, along: Sequence[tuple[EventKind, Mapping[str, object]]] = ()) -> Step:
        if self.ledger.facts(ticket).get("needs_approval") is not None:
            self._fact(ticket, needs_approval=None)  # this pause is not the approval wait: no approval resumes it
        self.ledger.move_ticket(ticket, State.WAITING_HUMAN, reason=why, wake=f"owner:{ticket}", along=along)
        # Into the day's report, not a mail now: what waits here is about the ticket itself (unclear, needs data
        # from outside the code, no change to make, rounds used up). The issue gets a comment for whoever filed it.
        # Only what the flow cannot pass without the owner (approvals, merges, migrations, freezes) is sent at once.
        self._notify(ticket, "waiting_human", f"{why.rstrip('.')}. {resume_hint(ticket)}", urgent=False)
        return Step.WAITING

    def _epoch(self, ticket: str) -> int:
        """Which pause series the ticket is in: every owner resume, fix-forward and retry after a fault of the
        gate starts a new one, so the same cause is news again (not dropped as already told)."""
        facts = self.ledger.facts(ticket)
        keys = ("owner_resumes", "fix_forwards", "fault_retries", "reopens", "edit_wakes")  # an edit: a new pause
        return sum(_int(facts.get(key)) for key in keys)

    def _notify(self, ticket: str, cause: str, text: str, *, urgent: bool, report_only: bool = False) -> None:
        """Tell the owner. ``report_only``: news that asks nothing of them (it stays off the issue, whatever
        the ticket's own state is)."""
        # One notice per cause per pause: after the owner resumes, the same cause is news again.
        epoch = self._epoch(ticket)
        self.notifier.notify(Notice(f"{ticket}:{cause}:{epoch}", f"{ticket}: {cause}", text, urgent))
        if not report_only:
            self._comment_owner(ticket, f"{cause}:{epoch}", text)

    # -- telling the owner on the issue ----------------------------------------

    def _comment_owner(self, ticket: str, key: str, text: str) -> None:
        """A ticket that now waits for the owner says so once on its issue: why, and the command that moves it.
        Once per cause per pause (like the notice); a comment that could not be posted is tried again on later
        passes (:meth:`_retry_comments`). Never raises: the owner is also told through the notifier."""
        try:
            cfg = self.repos.get(self.ledger.ticket_repo(ticket))
            if cfg is None or not cfg.owner_comments:
                return
            if self.ledger.ticket(ticket).state not in (State.WAITING_HUMAN, State.EXHAUSTED):
                return  # news that does not need the owner (a login wait, a report-only check) stays off the issue
            if self.ledger.facts(ticket).get(f"commented.{key}"):
                return
            self._fact(ticket, comment_pending={"key": key, "text": text[:3000], "tries": 0})
            self._send_comment(ticket, cfg)
        except Exception as error:  # noqa: BLE001 - see the docstring
            self.ledger.record(EventKind.GATE_DECISION, ticket,
                               {"gate": "flow", "decision": "comment_failed", "note": str(error)[:300]})  # fmt: skip

    def _retry_comments(self) -> None:
        """Owner comments that failed earlier, for tickets still waiting for the owner in the same pause."""
        for ticket in self.ledger.tickets(State.WAITING_HUMAN, State.EXHAUSTED):
            if isinstance(self.ledger.facts(ticket).get("comment_pending"), dict):
                self._owned(ticket, self._retry_comment)

    def _retry_comment(self, ticket: str) -> Step:
        try:
            cfg = self.repos.get(self.ledger.ticket_repo(ticket))
            facts = self.ledger.facts(ticket)
            pending = facts.get("comment_pending")
            same_pause = isinstance(pending, dict) and str(pending.get("key", "")).endswith(
                f":{self._epoch(ticket)}")  # fmt: skip
            if cfg is None or not cfg.owner_comments or not same_pause:
                self._fact(ticket, comment_pending=None)  # the owner resumed since: this news is old
            else:
                self._send_comment(ticket, cfg)
        except Exception as error:  # noqa: BLE001 - one ticket's comment never stops the pass
            self.ledger.record(EventKind.GATE_DECISION, ticket,
                               {"gate": "flow", "decision": "comment_failed", "note": str(error)[:300]})  # fmt: skip
        return Step.IDLE

    def _send_comment(self, ticket: str, cfg: RepoConfig) -> None:
        facts = self.ledger.facts(ticket)
        pending = facts.get("comment_pending")
        if not isinstance(pending, dict):
            return
        key, text, tries = str(pending["key"]), str(pending["text"]), _int(pending.get("tries"))
        number = int(str(facts["issue"]))
        tag = f"<!-- ap-notice:{hashlib.sha256(f'{ticket}:{key}'.encode()).hexdigest()[:16]} -->"
        generation = self.ledger.generation()
        try:
            # The tag shows a comment that was sent but not recorded (a crash between the two) or whose outcome
            # was unknown: it is never sent twice.
            if not any(tag in body for body in self.forge.comments(cfg.repo, number)):
                body = "autopilot is waiting for you on this ticket.\n\n" + _shown(redact(text))
                try:
                    self.broker.comment(cfg.repo, number, f"{body}\n\n{tag}", ticket_id=ticket, generation=generation)
                except Refused:  # words the code host rules refuse (an issue-closing phrase): leave the reason out
                    short = "autopilot is waiting for you on this ticket. The reason is in the daily report."
                    self.broker.comment(cfg.repo, number, f"{short}\n\n{tag}", ticket_id=ticket, generation=generation)
        except (ForgeTemporaryError, OutcomeUnknown, LedgerError):
            return  # still pending: again on a later pass
        except Refused:
            if tries + 1 < 3:
                self._fact(ticket, comment_pending={**pending, "tries": tries + 1})
                return
        self._fact(ticket, **{f"commented.{key}": True, "comment_pending": None})

    def _fact(self, ticket: str, **values: object) -> None:
        self.ledger.record(EventKind.FACT, ticket, values)
