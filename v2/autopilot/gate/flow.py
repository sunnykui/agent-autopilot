"""One ticket from the issue to the merge (SPEC §4.2, §5), and the scheduler pass that drives tickets.

Everything the flow knows about a ticket lives in the ledger (state, facts,
evidence), so a pass that crashes is simply run again: it continues from the
last recorded fact. Writes to the code host go through the broker; nothing the
writer says is sent anywhere — pull request text is written by the gate.
"""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import fnmatch
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from autopilot.gate import checklist, context, diagnosis, e2e, quota, ramp, seeds, supplychain
from autopilot.gate.analysis import BLOCKED, Analysis, protected_named, text_key
from autopilot.gate.analysis import STAGE as ANALYSIS_STAGE
from autopilot.gate.approvals import RULES, ApprovalError
from autopilot.gate.broker import OutcomeUnknown, Refused, ReviewPolicy, branch_of
from autopilot.gate.claims import CLAIMED
from autopilot.gate.dream import MemoryBook, current_memory
from autopilot.gate.executor import (
    APPROVAL,
    Candidate,
    PatchRejected,
    Reason,
    is_protected,
    looks_secret,
)
from autopilot.gate.flow_bench import FlowBenchMixin
from autopilot.gate.flow_claims import FlowClaimsMixin
from autopilot.gate.flow_local_review import FlowLocalReviewMixin
from autopilot.gate.flow_publish import FlowPublishMixin
from autopilot.gate.flow_review import FlowReviewMixin
from autopilot.gate.flow_types import _AFTER_MERGE as _AFTER_MERGE
from autopilot.gate.flow_types import _BEFORE_MERGE as _BEFORE_MERGE
from autopilot.gate.flow_types import _BOT_REVIEWERS as _BOT_REVIEWERS
from autopilot.gate.flow_types import _CLOSING_WORD as _CLOSING_WORD
from autopilot.gate.flow_types import _FINISH_WALK as _FINISH_WALK
from autopilot.gate.flow_types import _NOT_DEFERRABLE as _NOT_DEFERRABLE
from autopilot.gate.flow_types import _OWNER_MERGE_WALK as _OWNER_MERGE_WALK
from autopilot.gate.flow_types import _PATH_SHAPE as _PATH_SHAPE
from autopilot.gate.flow_types import _PR_BODY_TAG as _PR_BODY_TAG
from autopilot.gate.flow_types import _PREREQUISITE_BEFORE as _PREREQUISITE_BEFORE
from autopilot.gate.flow_types import _PREREQUISITE_LIST as _PREREQUISITE_LIST
from autopilot.gate.flow_types import _PREREQUISITE_NEGATED as _PREREQUISITE_NEGATED
from autopilot.gate.flow_types import _PROOF_FIRST as _PROOF_FIRST
from autopilot.gate.flow_types import _SCOPE_CONVENTIONAL as _SCOPE_CONVENTIONAL
from autopilot.gate.flow_types import _SCOPE_FILE as _SCOPE_FILE
from autopilot.gate.flow_types import _SCOPE_PATH as _SCOPE_PATH
from autopilot.gate.flow_types import _TRAILING_MARKER as _TRAILING_MARKER
from autopilot.gate.flow_types import ANALYSIS_TRIES as ANALYSIS_TRIES
from autopilot.gate.flow_types import BENCH_ANALYSIS as BENCH_ANALYSIS
from autopilot.gate.flow_types import BENCH_KEY as BENCH_KEY
from autopilot.gate.flow_types import BENCH_REVIEW as BENCH_REVIEW
from autopilot.gate.flow_types import BENCH_SECONDS as BENCH_SECONDS
from autopilot.gate.flow_types import BENCH_WORK as BENCH_WORK
from autopilot.gate.flow_types import CHECKS as CHECKS
from autopilot.gate.flow_types import DEFERRABLE_CATEGORIES as DEFERRABLE_CATEGORIES
from autopilot.gate.flow_types import DEFERRED_NOTE as DEFERRED_NOTE
from autopilot.gate.flow_types import DIFF_HINT_BYTES as DIFF_HINT_BYTES
from autopilot.gate.flow_types import FIX_FORWARD_BACKGROUND as FIX_FORWARD_BACKGROUND
from autopilot.gate.flow_types import FIX_FORWARD_SPECS as FIX_FORWARD_SPECS
from autopilot.gate.flow_types import FIX_FORWARD_WRITER as FIX_FORWARD_WRITER
from autopilot.gate.flow_types import FOLLOWUP_CHARS as FOLLOWUP_CHARS
from autopilot.gate.flow_types import FOLLOWUPS_MAX as FOLLOWUPS_MAX
from autopilot.gate.flow_types import HANDOVER_WAIT_MAX as HANDOVER_WAIT_MAX
from autopilot.gate.flow_types import HIGH_RISK_PATHS as HIGH_RISK_PATHS
from autopilot.gate.flow_types import HOLD_LABEL as HOLD_LABEL
from autopilot.gate.flow_types import INTAKE_TROUBLE_PASSES as INTAKE_TROUBLE_PASSES
from autopilot.gate.flow_types import INTAKE_TROUBLE_SECONDS as INTAKE_TROUBLE_SECONDS
from autopilot.gate.flow_types import KIND_LABELS as KIND_LABELS
from autopilot.gate.flow_types import LARGE_CHANGE_FILES as LARGE_CHANGE_FILES
from autopilot.gate.flow_types import LOGIN_QUICK_TRIES as LOGIN_QUICK_TRIES
from autopilot.gate.flow_types import LOGIN_WAIT_SECONDS as LOGIN_WAIT_SECONDS
from autopilot.gate.flow_types import MAX_BASE_RED_WAITS as MAX_BASE_RED_WAITS
from autopilot.gate.flow_types import MAX_BASE_SYNCS as MAX_BASE_SYNCS
from autopilot.gate.flow_types import MAX_DEFERRED as MAX_DEFERRED
from autopilot.gate.flow_types import MAX_FAULT_RETRIES as MAX_FAULT_RETRIES
from autopilot.gate.flow_types import MAX_PR_NOTES as MAX_PR_NOTES
from autopilot.gate.flow_types import MAX_RETRO_TRIES as MAX_RETRO_TRIES
from autopilot.gate.flow_types import MAX_REVIEWER_FAULTS as MAX_REVIEWER_FAULTS
from autopilot.gate.flow_types import MAX_SCOPE_FILES as MAX_SCOPE_FILES
from autopilot.gate.flow_types import NO_CHANGE_NOTE as NO_CHANGE_NOTE
from autopilot.gate.flow_types import NOTICE_CHARS as NOTICE_CHARS
from autopilot.gate.flow_types import OPEN_FINDINGS_NOTE as OPEN_FINDINGS_NOTE
from autopilot.gate.flow_types import OUTSIDE_REPOSITORY as OUTSIDE_REPOSITORY
from autopilot.gate.flow_types import PR_BODY_MAX_CHARS as PR_BODY_MAX_CHARS
from autopilot.gate.flow_types import PR_BODY_ONLY_MAX_EDITS as PR_BODY_ONLY_MAX_EDITS
from autopilot.gate.flow_types import PR_BODY_RECHECK_SECONDS as PR_BODY_RECHECK_SECONDS
from autopilot.gate.flow_types import PR_BODY_SETTLE_SECONDS as PR_BODY_SETTLE_SECONDS
from autopilot.gate.flow_types import PR_NOTE_CHARS as PR_NOTE_CHARS
from autopilot.gate.flow_types import PR_NOTES_BACKLOG as PR_NOTES_BACKLOG
from autopilot.gate.flow_types import PR_NOTES_KEPT as PR_NOTES_KEPT
from autopilot.gate.flow_types import PREREQUISITE_RECHECK_SECONDS as PREREQUISITE_RECHECK_SECONDS
from autopilot.gate.flow_types import PROTECTED_UNASKED as PROTECTED_UNASKED
from autopilot.gate.flow_types import PYTHON_TESTS as PYTHON_TESTS
from autopilot.gate.flow_types import QUOTA_KEY as QUOTA_KEY
from autopilot.gate.flow_types import REOPEN_GRACE_SECONDS as REOPEN_GRACE_SECONDS
from autopilot.gate.flow_types import REVIEW_NOTE as REVIEW_NOTE
from autopilot.gate.flow_types import ROOM_WAIT as ROOM_WAIT
from autopilot.gate.flow_types import SEED_MAX_BYTES as SEED_MAX_BYTES
from autopilot.gate.flow_types import STUCK_ROUNDS as STUCK_ROUNDS
from autopilot.gate.flow_types import TEXT_REFRESH_SECONDS as TEXT_REFRESH_SECONDS
from autopilot.gate.flow_types import TRIAGE_RESET_NOTE as TRIAGE_RESET_NOTE
from autopilot.gate.flow_types import WRITER_DECIDE as WRITER_DECIDE
from autopilot.gate.flow_types import WRITER_FAMILY_RESET as WRITER_FAMILY_RESET
from autopilot.gate.flow_types import WRITER_LESSONS as WRITER_LESSONS
from autopilot.gate.flow_types import WRITER_NO_TESTS_RULE as WRITER_NO_TESTS_RULE
from autopilot.gate.flow_types import WRITER_PROMPT as WRITER_PROMPT
from autopilot.gate.flow_types import WRITER_PROTECTED as WRITER_PROTECTED
from autopilot.gate.flow_types import WRITER_TESTS_RULE as WRITER_TESTS_RULE
from autopilot.gate.flow_types import WRITER_VERIFY_TRIES as WRITER_VERIFY_TRIES
from autopilot.gate.flow_types import Limits as Limits
from autopilot.gate.flow_types import RepoConfig as RepoConfig
from autopilot.gate.flow_types import ResumeError as ResumeError
from autopilot.gate.flow_types import ReviewRound as ReviewRound
from autopilot.gate.flow_types import Step as Step
from autopilot.gate.flow_types import _claimed_why as _claimed_why
from autopilot.gate.flow_types import _collect as _collect
from autopilot.gate.flow_types import _env_reset as _env_reset
from autopilot.gate.flow_types import _falling_to_one as _falling_to_one
from autopilot.gate.flow_types import _followups_fact as _followups_fact
from autopilot.gate.flow_types import _inert as _inert
from autopilot.gate.flow_types import _int as _int
from autopilot.gate.flow_types import _irreversible as _irreversible
from autopilot.gate.flow_types import _kind as _kind
from autopilot.gate.flow_types import _list_of_dicts as _list_of_dicts
from autopilot.gate.flow_types import _one_line as _one_line
from autopilot.gate.flow_types import _one_line_long as _one_line_long
from autopilot.gate.flow_types import _own_note as _own_note
from autopilot.gate.flow_types import _reviewers_only as _reviewers_only
from autopilot.gate.flow_types import _scope_tokens as _scope_tokens
from autopilot.gate.flow_types import _scopes_conflict as _scopes_conflict
from autopilot.gate.flow_types import _seed_of as _seed_of
from autopilot.gate.flow_types import _shown as _shown
from autopilot.gate.flow_types import _texts as _texts
from autopilot.gate.flow_types import _when as _when
from autopilot.gate.flow_types import _with_evidence as _with_evidence
from autopilot.gate.flow_types import is_high_risk as is_high_risk
from autopilot.gate.flow_types import owner_side_note as owner_side_note
from autopilot.gate.flow_types import parse_pr_body as parse_pr_body
from autopilot.gate.flow_types import prerequisites as prerequisites
from autopilot.gate.flow_types import resume_hint as resume_hint
from autopilot.gate.flow_types import writer_cannot_fix as writer_cannot_fix
from autopilot.gate.mirror import GitError, Mirror
from autopilot.gate.pressure import DRAIN_REASON
from autopilot.gate.references import TicketContext, collect, load_images
from autopilot.gate.retro import (
    GIVEN,
    RETRO,
    blocking_findings,
    failed_ci_and_gate_checks,
    failed_test_checks,
    learn,
    lesson_id,
    lessons_for_writer,
    lessons_in,
)
from autopilot.gate.retro import numbers as retro_numbers
from autopilot.gate.review import (
    parse_delta as review_parse_delta,
    FixForward,
    fence_for,
)
from autopilot.gate.rooms import apply_seed, precheck_login, stage_memory_files, stage_ticket_files, stage_workspace
from autopilot.gate.text import closing_keyword
from autopilot.gate.workers import ticket_lock
from autopilot.kernel import locks
from autopilot.kernel.interfaces import (
    AgentAdapter,
    Budget,
    EndReason,
    ForgeRejected,
    ForgeTemporaryError,
    Interrupted,
    IsolationError,
    Issue,
    LoginUnavailable,
    Notice,
    PullRequest,
    Role,
    Sandbox,
    SandboxBusy,
    TaskPackage,
    cost_fields,
)
from autopilot.kernel.ledger import EventKind, LedgerError, SlotsFull, Verdict
from autopilot.kernel.redact import redact
from autopilot.kernel.states import TERMINAL, State, TransitionError


@dataclass
class TicketFlow(FlowClaimsMixin, FlowPublishMixin, FlowLocalReviewMixin, FlowReviewMixin, FlowBenchMixin):
    def run_once(self) -> list[tuple[str, Step]]:
        """One pass: settle unknown writes, wake due waits, follow published work, continue, take new work."""
        done: list[tuple[str, Step]] = []
        self._holds = {}  # hold labels are read afresh each pass
        self._views = {}  # so are the issues themselves (closed, unassigned)
        if self.claims is not None:
            self.claims.new_pass()  # and so are the claims of the other hosts
        done += self.reap_workers()
        self._stop_halted_workers()
        self._ramp()
        self.broker.reconcile()
        self._wake_due()
        self._let_go()
        self._retry_comments()
        # First: what the owner approved or merged goes on in this same pass.
        for ticket in self.ledger.tickets(State.WAITING_HUMAN):
            if not self._repo_held(ticket) and self.ledger.facts(ticket).get("pull") and self.issue_gone(ticket):
                done.append((ticket, self._owned(ticket, self._owner_merged)))
                continue
            if self._held(ticket):
                continue
            if self._approved(ticket):
                done.append((ticket, self._owned(ticket, self._carry_on)))
            elif self._fault_fixed(ticket):
                done.append((ticket, self._owned(ticket, self._retry_fault)))
            elif self.ledger.facts(ticket).get("migration") or self.ledger.facts(ticket).get("owner_merge"):
                done.append((ticket, self._owned(ticket, self._owner_merged)))
            elif self._edited_since_block(ticket):
                done.append((ticket, self._owned(ticket, self._wake_edited)))
        for ticket in self.ledger.tickets(State.WAITING_RESOURCE, State.EXHAUSTED):  # the same, for the other stops
            if not self._repo_held(ticket) and self.ledger.facts(ticket).get("pull") and self.issue_gone(ticket):
                done.append((ticket, self._owned(ticket, self._owner_merged)))
        for ticket in self.ledger.tickets(State.PUBLISHED, State.ENQUEUED):
            if not self._held(ticket):
                done.append((ticket, self._owned(ticket, self.settle)))
        drain_now = self._draining_why()
        for ticket in self.ledger.tickets(State.CLAIMED, State.RUNNING):
            if self._held(ticket):  # a ticket held in work gives its slot back (a held host would starve otherwise)
                done.append((ticket, self._owned(ticket, self._park_held)))
            elif (
                drain_now
                and self.workers is not None
                and not locks.is_held(ticket_lock(self.ledger, ticket))
                and not self._ready_without_room(ticket)
            ):
                done.append((ticket, self._owned(ticket, lambda t: self._park_drain(t, drain_now))))
            else:
                done.append((ticket, self._begin(ticket)))
        self._finish_merged()
        self._sync_claims()
        self._retrospect_one()
        self._settle_auto_checklists()
        for repo in self.repos.values():
            try:
                claimed = self.intake(repo)
            except Exception as error:  # noqa: BLE001 - one repository's trouble does not stop the others
                self.notifier.notify(Notice(f"{repo.repo}:intake:{type(error).__name__}", f"{repo.repo}: intake fails",
                                            f"{type(error).__name__}: {error}"[:300], False))  # fmt: skip
                continue
            if claimed is not None:
                done.append((claimed, self._begin(claimed)))
        return [(t, step) for t, step in done if step is not Step.IDLE or self.workers is None]

    def _owned(self, ticket: str, step: Callable[[str], Step]) -> Step:
        """Run ``step`` holding the ticket's lock; a ticket another process is at is left alone this pass."""
        try:
            with locks.held(ticket_lock(self.ledger, ticket), wait=0):
                return self._guarded(ticket, step)
        except locks.Busy:
            return Step.IDLE

    def _begin(self, ticket: str) -> Step:
        """Work on a ticket that holds a slot: in a worker of its own, or here."""
        if self.workers is None:
            return self._owned(ticket, self.work)
        return Step.STARTED if self.workers.start(ticket) else Step.IDLE

    def work_owned(self, ticket: str, prepare: Callable[[], None] = lambda: None) -> Step:
        """What a ticket worker does (``autopilot work-ticket``): with the ticket's lock, ``prepare`` (read
        the policies), then the ticket's work if it is still to do. Nothing happens without the lock."""

        def owned(ticket: str) -> Step:
            prepare()
            return self._park_held(ticket) if self._held(ticket) else self.work(ticket)

        return self._owned(ticket, owned)

    def _park_held(self, ticket: str) -> Step:
        """A ticket in work that is held (a hold label, or its repository's hold) waits without its execution slot
        (SPEC §3: only claimed and running tickets hold one) and goes on when the hold is gone."""
        if self.ledger.ticket(ticket).state not in (State.CLAIMED, State.RUNNING):
            return Step.IDLE
        self._notify(ticket, "held", "stopped by a hold label (or labels that cannot be read) on its issue, or by "
                     "its repository's hold: nothing is written until it is removed", urgent=False)  # fmt: skip
        return self._try_wait(ticket, lambda: self._wait_resource(ticket, "held: nothing is written until the hold "
                                                                  "is removed"))  # fmt: skip

    def worker_failed(self, ticket: str, why: str) -> None:
        """A ticket whose worker keeps failing goes to the owner."""
        self._try_wait(ticket, lambda: self._wait_human(ticket, why))

    def ramp_step(self) -> None:
        """Before anything that may fill a slot (also the owner's approvals)."""
        self._ramp()

    def reap_workers(self) -> list[tuple[str, Step]]:
        if self.workers is None:
            return []
        return [(t, Step.CRASHED) for t, what in self.workers.reap() if what not in ("done", "held")]

    def _stop_halted_workers(self) -> None:
        """Stop in-flight workers whose issue now carries a confirmed hold label or is closed/unassigned on the code
        host, freeing ``ticket_lock`` so ``_let_go`` and ``_park_held`` settle them in this same pass instead of
        letting a 20-minute model call burn out. Transient code-host errors never stop an active worker."""
        if self.workers is None:
            return
        for ticket in self.workers.running_tickets():
            if self._confirmed_held(ticket) or bool(self.issue_gone(ticket)):
                self.workers.stop(ticket)

    def _confirmed_held(self, ticket: str) -> bool:
        """Whether ``ticket`` is definitely held (repository hold or a confirmed hold label on the code host);
        ``False`` when the code host cannot be read so a passing network fault never kills a live worker."""
        cfg = self.repos.get(self.ledger.ticket_repo(ticket))
        if cfg is None or bool(cfg.hold):
            return True
        number = _int(self.ledger.facts(ticket).get("issue"))
        if number <= 0:
            return False
        try:
            held = any(self.forge.held(cfg.repo, number, label) for label in cfg.holds())
        except Exception:  # noqa: BLE001 - a transient read error never stops a live worker
            return False
        self._holds[(cfg.repo, number)] = held
        return held

    def _ramp(self) -> None:
        """The throughput ramp (``ramp``): one step a pass; a change is news for the owner."""
        change = (ramp.step if self.limits.ramp else ramp.fixed)(self.ledger, self.limits.slots)
        if change:
            level = ramp.current(self.ledger)
            self.notifier.notify(Notice(f"ramp:{level.since}", f"slots: {level.level}", change, False))

    def _held(self, ticket: str) -> bool:
        cfg = self.repos.get(self.ledger.ticket_repo(ticket))
        return cfg is None or bool(cfg.hold) or self._label_held(cfg, ticket)

    def _label_held(self, cfg: RepoConfig, ticket: str) -> bool:
        return self._issue_held(cfg, _int(self.ledger.facts(ticket).get("issue")), cfg.holds())

    def _issue_held(self, cfg: RepoConfig, number: int, labels: Sequence[str]) -> bool:
        """A hold label is on this issue, put there by someone with write access (SPEC §3: labels only
        tighten, and only theirs count). Read once per pass; when it cannot be told, the ticket waits."""
        if (cfg.repo, number) not in self._holds:
            try:
                self._holds[(cfg.repo, number)] = any(self.forge.held(cfg.repo, number, label) for label in labels)
            except Exception:  # noqa: BLE001 - not knowing means held, for this ticket only
                self._holds[(cfg.repo, number)] = True
        return self._holds[(cfg.repo, number)]

    def _retrospect_one(self) -> None:
        """At most one retrospective per pass, for a finished ticket that has none yet. It never fails the pass."""
        for ticket in self.ledger.tickets(State.CLOSED, State.MERGED, State.EXHAUSTED, State.RELEASED):
            if self.ledger.ticket(ticket).state is State.MERGED and self._delivers(ticket):
                continue  # SPEC §7: on closing; a delivered ticket closes after production verification
            facts = self.ledger.facts(ticket)
            if RETRO in facts or _int(facts.get("retro_failures")) >= MAX_RETRO_TRIES:
                continue
            if facts.get("adopted") and not _int(facts.get("fix_forwards")):
                continue  # merged by another host, which learns from its own work; nothing of it was done here
            if float(str(facts.get("retro_login_wait") or 0)) > self.clock():
                continue  # its login ran out; tried again once it may be renewed
            try:
                paths: list[str] = []
                features: checklist.Features | None = None
                retro_mirror: Mirror | None = None
                if facts.get("head") and facts.get("base"):
                    mirror = retro_mirror = self.mirrors(self.ledger.ticket_repo(ticket))
                    changes = mirror.changes(str(facts["base"]), mirror.tree_of(str(facts["head"])))
                    paths = [c.path for c in changes]
                    try:
                        features = seeds.diff_features(mirror, changes)
                    except Exception:  # noqa: BLE001 - without the lines only the checks that need none are counted
                        features = None
                figures = retro_numbers(self.ledger, ticket, paths)
                repo = self.ledger.ticket_repo(ticket)
                cfg = self.repos.get(repo)
                takeover_summary = ""
                takeover_paths: list[str] = []
                ticket_state = self.ledger.ticket(ticket).state
                if (
                    cfg is not None
                    and ticket_state in (State.RELEASED, State.EXHAUSTED)
                    and (facts.get("head") or figures.writer_runs > 0 or figures.owner_actions > 0)
                ):
                    takeover_summary, takeover_paths = self._human_takeover_evidence(
                        ticket, cfg, facts, retro_mirror
                    )
                    if retro_mirror is None and takeover_paths:
                        retro_mirror = self.mirrors(repo)
                if cfg is not None:  # v1's seven rules and candidates, report-only (written once)
                    seeds.install(self.ledger, repo, high_risk_dirs=cfg.high_risk_dirs)
                if paths:  # before this ticket's own lessons count; only reviews of its final head
                    checklist.observe(self.ledger, ticket, repo, paths, str(facts["head"]), features)
                if self.retro_agent is None:
                    self._fact(ticket, **{RETRO: asdict(figures)})
                else:
                    # What the reviewers and the test check found, so a lesson can name a real mechanism.
                    learn(figures, self.retro_agent, self.rooms, self.ledger, seconds=self.retro_seconds,
                          findings=blocking_findings(self.ledger, ticket),
                          test_failures=failed_test_checks(self.ledger, ticket),
                          ci_failures=failed_ci_and_gate_checks(self.ledger, ticket),
                          mirror=retro_mirror, base_sha=str(facts.get("base") or ""),
                          snapshot_bytes=cfg.snapshot_bytes if cfg is not None else 50_000_000,
                          takeover_summary=takeover_summary, takeover_paths=takeover_paths)  # fmt: skip
                    for entry in checklist.propose(self.ledger, repo, lessons_in(self.ledger, repo)):
                        self._notify(ticket, f"checklist {entry.id}", (
                            f"lessons of category {entry.category} came from {len(entry.sources)} tickets"
                            f" ({', '.join(entry.sources)}); a report-only check now watches {entry.where()}"
                        ), urgent=False, report_only=True)  # fmt: skip
                if cfg is not None and cfg.auto_apply_checklist:
                    ready_batch = checklist.batch(self.ledger, repo, auto_only=True)
                    if ready_batch:
                        sig = checklist.subject(ready_batch)
                        note = checklist.apply_batch(self.ledger, repo, sig, f"auto:{repo}:{sig}", auto_only=True)
                        self._notify(ticket, f"checklist auto {sig[:12]}", note, urgent=False, report_only=True)
            except LoginUnavailable as error:  # the login, not the retrospective: never counted as a try
                self._fact(ticket, retro_login_wait=self.clock() + LOGIN_WAIT_SECONDS,
                           retro_error=f"{type(error).__name__}: {error}"[:300])  # fmt: skip
            except Exception as error:  # noqa: BLE001 - learning is best effort; the ticket is already done
                # Kept apart from the numbers, and tried again on a later pass (a login may be back by then).
                self._fact(ticket, retro_failures=_int(facts.get("retro_failures")) + 1,
                           retro_error=f"{type(error).__name__}: {error}"[:300])  # fmt: skip
            return

    def _human_takeover_evidence(
        self, ticket: str, cfg: RepoConfig, facts: Mapping[str, object], mirror: Mirror | None
    ) -> tuple[str, list[str]]:
        """When autopilot released or exhausted a ticket that a human subsequently fixed and landed on ``base_branch``,
        pair autopilot's stall reason with the landed base commit diff so ``retro.learn`` learns the human fix."""
        issue_num = _int(facts.get("issue"))
        if issue_num <= 0:
            return "", []
        git = mirror if mirror is not None else self.mirrors(cfg.repo)
        tip = ""
        with contextlib.suppress(ForgeTemporaryError, ForgeRejected, GitError, OSError):
            if self._issue_closed_on_host(cfg, ticket):
                tip = git.fetch(self.forge, cfg.repo, cfg.base_branch)
        if not tip:
            for ref in (f"refs/heads/{cfg.base_branch}", f"refs/remotes/origin/{cfg.base_branch}", cfg.base_branch):
                with contextlib.suppress(GitError):
                    tip = git.resolve(ref)
                    if tip:
                        break
        if not tip:
            return "", []
        own_shas = [str(facts.get(k) or "") for k in ("merge_sha", "head")]
        found = None
        with contextlib.suppress(GitError, OSError):
            found = git.find_issue_commit(tip, issue_num, exclude_shas=own_shas)
        if found is None:
            return "", []
        _sha, landed_paths, diff_excerpt = found
        stop_reasons: list[str] = []
        for ev in reversed(self.ledger.events(kind=EventKind.TICKET, ticket_id=ticket)):
            rsn = str(ev.payload.get("reason") or "").strip()
            to = str(ev.payload.get("to") or "")
            if rsn and to in ("waiting_human", "exhausted", "released"):
                stop_reasons.append(f"{to}: {rsn[:240]}")
                if len(stop_reasons) >= 2:
                    break
        stall_header = f"autopilot halted with ({'; '.join(reversed(stop_reasons))})\n" if stop_reasons else ""
        return f"{stall_header}{diff_excerpt}", landed_paths

    def _settle_auto_checklists(self) -> None:
        """Apply ready checklist promotions/retirements immediately when ``auto_apply_checklist`` is on, so noisy
        blocking checks that reached ``RETIRE_HITS`` do not linger waiting for another retrospective."""
        for repo, cfg in self.repos.items():
            if not cfg.auto_apply_checklist or cfg.hold or cfg.paused:
                continue
            with contextlib.suppress(Exception):
                ready_batch = checklist.batch(self.ledger, repo, auto_only=True)
                if ready_batch:
                    sig = checklist.subject(ready_batch)
                    note = checklist.apply_batch(self.ledger, repo, sig, f"auto:{repo}:{sig}", auto_only=True)
                    self._notify(f"checklist:{repo}", f"checklist auto {sig[:12]}", note, urgent=False, report_only=True)

    def _guarded(self, ticket: str, step: Callable[[str], Step]) -> Step:
        """One ticket's fault stays with that ticket: it waits (for a resource or the owner), the pass goes on."""
        try:
            return step(ticket)
        except ForgeTemporaryError as error:
            busy = f"code host: {error}"[:300]
            return self._try_wait(ticket, lambda: self._wait_resource(ticket, busy))
        except Exception as error:  # noqa: BLE001 - any other fault is a bug or a surprise: the owner looks
            why = f"unexpected {type(error).__name__}: {error}"[:300]
            self.ledger.record(EventKind.GATE_DECISION, ticket, {"gate": "flow", "decision": "fault", "note": why})
            self._fact(ticket, fault_code=self.code_version)
            return self._try_wait(ticket, lambda: self._wait_human(ticket, why))

    def _fault_fixed(self, ticket: str) -> bool:
        """The ticket waits for the owner because of a fault of the gate's own, and the gate's code has
        changed since (a new version was installed): worth one more try without the owner, at most
        ``MAX_FAULT_RETRIES`` times. Any other pause still needs the owner."""
        facts = self.ledger.facts(ticket)
        if not self.code_version or facts.get("fault_code") == self.code_version:
            return False
        if _int(facts.get("fault_retries")) >= MAX_FAULT_RETRIES:
            return False
        faults = [e for e in self.ledger.events(kind=EventKind.GATE_DECISION, ticket_id=ticket)
                  if e.payload.get("decision") == "fault"]  # fmt: skip
        last = self.ledger.events(kind=EventKind.TICKET, ticket_id=ticket)[-1]
        # This pause is the fault's: the latest move, made after the fault, with the fault's own words. A pause
        # recorded before versions were (no fault_code) counts as made by an older version.
        return (
            bool(faults) and last.seq > faults[-1].seq and last.payload.get("to") == State.WAITING_HUMAN.value
            and last.payload.get("reason") == faults[-1].payload.get("note")
        )  # fmt: skip

    def _retry_fault(self, ticket: str) -> Step:
        if not self._fault_fixed(ticket):  # read again under the ticket's lock
            return Step.IDLE
        current = self.ledger.ticket(ticket)
        if current.resume_to is None:
            return Step.IDLE
        tries = _int(self.ledger.facts(ticket).get("fault_retries")) + 1
        try:
            self.ledger.move_ticket(
                ticket, current.resume_to, slot_limit=self.limits.slots,
                reason=f"the gate's code changed since its fault: trying again ({tries} of {MAX_FAULT_RETRIES})",
                along=[(EventKind.FACT, {"fault_retries": tries, "fault_code": None, "writer_failures": 0,
                                         "writer_verify_refusals": 0, "reviewer_faults": 0})],
            )  # fmt: skip
        except (TransitionError, LedgerError):
            return Step.IDLE  # no slot free now: the next pass tries again
        return Step.PENDING

    def _try_wait(self, ticket: str, wait: Callable[[], Step]) -> Step:
        try:
            return wait()
        except (TransitionError, LedgerError):
            return Step.IDLE  # already waiting or finished; nothing more to do this pass

    def _wake_due(self) -> None:
        now = self.clock()
        draining = bool(self._draining_why())
        for ticket in self.ledger.tickets(State.WAITING_RESOURCE):
            current = self.ledger.ticket(ticket)
            facts = self.ledger.facts(ticket)
            wait_drain = bool(facts.get("wait_drain"))
            needs_room = current.resume_to in (State.CLAIMED, State.RUNNING) and not self._ready_without_room(ticket)
            if draining and needs_room:
                continue  # install still draining: stay parked without 30s RUNNING <-> WAITING_RESOURCE churn
            wake: str = current.wake or ""
            due = wake.startswith("at:") and float(wake[3:]) <= now
            reason = "wait over"
            if not draining and wait_drain:
                due, reason = True, "install finished"
            if not due:
                wb = facts.get("wait_bench_configs")
                if isinstance(wb, dict) and any(
                    self._agent_config(name) != cfg for name, cfg in wb.items() if isinstance(name, str)
                ):
                    due, reason = True, "agent configuration changed"
            if due and current.resume_to is not None:
                if current.resume_to in (State.CLAIMED, State.RUNNING) and self._held(ticket):
                    continue  # still held: it would only take a slot to give it back
                if current.resume_to in (State.CLAIMED, State.RUNNING) and not facts.get("head"):
                    rcfg = self.repos.get(self.ledger.ticket_repo(ticket))
                    if rcfg is not None and rcfg.prerequisite_patterns and self._open_prerequisites(
                        rcfg, _int(facts.get("issue")), str(facts.get("title", "")), str(facts.get("body", ""))
                    ):
                        # Prerequisite still open: extend wake in place without occupying a slot or spawning a worker.
                        self.ledger.bump_wake(ticket, f"at:{now + PREREQUISITE_RECHECK_SECONDS:.0f}")
                        continue
                try:
                    self.ledger.move_ticket(ticket, current.resume_to, reason=reason, slot_limit=self.limits.slots)
                except SlotsFull:
                    continue  # this one waits for a slot; others may wake into states that take none
                clears: dict[str, object] = {}
                if facts.get("wait_bench_configs"):
                    clears["wait_bench_configs"] = None
                if wait_drain:
                    clears["wait_drain"] = None
                if clears:
                    self._fact(ticket, **clears)

    def intake(self, cfg: RepoConfig) -> str | None:
        """Claim the oldest eligible issue, if a slot and the per-repository allowance are free (no model call)."""
        if self.ledger.slots_in_use() >= min(self.limits.slots, self.ledger.slot_cap()):
            self._refresh_running(cfg)
            return None
        # During an install drain, take nothing new once a peer shares the queue or a ticket is already drain-parked,
        # so the install swap window is never raced by a newly claimed ticket.
        if self._draining_why() and (
            self.claims is not None
            or any(self.ledger.facts(t).get("wait_drain") for t in self.ledger.tickets(State.WAITING_RESOURCE))
        ):
            self._refresh_running(cfg)
            return None
        # Two hosts share the work (claims): one that already has work and is loaded or being updated takes nothing
        # new; a free peer claims it within a pass. Nothing claimed here is ever let go for that (2026-12-08).
        if self.claims is not None and self.ledger.slots_in_use() >= 1 and self._pressure_why(heavy=True):
            self._refresh_running(cfg)
            return None
        if cfg.paused or cfg.hold:
            return None
        if self.ledger.published_open(cfg.repo) + self._peer_claims(cfg) >= self._lim(cfg).max_published_open:
            self._refresh_running(cfg)  # nothing new is claimed, but edits to the tickets in work still count
            return None
        try:
            issues = sorted(self.forge.issues(cfg.repo, assignee=cfg.assignee), key=lambda i: i.number)
        except (ForgeTemporaryError, ForgeRejected) as error:  # this repository takes nothing this pass; the rest go on
            self._intake_failed(cfg, error)
            return None
        self._intake_worked(cfg)
        active_scopes: list[frozenset[str]] = []
        repo_prefix = f"{cfg.repo}#"
        for active_tid in self.ledger.tickets(State.CLAIMED, State.RUNNING, State.PUBLISHED, State.ENQUEUED):
            if not active_tid.startswith(repo_prefix):
                continue
            af = self.ledger.facts(active_tid)
            active_scopes.append(_scope_tokens(str(af.get("title", "")), str(af.get("body", ""))))
        active_scopes.extend(self._peer_scopes(cfg, issues))
        for issue in issues:
            if cfg.require_label and cfg.require_label not in issue.labels:
                continue
            holds = cfg.hold_on(issue.labels)
            if holds and self._issue_held(cfg, issue.number, holds):
                continue
            ticket = f"{cfg.repo}#{issue.number}"
            try:
                known = self.ledger.ticket(ticket).state
            except LedgerError:
                known = None
            reopening = known in TERMINAL and self._reopened(cfg, ticket, issue)
            if known is not None and known is not State.ELIGIBLE and not reopening:
                self._refresh_text(ticket, issue)
                continue  # already being handled (or finished, and its issue not reopened)
            if self._waits_for_prerequisites(cfg, issue.number, issue.title, issue.body):
                continue  # not claimed until its prerequisites are closed: no slot, no claim, no analysis
            if active_scopes and _scopes_conflict(_scope_tokens(issue.title, issue.body), active_scopes):
                continue  # serialize issues touching the same module/directory to prevent merge-conflict cascades
            if self.claims is not None and not self._claim_remote(cfg, issue.number):
                continue  # another host works it (or the claims cannot be read this pass)
            if reopening:
                self._reopen(ticket, issue)
                known = State.ELIGIBLE
            if known is None:
                self.ledger.create_ticket(ticket, cfg.repo)
            # Recorded (again) even for a known eligible ticket: a crash may have come between the two writes.
            self._fact(ticket, issue=issue.number, title=issue.title, body=issue.body, kind=_kind(issue))
            self._refresh_context(ticket, issue.body, force=True)  # the comments and links, before analysis reads them
            try:
                self.ledger.move_ticket(ticket, State.CLAIMED, reason="assigned", slot_limit=self.limits.slots)
            except SlotsFull:
                self._unclaim_remote(cfg, issue.number)  # not worked here after all: another host may take it
                return None
            return ticket
        return None

    def _peer_scopes(self, cfg: RepoConfig, issues: Sequence[Issue]) -> list[frozenset[str]]:
        """The scopes of the tickets another host works (its live claims that are not waiting), so overlapping work
        is serialised over both hosts the way this host counts its own (claimed, running, published, enqueued).
        A claim holds only the issue number: its title and body come from this pass's listing of the owner's issues
        (no extra read); a claimed issue missing from the listing adds nothing."""
        if self.claims is None:
            return []
        try:
            found = self.claims.of(cfg.repo)
        except (ForgeTemporaryError, ForgeRejected):
            return []  # not readable this pass: each claim is still refused one by one in _claim_remote
        book = self.claims
        theirs = {n for n, c in found.items()
                  if c.state == CLAIMED and c.active and not book.mine(c) and book.fresh(c)}  # fmt: skip
        return [_scope_tokens(issue.title, issue.body) for issue in issues if issue.number in theirs]

    def _open_prerequisites(self, cfg: RepoConfig, number: int, title: str, body: str) -> list[int]:
        """The prerequisites the ticket names (``prerequisites``) whose issues are still open. Each is read at most
        every ``PREREQUISITE_RECHECK_SECONDS``; one that cannot be read counts as open (not knowing is no reason to
        start), one that does not exist as closed."""
        waiting: list[int] = []
        for wanted in prerequisites(f"{title}\n{body}", cfg.prerequisite_patterns, own=number):
            key = (cfg.repo, wanted)
            known = self._prerequisites.get(key)
            if known is None or self.clock() - known[1] >= PREREQUISITE_RECHECK_SECONDS:
                try:
                    view = self.forge.issue_view(cfg.repo, wanted)
                    known = (view is not None and view.state == "open", self.clock(),
                             f"{view.title}\n{view.body}" if view is not None else "")  # fmt: skip
                except (ForgeTemporaryError, ForgeRejected):
                    known = (True, self.clock(), known[2] if known is not None else "")
                self._prerequisites[key] = known
            if known[0]:
                waiting.append(wanted)
        self._prerequisite_news(cfg, number, tuple(waiting))
        return waiting

    def _prerequisite_news(self, cfg: RepoConfig, number: int, waiting: tuple[int, ...]) -> None:
        """The log and the owner hear of a wait for prerequisites: the log once per set waited for, the owner once
        per set when the wait has lasted ``prerequisite_notify_after`` seconds, or at once when a prerequisite
        names this ticket as its own (each waits for the other: nothing would ever start). Told from the log, so a
        restarted gate neither tells again nor starts the clock over. Nothing about the wait itself changes."""
        if not waiting:
            self._prerequisites_told.pop((cfg.repo, number), None)
            return
        ticket = f"{cfg.repo}#{number}"
        told = self._prerequisites_told.get((cfg.repo, number))
        if told is None or told[0] != waiting:
            same = list(waiting)
            events = [e for e in self.ledger.events(kind=EventKind.GATE_DECISION, ticket_id=ticket)
                      if e.payload.get("prerequisites") == same]  # fmt: skip
            began = [e.ts for e in events if e.payload.get("decision") == "waits_for_prerequisites"]
            if not began:
                self.ledger.record(EventKind.GATE_DECISION, ticket, {
                    "gate": "intake", "decision": "waits_for_prerequisites", "prerequisites": same})
            told = (waiting, min(began) if began else self.clock(),
                    any(e.payload.get("decision") == "prerequisite_notice" for e in events))
            self._prerequisites_told[(cfg.repo, number)] = told
        if told[2]:
            return
        each_other = [n for n in waiting
                      if number in prerequisites(self._prerequisites.get((cfg.repo, n), (True, 0.0, ""))[2],
                                                 cfg.prerequisite_patterns, own=n)]  # fmt: skip
        hours = (self.clock() - told[1]) / 3600
        if not each_other and hours * 3600 < cfg.prerequisite_notify_after:
            return
        names = ", ".join(f"#{n}" for n in waiting)
        text = (f"{names} and this ticket name each other as prerequisites ({', '.join(f'#{n}' for n in each_other)}):"
                " neither will ever start. Remove one of the two lines, or close one of the issues."
                if each_other else
                f"has waited {hours:.0f} h for prerequisite {names} to be closed and keeps waiting. If it no longer"
                " depends on it, edit the line out of the issue; it starts by itself once the prerequisite closes.")
        self.notifier.notify(Notice(f"{ticket}:prerequisites:{names}", f"{ticket}: waits for prerequisite {names}",
                                    text, False))  # fmt: skip
        self.ledger.record(EventKind.GATE_DECISION, ticket, {
            "gate": "intake", "decision": "prerequisite_notice", "prerequisites": list(waiting),
            "each_other": each_other})
        self._prerequisites_told[(cfg.repo, number)] = (waiting, told[1], True)

    def _waits_for_prerequisites(self, cfg: RepoConfig, number: int, title: str, body: str) -> bool:
        """At intake: the issue names a prerequisite that is still open."""
        return bool(cfg.prerequisite_patterns) and bool(self._open_prerequisites(cfg, number, title, body))

    def _prerequisite_wait(self, ticket: str, cfg: RepoConfig, facts: Mapping[str, object]) -> Step | None:
        """A ticket claimed before it named an open prerequisite (or before the option was on) waits for it before
        analysis, with a wake time, never for the owner. Work that already began goes on as it began."""
        if not cfg.prerequisite_patterns or facts.get("head"):
            return None
        waiting = self._open_prerequisites(cfg, _int(facts.get("issue")), str(facts.get("title", "")),
                                           str(facts.get("body", "")))  # fmt: skip
        if not waiting:
            return None
        names = ", ".join(f"#{n}" for n in waiting)
        return self._wait_resource(ticket, f"waiting for prerequisite {names} to be closed",
                                   seconds=PREREQUISITE_RECHECK_SECONDS)  # fmt: skip

    def _unclaim_remote(self, cfg: RepoConfig, number: int) -> None:
        if self.claims is None:
            return
        try:
            claim = self.claims.of(cfg.repo).get(number)
            if claim is not None and self.claims.mine(claim) and claim.state == CLAIMED:
                self.claims.drop(claim)
        except (ForgeTemporaryError, ForgeRejected):
            pass  # left to the sync: an eligible ticket's claim of this host goes there too

    def _reopened(self, cfg: RepoConfig, ticket: str, issue: Issue) -> bool:
        """A finished ticket whose issue is open and assigned to the owner again (the listing says so, and so does
        the issue itself read by number). Only a while after the gate's own last move on the ticket: the gate closes
        issues itself, and a listing that lags behind its close is no reopening."""
        moved = [e.ts for e in self.ledger.events(kind=EventKind.TICKET, ticket_id=ticket)]
        if not moved or self.clock() - moved[-1] < REOPEN_GRACE_SECONDS:
            return False
        try:
            view = self.forge.issue_view(cfg.repo, issue.number)
        except (ForgeTemporaryError, ForgeRejected):
            return False  # not knowing is no reason to start work: the next pass asks again
        assigned = view is not None and cfg.assignee.casefold() in {name.casefold() for name in view.assignees}
        if view is None or view.is_pull or view.state != "open" or not assigned:
            return False
        pull = str(self.ledger.facts(ticket).get("pull") or "")
        if pull.isdigit():
            try:
                old = self.forge.pull_request(cfg.repo, int(pull))
            except (ForgeTemporaryError, ForgeRejected):
                return False
            if old is not None and not old.merged and not old.closed and not self._handed_back(ticket, old):
                # Its pull request is still open (someone may be working on it): new work would push over it.
                return False
        return True

    def _handed_back(self, ticket: str, pull: PullRequest) -> bool:
        """Whether an open pull request is the gate's own one, left when the gate let the ticket go with the hold
        label: the label is off again, so the owner hands the ticket back and the new life carries on on the same
        branch and pull request (2026-12-20: such tickets were never taken again while the notice said they would
        be). A ticket let go without the label (before 2026-12-18) keeps waiting for its pull request to close."""
        if pull.head_branch != branch_of(ticket):
            return False
        released = [e for e in self.ledger.events(kind=EventKind.GATE_DECISION, ticket_id=ticket)
                    if e.payload.get("gate") == "flow" and e.payload.get("decision") == "released"]  # fmt: skip
        return bool(released and released[-1].payload.get("hold_label"))

    def _reopen(self, ticket: str, issue: Issue) -> None:
        """Start a finished ticket again as fresh work: its history stays in the log, its per-attempt facts and
        counters start over (a claim after this is a claim like any other), ``reopens`` counts the new lives."""
        reopens = _int(self.ledger.facts(ticket).get("reopens")) + 1
        # The branch as the code host has it now: the earlier lives' pushes (this host's or a peer's) are the gate's
        # own, so the new life may push over them (``Broker.push``), and an open pull request on it is reused.
        try:
            branch_head = self.forge.branch_head(self.ledger.ticket_repo(ticket), branch_of(ticket)) or None
        except (ForgeTemporaryError, ForgeRejected):
            branch_head = None
        fresh: dict[str, object] = {
            "reopens": reopens, "head": "", "base": "", "pull": "", "merge_sha": "", "feedback": [], "hints": [],
            "writer_failures": 0, "writer_verify_refusals": 0, "writer_families": [], "writer_runs": 0,
            "reviewer_faults": 0, "base_syncs": 0,
            "base_red_waits": 0, "ci_base_waits": 0, "merge_suite_heals": 0,
            "base_redo": False, "fix_forwards": 0, "fix_forward_wait": "",
            "acceptance_failures": 0, "seed_patch": None, "seed_start": None, "seed_families": None,
            "verify_specs": [], "migration": None, "owner_merge": None, "needs_approval": None, "ci_pending": None,
            "merged_by_owner": None, "analysis_of": None, "analysis": None, "analysis_failed_of": None,
            "analysis_failures": 0, "analysis_blocked_of": None, "edit_woken": None, "pr_notes_seen": [],
            "pr_notes_backlog": [], "comment_pending": None,
            "fault_retries": 0, "fault_code": None, "adjudicated_heads": [], "adjudication": None,
            "adjudicators_failed": [], "writer_said": None, "retro_failures": 0, **_env_reset(),
            "assumptions": [], "published_assumptions": [], "outside_release_of": None, "outside_release_text": None,
            "protected_warned": None, "family_reset_done": None, "preferred_writer_family": None, "stalled_writers": [],
            "stuck_triage_done": None, "stuck_triage": None, "deferred_followups": [],
            "retro": None, "adopted_claim": None, "adopted_from": None,
            "claimed_elsewhere": None, "notified_foreign_claim": None, "adopted_branch_head": branch_head,
            "resolve_threads": [], "pr_body": "", "published_pr_body": "", "pr_notes_pending": None, "rules_signed": None,
            "owner_resumes": 0, "local_review": None,
            "cost_allowance_base": round(self._ticket_cost(ticket), 4),  # a new life: the full cost allowance again
        }  # fmt: skip
        self.ledger.reopen_ticket(
            ticket, reason=f"issue #{issue.number} is open and assigned again",
            along=[(EventKind.FACT, fresh),
                   (EventKind.GATE_DECISION, {"gate": "flow", "decision": "reopened", "ticket": ticket,
                                              "note": f"life {reopens + 1}"})],
        )  # fmt: skip

    def _finish_merged(self) -> None:
        """A merged ticket of a repository with no delivery has nothing after the merge to wait for: the gate says so
        on its issue, closes it and finishes the ticket (delivering repositories close after verification)."""
        for ticket in self.ledger.tickets(State.MERGED, State.DEPLOYED, State.VERIFIED):
            cfg = self.repos.get(self.ledger.ticket_repo(ticket))
            if cfg is not None and cfg.handoff and self.claims is not None:
                self._owned(ticket, self._hand_off)  # another host accepts it and closes its issue
            elif cfg is not None and not self._delivers(ticket):
                self._owned(ticket, self._finish_undelivered)

    # -- the work on one ticket ---------------------------------------------

    def work(self, ticket: str) -> Step:
        state = self.ledger.ticket(ticket).state
        if state is State.CLAIMED:
            self.ledger.move_ticket(ticket, State.RUNNING, reason="started")
        elif state is not State.RUNNING:
            return Step.IDLE
        facts = self.ledger.facts(ticket)
        cfg = self.repos[self.ledger.ticket_repo(ticket)]
        if self._lim(cfg).ticket_cost_stop_usd > 0 and facts.get("cost_allowance_base") is None:
            # Record the starting allowance before pre-work analysis so analysis spend counts towards the stop.
            self._fact(ticket, cost_allowance_base=round(self._ticket_cost(ticket), 4))
            facts = self.ledger.facts(ticket)
        mirror = self.mirrors(cfg.repo)
        if not facts.get("base"):
            try:
                base = mirror.fetch(self.forge, cfg.repo, cfg.base_branch)
            except ForgeTemporaryError as error:
                return self._wait_resource(ticket, f"could not fetch: {error}")
            self._fact(ticket, base=base)
        # A candidate already tested, reviewed and signed only has to be pushed: that opens no room, so neither a
        # loaded host nor an install's drain holds it back (app #304, 2026-12-08).
        ready = self._no_room_left(ticket, cfg)
        step = (
            self._prerequisite_wait(ticket, cfg, facts)
            or (None if ready else self._host_busy(ticket))
            or (None if ready else self._analyse(ticket, cfg))
        )  # fmt: skip
        if step is not None:
            return step
        while True:
            halted = self._halt(ticket, cfg)  # the issue may have been closed or held while the last step ran
            if halted is not None:
                return halted
            facts = self.ledger.facts(ticket)
            # Each turn starts a writer (heavy: it builds and tests in its room) or, for a candidate nobody has
            # objected to yet, the judging rooms (light: remote models, and tests that wait for their lane).
            room = not self._no_room_left(ticket, cfg)
            step = self._host_busy(
                ticket, heavy=not (bool(facts.get("head")) and not _texts(facts.get("feedback")))
            ) if room else None
            if step is not None:
                return step
            # The hard cost stop: only before something more is spent (a candidate left only to push goes on).
            step = self._cost_stop(ticket, cfg) if room else None
            if step is not None:
                return step
            # A candidate nobody has objected to yet is judged to the end (after a wait, a crash or the owner's
            # resume) instead of asking the writer to change work that may already be right; the budget is for
            # the work that goes back to the writer.
            pending = bool(facts.get("head")) and not _texts(facts.get("feedback"))
            if not pending and self._used_up(ticket, cfg, facts):
                self.ledger.move_ticket(ticket, State.EXHAUSTED, reason="review rounds or writer runs used up")
                told = self._owner_context(ticket)
                self._notify(ticket, "exhausted",
                             f"used up its review rounds or writer runs.{told} {resume_hint(ticket)}",
                             urgent=False)  # fmt: skip
                return Step.EXHAUSTED
            if not pending:  # a writer round starts from the base as it is now, not from where the ticket began
                step = self._analyse(ticket, cfg)
                if step is not None:
                    return step
                facts = self.ledger.facts(ticket)
                step = self._catch_up_base(ticket, cfg, facts)
                if step is Step.AGAIN:
                    continue
                if step is not None:
                    return step
            step = None if pending else self._write(ticket, cfg, facts)
            if step is Step.AGAIN:
                continue
            if step is not None:
                return step
            step = self._judge(ticket, cfg)
            if step is not None and step is not Step.AGAIN:
                return step

    def _ticket_cost(self, ticket: str) -> float:
        """What the ticket's model runs have cost so far (USD), every stage, every life (``Ledger.spent``)."""
        return self.ledger.spent(ticket)

    def _remaining_cost_allowance(self, ticket: str, cfg: RepoConfig) -> float | None:
        """Remaining USD before ``work.ticket_cost_stop_usd`` is reached, or ``None`` when the cost stop is off."""
        limit = self._lim(cfg).ticket_cost_stop_usd
        if limit <= 0:
            return None
        raw = self.ledger.facts(ticket).get("cost_allowance_base")
        spent = self._ticket_cost(ticket)
        if raw is None:
            self._fact(ticket, cost_allowance_base=round(spent, 4))
            return limit
        base = float(raw) if not isinstance(raw, bool) and isinstance(raw, (int, float)) else 0.0
        return max(0.0, base + limit - spent)

    def _cost_stop(self, ticket: str, cfg: RepoConfig) -> Step | None:
        """The hard cost stop (option work.ticket_cost_stop_usd; 0: off): a ticket whose cost since its allowance
        began (``cost_allowance_base``, the cost when the owner last resumed it, written with the resume) reaches the
        stop goes to the owner. A resume gives the same amount again, so the spend is bounded by the stop times the
        owner's resumes. A ticket with no allowance yet (one in flight when the stop was switched on) gets one that
        starts now: its past cost is recorded as the base on this first look, and only what it costs from here
        counts."""
        limit = self._lim(cfg).ticket_cost_stop_usd
        if limit <= 0:
            return None
        raw = self.ledger.facts(ticket).get("cost_allowance_base")
        spent = self._ticket_cost(ticket)
        if raw is None:
            self._fact(ticket, cost_allowance_base=round(spent, 4))
            return None
        base = float(raw) if not isinstance(raw, bool) and isinstance(raw, (int, float)) else 0.0
        if spent < base + limit:
            return None
        since = f" ({spent - base:.2f} USD since you last resumed it)" if base else ""
        return self._wait_human(ticket, (
            f"this ticket has cost {spent:.2f} USD{since}, the cost stop is {limit:.2f} USD and it is not merged yet; "
            f"resume it to give it the same amount ({limit:.2f} USD) again, or narrow or close the issue"
        ), along=[(EventKind.FACT, {"cost_stop": {"spent": round(spent, 4), "base": round(base, 4),
                                                   "limit": limit}})])  # fmt: skip

    def _pressure_why(self, heavy: bool = False) -> str:
        """Why a room should not start now, "" when it may: for a heavy one (a writer) host load, steal, disk
        and an install; for the others disk and an install. A host that cannot be measured is not busy:
        measuring never stops the work."""
        try:
            return self.pressure() if heavy else self.light_pressure()
        except Exception:  # noqa: BLE001 - see above
            return ""

    def _protected_unasked(self, cfg: RepoConfig, facts: Mapping[str, object], paths: Sequence[str]) -> list[str]:
        """Protected files the candidate changes although the ticket never names one (its title and body only: a
        comment cannot ask for it), sent back to the writer once per life of the ticket before any test or review
        (option autonomy.decide_ambiguities). Not after a pull request exists (a CI fix there is the owner's
        signature as before), and never for a migration: those follow SPEC §3 and §6.4 from the start."""
        if not cfg.decide_ambiguities or facts.get("protected_warned") or facts.get("pull"):
            return []
        touched = [p for p in paths if is_protected(p, cfg.protected)]
        if not touched or any(p.startswith(d.rstrip("/") + "/") for p in paths for d in cfg.migration_dirs):
            return []
        if protected_named(f"{facts.get('title', '')}\n{facts.get('body', '')}", cfg.protected):
            return []
        return touched

    def _no_room_left(self, ticket: str, cfg: RepoConfig) -> bool:
        """The candidate passed its test check and the reviews its policy asks for now, and its analysis is current:
        what is left (waiting for a signed rule change, or the push) runs in no room, so neither a loaded host nor
        an install's drain holds it (app #304, 2026-12-08). Anything still to do (a review a new checklist entry
        asks for, an edited issue to analyse) waits for the host as before."""
        facts = self.ledger.facts(ticket)
        head, base = facts.get("head"), facts.get("base")
        if not isinstance(head, str) or not head or not isinstance(base, str) or _texts(facts.get("feedback")):
            return False
        if self.ledger.latest_evidence(ticket, head).get(("test_validity", None)) is not Verdict.PASS:
            return False
        mirror = self.mirrors(cfg.repo)
        paths = [c.path for c in mirror.changes(base, mirror.tree_of(head))]
        asked = frozenset(e.id for e in checklist.required(self.ledger, cfg.repo, paths))
        required = self._required_families(paths, cfg, self._supply_chain(cfg, base, head), facts=facts)
        wrote = self._wrote(facts)
        wrote_all = self._wrote_all(facts)
        policy = ReviewPolicy(
            required, wrote, asked, wrote_all,
            allow_same_family=self._allow_same_family(cfg, facts, head, wrote, wrote_all),
        )
        return policy.satisfied_by(checklist.families_passed(self.ledger, ticket, head, set(asked)))

    def _draining_why(self) -> str:
        why = self._pressure_why(heavy=False)
        return why if why == DRAIN_REASON else ""

    def _ready_without_room(self, ticket: str) -> bool:
        cfg = self.repos.get(self.ledger.ticket_repo(ticket))
        if cfg is None:
            return False
        try:
            return self._no_room_left(ticket, cfg)
        except Exception:  # noqa: BLE001
            return False

    def _park_drain(self, ticket: str, why: str) -> Step:
        if self.ledger.ticket(ticket).state not in (State.CLAIMED, State.RUNNING):
            return Step.IDLE
        return self._try_wait(ticket, lambda: self._wait_drain(ticket, why))

    def _wait_drain(self, ticket: str, why: str) -> Step:
        self._fact(ticket, wait_drain=True)
        return self._wait_resource(ticket, why, seconds=self.pressure_wait_seconds)

    def _host_busy(self, ticket: str, heavy: bool = False) -> Step | None:
        """A room is not started on a host that is short of disk or being updated, and a writer not on one that
        is overloaded: the ticket waits a short while like for any resource."""
        why = self._pressure_why(heavy)
        if not why:
            return None
        if why == DRAIN_REASON:
            return self._wait_drain(ticket, why)
        return self._wait_resource(ticket, why, seconds=self.pressure_wait_seconds)

    def _analyse(self, ticket: str, cfg: RepoConfig) -> Step | None:
        """Analysis before work, once per text of the ticket (an edited issue is analysed again). A blocked
        ticket waits for the owner before any writer time is spent; resuming it unedited goes on as it is."""
        if not self.analysts or self.analyst is None:
            return None
        facts = self.ledger.facts(ticket)
        title, body = str(facts.get("title", "")), str(facts.get("body", ""))
        key = self._key(facts)
        if cfg.release_outside_repo and facts.get("outside_release_of") == key and not facts.get("head"):
            return self._release_outside(ticket, cfg, key, str(facts.get("outside_release_text", "")))  # unfinished
        if facts.get("analysis_of") == key:
            return None
        began = bool(facts.get("head"))
        if not facts.get("analysis_of") and began:
            return None  # work that began before there was an analysis goes on as it began
        failures = _int(facts.get("analysis_failures")) if facts.get("analysis_failed_of") == key else 0
        if failures >= ANALYSIS_TRIES:
            if facts.get("edit_woken"):
                return self._unanalysed_edit(ticket, key)
            return None  # this text could not be analysed: the work goes on without it, as before analysts
        # Route complexity with a fast model first (when configured), then pick that tier's analyst pool.
        pool = list(self.analysts)
        context_text = self._context_text(facts)
        analyst_runner = self.analyst(cfg.repo)
        if self.analyst_routers and self.analyst_tiers:
            routers = [
                a for a in self.analyst_routers
                if not self._benched(a.name, BENCH_ANALYSIS) and not self._quota_back(a.capabilities().family)
            ]
            try:
                tier = analyst_runner.tier_of(routers, ticket, title, body, context_text) if routers else None
            except (SandboxBusy, IsolationError, GitError):
                tier = None
            if tier and tier in self.analyst_tiers:
                seen_a: set[str] = set()
                ordered: list[AgentAdapter] = []
                for cand in (*self.analyst_tiers[tier], *self.analysts):
                    if cand.name not in seen_a:
                        seen_a.add(cand.name)
                        ordered.append(cand)
                pool = ordered
        # An analyst benched for failing again and again is not asked (and paid) again before its bench ends.
        # Prefer families that are not out of quota so an exhausted family does not burn a doomed run first.
        unbenched = [a for a in pool if not self._benched(a.name, BENCH_ANALYSIS)]
        free = [a for a in unbenched if not self._quota_back(a.capabilities().family)] or unbenched
        if not free:  # every analyst is benched: a wait until the first bench ends, never a failed analysis
            back = min(self._benched(a.name, BENCH_ANALYSIS) or self.clock() for a in pool)
            return self._wait_resource(ticket, "every analyst is benched until " + _when(back),
                                       seconds=self._seconds_until(back))  # fmt: skip
        mark = max((e.seq for e in self.ledger.events(ticket_id=ticket)), default=0)
        try:
            found = analyst_runner.analyse(free, ticket, str(facts["base"]), title, body,
                                                   self._context_text(facts), protected=cfg.protected,
                                                   **self._files_arg(ticket, facts),
                                                   **self._decide_arg(cfg),
                                                   **self._prior_arg(facts))  # fmt: skip
        except LoginUnavailable as error:
            self._analysts_ran(ticket, mark, answered=False)
            return self._wait_login(ticket, self.analysts[0].name, f"analysis: {error}")
        except SandboxBusy as error:
            self._analysts_ran(ticket, mark, answered=False)
            return self._wait_resource(ticket, f"analysis: {error}", seconds=ROOM_WAIT)
        except (IsolationError, GitError) as error:
            found = None
            self.ledger.record(EventKind.GATE_DECISION, ticket, {"gate": "analysis", "decision": "room_failed",
                                                                 "note": str(error)[:300]})  # fmt: skip
        self._analysts_ran(ticket, mark, answered=found is not None)
        if not began and self._key(self.ledger.facts(ticket)) != key:
            # The issue changed while it was analysed (an edit, or an edit taken back): this verdict is of text the
            # ticket no longer has, and must not let the current text start (SPEC §3). The current text is analysed.
            self.ledger.record(EventKind.GATE_DECISION, ticket, {"gate": "analysis", "decision": "text_changed",
                                                                 "key": key})  # fmt: skip
            return self._wait_resource(ticket, "the issue changed during its analysis: analysed again", seconds=60)
        if found is None:  # only a real verdict counts as analysed; a passing fault is tried again
            self._fact(ticket, analysis_failed_of=key, analysis_failures=failures + 1)
            if failures + 1 < ANALYSIS_TRIES:  # before any work: a short wait, then once more
                return self._wait_resource(ticket, "the analysis before work gave no answer", seconds=120)
            if facts.get("edit_woken"):
                return self._unanalysed_edit(ticket, key)
            return None
        verdict: dict[str, object] = {"analysis_of": key, "analysis": found.to_fact()}
        if found.verdict != BLOCKED:
            self._fact(ticket, **verdict, analysis_blocked_of=None, edit_woken=None)
        elif began:  # an edit in the middle of the work: the text is analysed, the analysis the work follows stays
            self._fact(ticket, analysis_of=key)
        if found.verdict != BLOCKED:
            return None
        outside = bool(found.reasons) and found.reasons[0].strip().lower().startswith(OUTSIDE_REPOSITORY)
        if outside:
            # The investigation found the cause, and it is not in this repository (data, a provider, another
            # service): a diagnosis for whoever filed the ticket, not a requirement that is wrong.
            self.ledger.record(EventKind.GATE_DECISION, ticket, {"gate": "analysis", "decision": "outside_repository",
                                                                 "key": key})  # fmt: skip
            why = "the read-only investigation found the cause outside this repository: " + "; ".join(
                r.strip()[len(OUTSIDE_REPOSITORY):].strip() if i == 0 else r for i, r in enumerate(found.reasons)
            )
        else:
            why = "the analysis before work found that the ticket cannot be done as written: " + "; ".join(
                found.reasons
            )
        if found.suggestion:
            why += f". Suggested rewrite: {found.suggestion}"
        why = why[:3000]
        if found.evidence:  # what the read-only investigation showed: whoever filed the ticket sees the findings
            why += "\n\nFindings of the read-only investigation (data from the tools):\n" + found.evidence
        if outside and cfg.release_outside_repo and not began:
            # Nothing here to change: the diagnosis goes on the issue, a hold label keeps the intake off it, and the
            # ticket is let go (option autonomy.release_outside_repo). Recorded first, so a restart finishes it.
            self._fact(ticket, outside_release_of=key, outside_release_text=why, analysis=found.to_fact())
            return self._release_outside(ticket, cfg, key, why)
        if began:  # an edit in the middle of the work: tell the owner, never stop work already under way
            self._notify(ticket, f"analysis {key}", why + ". The work goes on as it is; pause it to stop it",
                         urgent=False)
            return None
        # The block and the pause are one transaction: a crash between them would leave the ticket analysed and not
        # paused, and the writer would go on without the owner's say.
        then = (". Narrow the issue to what this repository should change (an edit is analysed again by itself), or "
                "close it; resume it as it is to work on it anyway") if outside else (
                ". Edit the issue (it is analysed again by itself), or resume it as it is")
        return self._wait_human(ticket, why + then, along=[(EventKind.FACT, {**verdict, "analysis_blocked_of": key})])

    def _release_outside(self, ticket: str, cfg: RepoConfig, key: str, why: str) -> Step:
        """Post the diagnosis once (a hidden tag finds it again after a restart), put the hold label on the issue,
        let the ticket go. Anything the code host refuses: the ticket waits for the owner, as without the option."""
        number = _int(self.ledger.facts(ticket).get("issue"))
        label = cfg.hold_labels[0] if cfg.hold_labels else HOLD_LABEL
        tag = f"autopilot-outside:{key[:24]}"
        if any(i.ticket_id == ticket for i in self.ledger.unresolved_intents()):
            return self._wait_resource(ticket, "a write to the code host has an unknown outcome", seconds=300)
        try:
            if not any(tag in body for body in self.forge.comments(cfg.repo, number)):
                text = (f"{why}\n\nNothing in this repository to change, so this ticket is let go. The label "
                        f"{label} keeps it from being picked up again: narrow the issue to what this repository "
                        f"should change and remove the label to have it worked.\n\n<!-- {tag} -->")
                self.broker.comment(cfg.repo, number, text, ticket_id=ticket, generation=self.ledger.generation())
            self.broker.add_label(cfg.repo, number, label, ticket_id=ticket, generation=self.ledger.generation())
            if not self.forge.held(cfg.repo, number, label):
                # Put on but not holding (the label rule counts only labels set by people with write access, and
                # the token's user may not be one): let go now, it would only be picked up again next pass.
                raise ForgeRejected(f"the label {label} was put on but does not hold the issue")
        except OutcomeUnknown:
            return self._wait_resource(ticket, "a write to the code host has an unknown outcome", seconds=300)
        except (Refused, ForgeTemporaryError, ForgeRejected, LedgerError) as error:
            self.ledger.record(EventKind.GATE_DECISION, ticket, {"gate": "analysis", "decision": "outside_not_posted",
                                                                 "note": str(error)[:300]})  # fmt: skip
            then = (f". It could not be posted on the issue ({str(error)[:200]}). Narrow the issue to what this "
                    "repository should change (an edit is analysed again by itself), or close it; resume it as it is "
                    "to work on it anyway")
            return self._wait_human(ticket, why + then, along=[(EventKind.FACT, {
                "analysis_of": key, "analysis_blocked_of": key, "outside_release_of": None})])  # fmt: skip
        self.ledger.record(EventKind.GATE_DECISION, ticket, {"gate": "analysis", "decision": "outside_released",
                                                             "label": label, "key": key})  # fmt: skip
        return self._release(ticket, "the cause is outside this repository; the diagnosis is on the issue")

    def _edited_since_block(self, ticket: str) -> bool:
        """The ticket waits because its analysis blocked it, and its text has changed since (an edit, or a comment
        of someone with write access: intake keeps both current). Edits never approve anything: the analysis runs
        again on the new text and decides as it does for any ticket (SPEC §3)."""
        facts = self.ledger.facts(ticket)
        blocked = facts.get("analysis_blocked_of")
        current = self.ledger.ticket(ticket)
        return bool(blocked) and current.wake == f"owner:{ticket}" and self._key(facts) != blocked

    def _wake_edited(self, ticket: str) -> Step:
        target = self.ledger.ticket(ticket).resume_to or State.RUNNING
        try:
            self.ledger.move_ticket(
                ticket, target, reason="its issue was edited: analysed again", slot_limit=self.limits.slots,
                along=[(EventKind.GATE_DECISION, {"gate": "analysis", "decision": "edited_after_block"}),
                       (EventKind.FACT, {"analysis_blocked_of": None, "analysis_of": None, "edit_woken": True,
                                         "edit_wakes": _int(self.ledger.facts(ticket).get("edit_wakes")) + 1})],
            )  # fmt: skip
        except SlotsFull:
            return Step.PENDING  # the edit stays: woken once a slot frees
        return Step.CLAIMED  # back in work: this pass begins it, and the analysis reads the new text

    def _unanalysed_edit(self, ticket: str, key: str) -> Step:
        """An edit woke a blocked ticket, and the new text could not be analysed: only an analysis or the owner
        lets that ticket start (an edit or a comment never does), so it waits again, for the next edit or a resume."""
        return self._wait_human(ticket, "the edited issue could not be analysed (no answer twice). Edit it again, or "
                                        "resume it to work on it as it is",
                                along=[(EventKind.FACT, {"analysis_blocked_of": key, "edit_woken": None})])

    def _key(self, facts: Mapping[str, object]) -> str:
        """What the ticket's analysis is tied to: its title, its body and the comments on it."""
        found = TicketContext.from_fact(facts.get("context"))
        return text_key(str(facts.get("title", "")), str(facts.get("body", "")),
                        found.discussion() if found is not None else "")  # fmt: skip

    def _context_text(self, facts: Mapping[str, object]) -> str:
        """The comments on the ticket and what it links to, as reference material ("" when there is none)."""
        found = TicketContext.from_fact(facts.get("context"))
        return found.render() if found is not None else ""

    def _image_dir(self, ticket: str) -> Path | None:
        if self.ticket_files is None:
            return None
        return self.ticket_files / "".join(c if c.isalnum() or c in "-_" else "_" for c in ticket)

    def _images(self, ticket: str, facts: Mapping[str, object]) -> dict[str, bytes]:
        """The images attached to the ticket, as the gate saved them (name -> bytes)."""
        return load_images(self._image_dir(ticket), TicketContext.from_fact(facts.get("context")))

    def _decide_arg(self, cfg: RepoConfig) -> dict[str, Any]:
        return {"decide": True} if cfg.decide_ambiguities else {}  # only when on: analysts without it keep working

    def _prior_arg(self, facts: Mapping[str, object]) -> dict[str, Any]:
        """The earlier analysis of this ticket, with or without evidence of an investigation: a new analysis (an
        edit, a comment) revises its plan and cases instead of starting over, and does not look into the same
        things again. Only when there is one: analysts without the parameter keep working."""
        found = Analysis.from_fact(facts.get("analysis"))
        return {"prior": found} if found is not None else {}

    def _files_arg(self, ticket: str, facts: Mapping[str, object]) -> dict[str, Any]:
        found = self._images(ticket, facts)
        return {"files": found} if found else {}

    def _writer_scope(self, facts: Mapping[str, object], mirror: Mirror, cfg: RepoConfig) -> list[str]:
        """The files a writer round is known to be about: what the candidate changes already (a rework) and what the
        analysis names, and with those, when the writer has to add an end-to-end spec, the folders of the specs (so
        the room of round one has that project's dependencies too). Empty when neither is known (the writer's room
        then gets every project's dependencies)."""
        scope: list[str] = []
        head, base = facts.get("head"), facts.get("base")
        if isinstance(head, str) and head and isinstance(base, str) and base:
            try:
                scope += [c.path for c in mirror.changes(base, mirror.tree_of(head))]
            except Exception:  # noqa: BLE001 - only the speed-up is lost: every project is copied
                return []
        analysis = self._analysis(facts)
        if analysis is not None:
            scope += list(analysis.files)
        if scope and e2e.needs_spec(analysis, cfg.e2e_rules, unanalysed=self._unanalysed(facts)):
            scope += e2e.spec_dirs(cfg.e2e_rules)
        return scope

    def _analysts_ran(self, ticket: str, mark: int, *, answered: bool) -> None:
        """Count what the analysts did since event ``mark``: each run without a usable answer (``no_answer``, not one
        out of quota) is a fault of that analyst (``_agent_fault``); the analyst whose answer was taken (the last one
        that ran, ``answered``) did its job."""
        ran = ""
        failed: dict[str, str] = {}  # each analyst's fault in this analysis, counted once (its retries included)
        for event in self.ledger.events(ticket_id=ticket, after=mark):
            payload = event.payload
            if event.kind is EventKind.COST and payload.get("stage") == ANALYSIS_STAGE:
                ran = str(payload.get("agent") or "")
            elif (event.kind is EventKind.GATE_DECISION and payload.get("gate") == ANALYSIS_STAGE
                  and payload.get("decision") == "no_answer" and payload.get("agent")
                  and not str(payload.get("note", "")).startswith(EndReason.QUOTA.value)):  # fmt: skip
                who, note = str(payload["agent"]), str(payload.get("note", ""))
                if who not in failed or diagnosis.classify(failed[who]).environment:
                    failed[who] = note  # a fault of the model counts over the environment's
        for name, note in failed.items():
            ended = note.startswith(f"{EndReason.COMPLETED.value}:")  # a finished answer may quote anything
            if not ended and quota.is_quota_text(note):
                continue  # quota hit reported as a crash: neither a model fault nor a withdrawn model
            if not ended and diagnosis.model_unavailable(note) is not None:
                self._bench_model(ticket, name, BENCH_ANALYSIS, note)
            else:
                self._agent_fault(ticket, name, BENCH_ANALYSIS, note)
        if answered and ran:
            self._agent_ok(ran, BENCH_ANALYSIS)

    def _analysis(self, facts: Mapping[str, object]) -> Analysis | None:
        """The analysis of the ticket's current text, if it is ready."""
        # The analysis of the text the ticket had when the work began stands for the whole of this work: a comment or
        # an edit that arrives meanwhile does not take it away (the next work pass analyses the new text), unless
        # that new text could not be analysed.
        if facts.get("analysis_of") != self._key(facts) and facts.get("analysis_failed_of") == self._key(facts):
            return None
        found = Analysis.from_fact(facts.get("analysis"))
        return found if found is not None and found.verdict != BLOCKED else None

    def _unanalysed(self, facts: Mapping[str, object]) -> bool:
        """The analysis was asked for and could not be made for the ticket's current text, so the work goes on
        without it. What it would have said (a browser case or none) is unknown: the end-to-end requirement stays
        rather than being dropped silently. A ticket labelled a chore or documentation has no user-visible case."""
        return (bool(self.analysts) and self.analyst is not None and facts.get("analysis_failed_of") == self._key(facts)
                and facts.get("kind") != "refactor")  # fmt: skip

    def _write(self, ticket: str, cfg: RepoConfig, facts: Mapping[str, object]) -> Step | None:
        """Run the writer once and turn its edits into a candidate. ``None`` means: go on to judging."""
        start = str(facts.get("head") or facts["base"])
        mirror = self.mirrors(cfg.repo)
        feedback = _texts(facts.get("feedback"))
        hints = tuple(_texts(facts.get("hints")))
        instructions = "Do what the ticket asks. Its text is in the reference material below."
        if feedback:
            instructions = "Your previous attempt was not accepted. Fix all of this, every instance:\n- " + "\n- ".join(
                feedback
            )
        # At most WRITER_LESSONS, and only about where this round works (or whole-repository advice learned from two
        # tickets): the newest three alone were often about elsewhere, read instead of the ticket (2026-12-09).
        memory_book = current_memory(self.ledger, cfg.repo)
        if memory_book is not None:
            hints = (*hints, memory_book.for_prompt())
        chosen = lessons_for_writer(self.ledger, cfg.repo, self._writer_scope(facts, mirror, cfg), cfg.writer_lessons,
                                    self.clock())  # fmt: skip
        learned = [
            f"[{x.category}] {x.scope or (', '.join(x.scopes) if x.scopes else 'whole repository')}: {x.text}"
            for x in chosen
        ]
        if learned:
            heading = (
                "Recent unconsolidated notes since last memory synthesis:\n- "
                if memory_book is not None
                else "Lessons from earlier tickets in this repository:\n- "
            )
            hints = (*hints, heading + "\n- ".join(learned))
        given = {GIVEN: [lesson_id(x) for x in chosen]} if chosen else {}  # recorded with the round: the report counts
        analysis = self._analysis(facts)
        forward = self._fix_forward_of(facts)
        if forward is not None:
            # The merged change's analysis is background; the acceptance failure is the goal (it stays with every
            # run of the fix forward: the acceptance's own feedback and hints go with the first candidate).
            instructions += "\n" + FIX_FORWARD_WRITER.format(merged=forward.merged[:12] or "not recorded")
            background = (FIX_FORWARD_BACKGROUND + analysis.for_writer(),) if analysis is not None else ()
            hints = (*background, forward.reported(), *hints)
        elif analysis is not None:
            if self._has_tests(cfg):
                instructions += (
                    "\nFollow the analysis in the reference material and make every acceptance case in it hold;"
                    " for each case checked by a test, add or extend a test that fails without the change."
                )
            else:
                instructions += (
                    "\nFollow the analysis in the reference material and make every acceptance case in it hold;"
                    " this repository runs no unit test suite (follow its AGENTS.md / CLAUDE.md and CI checks,"
                    " and do not add test files unless the ticket asks for one)."
                )
            hints = (analysis.for_writer(), *hints)
        rule_files = context.resolve(mirror, start, cfg.context_rules)
        if rule_files:
            instructions += (
                "\nThis repository's own working rules are in " + ", ".join(rule_files[:12]) + ": follow them"
                " (do not modify them unless the ticket asks for it)."
            )
        rubric_files = self._rubric_paths(cfg, mirror, start, analysis.rubrics if analysis is not None else ())
        if rubric_files:
            instructions += (
                "\nThis repository's CI review judges every change by " + ", ".join(rubric_files[:12]) + "."
                " Before finishing, check your change against every blocking item in them that applies, so that"
                " review finds nothing new (do not modify these files unless the ticket asks for it)."
            )
            if not feedback:
                rubric_digest = self._writer_rubric_hint(mirror, start, rubric_files)
                if rubric_digest:
                    hints = (*hints, rubric_digest)
        if feedback and _reviewers_only(feedback):
            flagged_ctx = self._finding_context_hint(mirror, start, _texts(facts.get("hints")))
            if flagged_ctx:
                hints = (*hints, flagged_ctx)
        pr_template = self._pr_template(mirror, start)
        if pr_template:
            real_base = str(facts.get("base") or start)[:12]
            instructions += (
                "\nThis repository defines .github/pull_request_template.md (included in the reference material)."
                " In your final reply, include the completed template inside <pr-body>...</pr-body> tags describing"
                f" your COMPLETE cumulative diff (`git diff autopilot-base`) against base `{real_base}` (NOT just the"
                " latest rework round). Keep every required heading and Q1-Q5 item if present, replace every"
                f" placeholder, NEVER cite ephemeral local sandbox commit SHAs (use `{real_base}` or omit raw commit"
                f" hashes), and ensure every claim in <pr-body> matches `git diff autopilot-base`."
            )
            if feedback:
                instructions += (
                    " Because this is a rework round, re-verify every claim in <pr-body> against"
                    " `git diff autopilot-base` and update any approach-change / repeated-patch rationale or"
                    " guard-provenance fields so the pull request body never contradicts the final code."
                )
            tpl_fence = fence_for(pr_template)
            hints = (*hints, f"Repository pull request template:\n{tpl_fence}\n{pr_template}\n{tpl_fence}")
            prev_body = str(facts.get("pr_body") or facts.get("published_pr_body") or "")
            if prev_body:
                prev_fence = fence_for(prev_body)
                hints = (
                    *hints,
                    f"Current pull request body to revise if needed:\n{prev_fence}\n{prev_body}\n{prev_fence}",
                )
        if e2e.needs_spec(analysis, cfg.e2e_rules, unanalysed=self._unanalysed(facts)):
            merged = self._merged_specs(cfg, ticket, facts, start) if forward is not None else []
            instructions += "\n" + (FIX_FORWARD_SPECS.format(specs=", ".join(merged[:5])) if merged
                                    else e2e.writer_text(cfg.e2e_rules))  # fmt: skip
        instructions += "\n" + e2e.touched_features_text()
        if cfg.protected:
            instructions += "\n" + WRITER_PROTECTED.format(paths=", ".join(cfg.protected[:8]))
        if cfg.decide_ambiguities:
            instructions += "\n" + WRITER_DECIDE
        talk = self._context_text(facts)
        prompt_tpl = (
            WRITER_PROMPT if self._has_tests(cfg) else WRITER_PROMPT.replace(WRITER_TESTS_RULE, WRITER_NO_TESTS_RULE)
        )
        task = TaskPackage(
            ticket,
            prompt_tpl.format(
                title=_one_line(str(facts.get("title", ""))), instructions=instructions, tests=cfg.test_hint
            ),
            hints=(f"The ticket as filed:\n{facts.get('body', '')}", *((talk,) if talk else ()), *hints),
        )
        # Counted before the run (a crash during it still counts); handed back when it never started or the
        # gate was stopped during it (a restart is not the writer's doing).
        runs = _int(facts.get("writer_runs"))
        self._fact(ticket, writer_runs=runs + 1)
        # The writer, then each backup in turn when its login or quota is out: a missing login is no reason
        # to wait while another family can write (reviews then come from a family other than the one that wrote).
        try:
            return self._write_with(
                ticket, cfg, facts, task, mirror, start, runs, given=given, memory_book=memory_book
            )
        except Interrupted:  # the gate is restarting: this run was cut short, not the writer's doing
            self._fact(ticket, writer_runs=runs)
            raise

    def _write_with(
        self, ticket: str, cfg: RepoConfig, facts: Mapping[str, object], task: TaskPackage, mirror: Mirror,
        start: str, runs: int, *, given: Mapping[str, object] | None = None, memory_book: MemoryBook | None = None,
    ) -> Step | None:  # fmt: skip
        """The rest of :meth:`_write`: the writers in turn, then the candidate."""
        missing: list[tuple[str, str]] = []  # (agent, why) whose login was out
        out_of_quota, salvage = "", ""
        back: list[float] = []  # when each writer family that is out of quota is back
        # Unfinished edits of an earlier run (timeout, quota, a refused patch) are the starting point of this one.
        seed = _seed_of(facts, start)
        if seed and looks_secret(seed):  # one kept before the gate looked for credentials in unfinished edits
            seed = b""
        # Every family whose edits are in what this run builds on (an earlier candidate, a kept unfinished patch,
        # the patch handed to the next writer): the reviews must include one family that wrote none of it.
        contributors = set(_texts(facts.get("writer_families"))) | (set(_texts(facts.get("seed_families")))
                                                                    if seed else set())  # fmt: skip
        partial, partial_writer = b"", None  # the latest unfinished edits of a writer that ran out of quota
        refused = ""  # what the writer room's exit gate sends back ("" to go on)
        verified_staged: list[str] = []
        room_verified = False
        writers = [self.writer, *self.backup_writers]
        preferred = facts.get("preferred_writer_family")
        if isinstance(preferred, str) and preferred:  # chosen by a family reset: it goes first
            self._fact(ticket, preferred_writer_family=None)
        reset = facts.get("family_reset_done")
        # And it keeps the line it began: a rework by the first family on top of its head would make both families
        # writers of it, and a two-family host would then have no independent family left to review it.
        initial_stalled = set(_texts(facts.get("stalled_writers")))
        stalled = set(initial_stalled)
        stalled_failure, stalled_in_pass = "", False
        lead = preferred if isinstance(preferred, str) and preferred else reset if isinstance(reset, str) else ""
        if lead or stalled:
            writers.sort(key=lambda w: (w.name in stalled, bool(lead) and w.capabilities().family != lead))
        raw_since = facts.get("handover_wait_since")
        handover_since: float | None = (
            float(raw_since) if not isinstance(raw_since, bool) and isinstance(raw_since, (int, float)) else None
        )
        waiting_handover = False
        for writer in writers:
            family = writer.capabilities().family
            benched = self._benched(writer.name, BENCH_WORK)
            if benched:  # its model cannot be used or timed out repeatedly: no room for it until its bench ends
                out_of_quota = out_of_quota or f"{writer.name}: benched until {_when(benched)}"
                back.append(benched)
                continue
            known = self._quota_back(family)
            if known:  # another ticket found it out of quota: no room, no run, until its reset
                out_of_quota = out_of_quota or f"{writer.name}: out of quota until {_when(known)}"
                back.append(known)
                continue
            if (stalled_in_pass or initial_stalled) and not back and self._leaves_no_reviewer(contributors, family):
                continue
            if back and self._leaves_no_reviewer(contributors, family):
                since = self.clock() if handover_since is None else handover_since
                if min(back) - since <= HANDOVER_WAIT_MAX:
                    waiting_handover = True
                    if handover_since is None:
                        handover_since = since
                        self._fact(ticket, handover_wait_since=since)
                    continue  # waits for the writer before it (``back``): the head stays reviewable by another family
            try:  # a login that is out turns the room away anyway: find out before anything is staged
                precheck_login(self.rooms, Role.WORK, writer, Budget(self._lim(cfg).work_timeout))
            except LoginUnavailable as error:
                missing.append((writer.name, f"model login: {error}"))
                continue
            try:
                room = self.rooms.open(Role.WORK)
                if given:
                    self._fact(ticket, **given)
                    given = None
            except SandboxBusy:
                self._fact(ticket, writer_runs=runs)
                return self._wait_resource(ticket, "no work room free", seconds=ROOM_WAIT)
            except IsolationError as error:
                if not diagnosis.classify(str(error)).environment:
                    raise  # not a known kind of trouble: a gate fault, as before
                return self._retry_or_human(ticket, facts, f"work room failed: {error}", runs=runs)
            try:
                baseline = self._stage_work_room(
                    room, mirror, str(facts.get("base") or start), start, cfg.snapshot_bytes
                )
                stage_ticket_files(room, self._images(ticket, facts))  # next to the repository, never in a patch
                if memory_book is not None:
                    stage_memory_files(room, memory_book.as_files())
                if seed and not apply_seed(room, seed):
                    seed = b""  # does not apply here: this run starts from the plain snapshot
                # The base's cached dependencies, so the writer type-checks and runs related tests itself before it
                # hands the patch back (2026-12-08: rounds were spent on type errors the writer could not see).
                staged: list[str] = []
                room_verified = False
                checker = self.checkers(cfg.repo)
                checker.last_writer_verified_clean = False
                dep_base = str(facts.get("base") or start)
                ready = checker.stage_writer_deps(room, mirror.tree_of(dep_base),
                                                  self._writer_scope(facts, mirror, cfg),
                                                  ready=staged)  # fmt: skip
                run_task = dataclasses.replace(task, instructions=task.instructions + ready) if ready else task
                result = writer.run(room, run_task, Budget(self._lim(cfg).work_timeout))
                patch = _collect(room, baseline, result)
                if (staged and patch.strip() and result.end_reason is EndReason.COMPLETED and not quota.hit(result)
                        and checker.writer_format(room, staged, patch)):
                    patch = _collect(room, baseline, result)  # what the formatter made of it
                # The exit gate: the gate type-checks what the writer hands back in this room, before the test runs.
                # Only a patch that can be kept as the next run's start: a refused one is never thrown away.
                refused = checker.writer_verify(room, staged, patch, baseline) if (
                    staged and patch.strip() and result.end_reason is EndReason.COMPLETED and not quota.hit(result)
                    and len(patch) <= SEED_MAX_BYTES and not looks_secret(patch)
                    and _int(facts.get("writer_verify_refusals")) < WRITER_VERIFY_TRIES) else ""  # fmt: skip
                room_verified = bool(not refused and checker.last_writer_verified_clean)
                verified_staged = list(staged)
            except LoginUnavailable as error:
                missing.append((writer.name, f"model login: {error}"))
                continue
            except IsolationError as error:
                return self._retry_or_human(ticket, facts, f"work room failed: {error}", runs=runs)
            finally:
                room.close()
            self.ledger.record(
                EventKind.COST,
                ticket,
                {
                    "stage": "write",
                    "agent": writer.name,
                    **cost_fields(result.usage),
                },
            )
            if result.end_reason is EndReason.NOT_LOGGED_IN:  # the login ran out, not the writer
                missing.append((writer.name, f"{writer.name}: not_logged_in"))
                continue
            self._login_ok(ticket, writer.name)
            if quota.hit(result):
                until = self._quota_out(family, quota.words(result))
                out_of_quota = out_of_quota or f"{writer.name}: out of quota until {_when(until)}"
                back.append(until)
                if patch.strip() and not looks_secret(patch):  # never handed to another model: not even a refusal
                    seed, partial, partial_writer = patch, patch, writer  # the next writer goes on from these edits
                    contributors.add(family)
                continue
            if (result.end_reason is not EndReason.COMPLETED
                    and diagnosis.model_unavailable(result.detail) is not None):  # fmt: skip
                # Its configured model cannot be used: the agent's configuration, not the work's nor the writer's
                # failure. Benched in this role; the next writer goes on in the same pass (a run nobody could make is
                # handed back below).
                until = self._bench_model(ticket, writer.name, BENCH_WORK, result.detail)
                out_of_quota = out_of_quota or f"{writer.name}: its model cannot be used, benched until {_when(until)}"
                back.append(until)
                continue
            if (
                result.end_reason in (EndReason.TIMEOUT, EndReason.CRASHED)
                and not patch.strip()
                and not diagnosis.classify(result.detail).environment
            ):
                stalled.add(writer.name)
                self._fact(ticket, stalled_writers=sorted(stalled))
                until = (
                    self._agent_fault(
                        ticket,
                        writer.name,
                        BENCH_WORK,
                        f"writer {result.end_reason.value} with no edits: {result.detail[-200:]}",
                    )
                    if writer.name not in initial_stalled
                    else 0.0
                )
                if until:
                    out_of_quota = out_of_quota or f"{writer.name}: benched until {_when(until)}"
                    back.append(until)
                else:
                    stalled_failure = stalled_failure or (
                        f"writer ended with {result.end_reason.value}: {result.detail[-600:]}"
                    )
                    stalled_in_pass = True
                continue
            if result.end_reason is EndReason.COMPLETED or patch.strip():
                self._agent_ok(writer.name, BENCH_WORK)
                if writer.name in stalled:
                    stalled.discard(writer.name)
                    self._fact(ticket, stalled_writers=sorted(stalled))
            break
        else:
            if partial and partial_writer is not None:
                # Nobody could finish, but one writer got some way: its edits become the candidate (SPEC §5.4
                # rule 9); the run counts. If they do not pass the patch gate they are kept for the next run.
                patch, writer, salvage = partial, partial_writer, "ran out of quota"
            elif stalled_failure and not missing and not back:
                return self._retry_or_human(ticket, facts, stalled_failure, runs=runs)
            else:
                self._fact(ticket, writer_runs=runs)  # nobody could write: not counted as a run
                if missing and not out_of_quota:
                    return self._wait_login(ticket, missing[0][0], "; ".join(why for _, why in missing))
                if back:  # until the first of them is back (the reset time its CLI named, or the fixed wait)
                    return self._wait_resource(ticket, out_of_quota, seconds=self._seconds_until(min(back)))
                return self._wait_resource(ticket, out_of_quota or missing[0][1])
        ended = not salvage and result.end_reason is EndReason.COMPLETED
        signal = diagnosis.writer_signal(result.final_text) if ended else None
        if signal is not None and signal.kind == "NEEDS_HUMAN_DECISION" and not patch.strip():
            # The writer asks the owner a question: one notice, and no failure of anybody's (the run is handed back).
            # Only when it changed nothing, as it is told: a writer that made the change and still wrote the line
            # did the work; the change goes on to the tests and reviews like any other.
            self._fact(ticket, writer_runs=runs)
            return self._wait_human(ticket, f"the writer needs a decision only you can make: {signal.text}")
        if signal is not None and signal.kind == "ENVIRONMENT" and not patch.strip():
            # It could not work because of the room (nothing was changed): the environment's trouble, not its own.
            self._fact(ticket, writer_runs=runs)
            return self._wait_environment(ticket, diagnosis.environment_class(signal.text), signal.text)
        if not salvage and result.end_reason is not EndReason.COMPLETED:
            if result.end_reason is EndReason.TIMEOUT and patch.strip():
                salvage = "timed out"  # the writer's own timeout is no defect: what it did is judged like any work
            else:
                return self._retry_or_human(
                    ticket, facts, f"writer ended with {result.end_reason.value}: {result.detail[-600:]}", runs=runs
                )
        parsed_pr_body = parse_pr_body(result.final_text) if ended else ""
        if not patch.strip():
            said = _one_line_long(result.final_text, 600) if ended else ""
            self._fact(ticket, writer_said=said)  # for the owner's notice if it comes to that
            if (
                parsed_pr_body
                and facts.get("head")
                and facts.get("pull")
                and parsed_pr_body != str(facts.get("published_pr_body") or "")
                and _int(facts.get("pr_body_only_edits")) < PR_BODY_ONLY_MAX_EDITS
            ):
                self._fact(ticket, writer_runs=runs)  # PR-body-only refresh does not consume a code-change writer run
                return self._refresh_pr_body_only(ticket, cfg, facts, parsed_pr_body)
            if facts.get("head"):
                disputes = diagnosis.writer_disputes(result.final_text) if ended else []
                if disputes:
                    step = self._adjudicate(ticket, cfg, facts, writer, disputes)
                    if step is not None:
                        return step
                if str(facts["head"]) in _texts(self.ledger.facts(ticket).get("adjudicated_heads")):
                    # The adjudicator spoke and the writer still changed nothing: the owner decides, with all of it.
                    return self._wait_human(ticket, "the writer changed nothing in response to the feedback, even "
                                                    "after the adjudicator upheld it" + self._owner_context(ticket))
                step = self._retry_or_human(ticket, facts, "the writer changed nothing in response to the feedback",
                                            detail=self._owner_context(ticket))
                if step is Step.AGAIN and ended and not disputes:
                    self._ask_for_dispute(ticket)  # its one retry: change the code, or say why the feedback is wrong
                return step
            return self._wait_human(ticket, "the writer found nothing to change" + self._owner_context(ticket))
        if refused:
            return self._refused_in_room(ticket, facts, start, patch, {*contributors, writer.capabilities().family},
                                         refused)  # fmt: skip
        executor = self.executors(cfg.repo)
        number = int(str(facts["issue"]))
        try:
            # A change to the rules goes all the way through tests and reviews, then waits for the owner's
            # signed approval before anything leaves the host (SPEC §3, second kind).
            candidate = executor.accept_patch(
                ticket, start, patch, f"autopilot: change for issue {number}\n\nRefs #{number}", allow_protected=True
            )
        except PatchRejected as rejected:
            said = f"The gate refused the change ({rejected.reason.value}): {rejected}"
            # Unfinished edits that the gate refused stay the starting point of the next run (never one with a secret).
            # The gate stops at the first reason it finds (a link can be refused before the scan for secrets), so
            # the reason alone says nothing about a credential: the patch is looked at here as well.
            keep = (bool(salvage) and rejected.reason is not Reason.SECRET and len(patch) <= SEED_MAX_BYTES
                    and not looks_secret(patch))  # fmt: skip
            made_by = {*contributors, writer.capabilities().family}
            if keep:
                said = f"Your previous run {salvage}; its edits are in your working tree. {said}"
            # Not a review round: what the reviewers asked for is still open, and goes back with the refusal.
            open_findings = self._open_findings(ticket, start)
            self._fact(ticket, feedback=[said, *([OPEN_FINDINGS_NOTE] if open_findings else [])], hints=open_findings,
                       seed_start=start if keep else None, seed_families=sorted(made_by) if keep else None,
                       seed_patch=base64.b64encode(patch).decode("ascii") if keep else None)  # fmt: skip
            return Step.AGAIN
        if salvage:
            note = f"the writer {salvage}; its edits were kept"
            salvaged = {"gate": "writer", "decision": "salvaged", "note": note}
            self.ledger.record(EventKind.GATE_DECISION, ticket, salvaged)
        elif room_verified:
            chk = self.checkers(cfg.repo)
            b_sha = str(facts.get("base") or start)
            try:
                cum_paths = [c.path for c in mirror.changes(b_sha, mirror.tree_of(candidate.head_sha))]
                patch_files = set(review_parse_delta(patch.decode("utf-8", "replace")).lines)
                cum_wanted = [p for p in chk.rules.projects if p.verify and any(p.owns(q) for q in cum_paths)]
                all_ran = bool(cum_wanted) and all(
                    p.dir in verified_staged
                    and any(p.owns(q) for q in patch_files)
                    and not any(fnmatch.fnmatchcase(f, pat) for f in p.files(cum_paths) for pat in p.cache_inputs)
                    for p in cum_wanted
                )
            except GitError:
                all_ran = False
            if all_ran and chk._verify_script(b_sha) is None:
                self.ledger.record_evidence(
                    ticket, "run_record", candidate.head_sha, Verdict.PASS,
                    detail={"exit": 0, "timed_out": False, "with": "writer_verify"},
                )
        # A new candidate is progress: earlier failures of the writer no longer count against it.
        family = writer.capabilities().family
        assumed = _texts(facts.get("assumptions"))  # every run's choices count: a rework keeps the earlier ones
        for line in diagnosis.writer_assumptions(result.final_text) if ended else []:
            shown = _inert(redact(line))[:300]
            if shown and not closing_keyword(shown) and shown not in assumed:
                assumed.append(shown)
        base_now = str(facts.get("base") or start)
        if base_now and start != base_now:
            before = {c.path: (c.new_mode, c.new_blob) for c in mirror.changes(base_now, mirror.tree_of(start))}
            after = {
                c.path: (c.new_mode, c.new_blob)
                for c in mirror.changes(base_now, mirror.tree_of(candidate.head_sha))
            }
            self._carry_rules_signature(
                ticket, cfg, mirror, (base_now, start), (base_now, candidate.head_sha), before, after
            )
        rs = facts.get("rules_signed")
        if (
            isinstance(rs, Mapping)
            and rs.get("base")
            and rs.get("head")
            and self.ledger.latest_evidence(ticket, candidate.head_sha).get((APPROVAL, RULES)) is not Verdict.PASS
        ):
            s_base, s_head = str(rs["base"]), str(rs["head"])
            try:
                before = {c.path: (c.new_mode, c.new_blob) for c in mirror.changes(s_base, mirror.tree_of(s_head))}
                after = {
                    c.path: (c.new_mode, c.new_blob)
                    for c in mirror.changes(base_now, mirror.tree_of(candidate.head_sha))
                }
                self._carry_rules_signature(
                    ticket, cfg, mirror, (s_base, s_head), (base_now, candidate.head_sha), before, after
                )
            except GitError:
                pass
        body_updates: dict[str, object] = {
            "pr_body_only_edits": 0,
            **({"writer_runs": runs, "base_redo": False} if facts.get("base_redo") else {}),
            "pr_body_refreshed_at": None,
            "pr_body_refreshed_head": None,
            "pr_notes_pending": None,
        }
        if parsed_pr_body:
            body_updates["pr_body"] = parsed_pr_body
        self._fact(ticket, head=candidate.head_sha, feedback=[], hints=[], writer_failures=0, writer_verify_refusals=0,
                   ci_base_waits=0, **({} if salvage and waiting_handover else {"handover_wait_since": None}),
                   writer_said=None, adjudication=None, **_env_reset(), assumptions=assumed[-6:],
                   head_writer_family=family, seed_patch=None, seed_start=None, seed_families=None,
                   writer_families=sorted({*contributors, family}), **body_updates)  # fmt: skip
        return None

    def _stage_work_room(
        self, room: Sandbox, mirror: Mirror, base_sha: str, start: str, max_bytes: int
    ) -> str:
        """Stage ``start`` in ``room`` while tagging the unmodified ``base_sha`` tree as ``autopilot-base`` when
        ``start`` moved past ``base_sha`` on a rework round."""
        start_tree = mirror.tree_of(start)
        if base_sha and base_sha != start:
            try:
                base_tree = mirror.tree_of(base_sha)
                if base_tree != start_tree:
                    base_snap = mirror.snapshot(base_tree, max_bytes=max_bytes)
                    prior_patch = mirror.patch_between(base_tree, start_tree)
                    try:
                        return stage_workspace(room, base_snap, base_patch=prior_patch)
                    except IsolationError:
                        room.run(["rm", "-rf", "repo"], timeout_seconds=60)
            except GitError:
                pass
        return stage_workspace(room, mirror.snapshot(start_tree, max_bytes=max_bytes))

    def _refused_in_room(
        self, ticket: str, facts: Mapping[str, object], start: str, patch: bytes, made_by: set[str], why: str
    ) -> Step:
        """The writer room's exit gate failed the patch (``TestChecker.writer_verify``): no candidate, no test room
        and no review round. The output goes back to the writer as feedback, with the open findings, and its edits
        stay the starting point of the next run (only a patch that can be kept is verified in the room). The run
        stays counted; the refusal is counted apart from the writer's failures (``writer_verify_refusals``), so it
        never uses up the retry a failed run gets: after ``WRITER_VERIFY_TRIES`` in a row the next patch goes on to
        the test runs."""
        open_findings = self._open_findings(ticket, start)
        said = f"The project's verify command (type check) failed in your room on your change:\n{why}"
        self.ledger.record(EventKind.GATE_DECISION, ticket, {"gate": "writer", "decision": "verify_failed_in_room",
                                                             "note": why[-300:]})  # fmt: skip
        self._fact(ticket, writer_verify_refusals=_int(facts.get("writer_verify_refusals")) + 1,
                   feedback=[said, *([OPEN_FINDINGS_NOTE] if open_findings else [])], hints=open_findings,
                   seed_start=start, seed_families=sorted(made_by),
                   seed_patch=base64.b64encode(patch).decode("ascii"))  # fmt: skip
        return Step.AGAIN

    def _judge(self, ticket: str, cfg: RepoConfig) -> Step | None:
        facts = self.ledger.facts(ticket)
        if not facts.get("head"):
            return None
        base, head = str(facts["base"]), str(facts["head"])
        mirror = self.mirrors(cfg.repo)
        changes = mirror.changes(base, mirror.tree_of(head))
        paths = [c.path for c in changes]
        analysis = self._analysis(facts)
        unasked = self._protected_unasked(cfg, facts, paths)
        if unasked and self.ledger.latest_evidence(ticket, head).get((APPROVAL, RULES)) is Verdict.PASS:
            unasked = []  # already signed (or signed before this rule existed): never thrown away
        if unasked:  # not a review round and no test run: told once, then the owner's signature decides as before
            # The writer goes on from the base with the candidate's other edits as its seed: taking the protected
            # edits back would itself be an edit of a protected file (the executor marks every run that touches one).
            keep = [p for p in paths if not is_protected(p, cfg.protected)]
            seed = mirror.patch_between(base, mirror.overlay(base, head, keep)) if keep else b""
            open_findings = self._open_findings(ticket, head)
            self._fact(ticket, protected_warned=True, head="", writer_families=[],
                       seed_patch=base64.b64encode(seed).decode("ascii") if seed else None,
                       seed_start=base if seed else None,
                       seed_families=sorted(self._wrote_all(facts) - {""}) if seed else None,
                       feedback=[PROTECTED_UNASKED.format(paths=", ".join(unasked[:10])),
                                 *([OPEN_FINDINGS_NOTE] if open_findings else [])],
                       hints=open_findings)  # fmt: skip
            return Step.AGAIN
        if e2e.needs_spec(
            analysis, cfg.e2e_rules, unanalysed=self._unanalysed(facts), changed=paths
        ) and not e2e.matching(
            [c.path for c in changes if c.status != "D"], cfg.e2e_rules.specs
        ) and not self._merged_specs(cfg, ticket, facts, head):  # a fix forward whose merged change has its spec
            # Not a review round and no test run: a plain check of the candidate's files, so it costs nothing.
            open_findings = self._open_findings(ticket, head)
            self._fact(ticket, feedback=[e2e.missing_feedback(cfg.e2e_rules, analysis),
                                         *([OPEN_FINDINGS_NOTE] if open_findings else [])],
                       hints=open_findings)  # fmt: skip
            return Step.AGAIN
        if self.ledger.latest_evidence(ticket, head).get(("test_validity", None)) is not Verdict.PASS:
            try:
                # A fix forward works on a base that holds the ticket's merged change: no new test has to fail
                # there (the next live acceptance run proves the fix), but every test must still pass.
                judgement = self.checkers(cfg.repo).check(ticket, base, head, paths, str(facts.get("kind", "fix")),
                                                          needs_proof=self._fix_forward_of(facts) is None)
            except SandboxBusy:
                return self._wait_resource(ticket, "execution room busy", seconds=ROOM_WAIT)
            except IsolationError as error:
                return self._retry_or_human(ticket, facts, f"test runs failed: {error}")
            if judgement.verdict is not Verdict.PASS:
                if judgement.base_red:  # the base branch fails the same check: not the change's doing
                    return self._wait_base_red(ticket, cfg, "base_red_waits", judgement.reasons[0], running=True)
                open_findings = self._open_findings(ticket, head)  # not a review round: those findings stay open
                self._fact(ticket, feedback=[*judgement.reasons, *([OPEN_FINDINGS_NOTE] if open_findings else [])],
                           hints=open_findings)  # fmt: skip
                return Step.AGAIN
        required = self._required_families(paths, cfg, self._supply_chain(cfg, base, head), facts=facts)
        writer_family = self._wrote(facts)
        step = self._review(ticket, cfg, base, head, required, writer_family, paths)
        if step is not None:
            return step
        # The base may have moved during the tests and reviews: a change pushed on the old one is only sent back as
        # conflicting seconds later (app #307, 2026-12-09: twice 13-22 s after the push), so it is brought up first.
        # A ticket that used up its syncs is pushed as before: a move that conflicts is ``settle``'s to handle. This
        # comes before a rule change asks for the owner's signature: they sign the head that is pushed, not one the
        # sync then replaces.
        try:
            if _int(facts.get("base_syncs")) < self._lim(cfg).max_base_syncs and self._base_moved(ticket, cfg):
                return self._sync_base(ticket, cfg, running=True, why="")
        except ForgeTemporaryError as error:
            return self._wait_resource(ticket, f"could not fetch: {error}")
        if self._mark_rules(ticket, cfg, head, paths):
            protected = [p for p in paths if is_protected(p, cfg.protected)]
            return self._wait_approval(ticket, RULES, head, (
                f"the change touches the rules ({', '.join(protected[:5])}); it passed the tests and "
                f"{required} independent reviews and waits for your signed approval before it is pushed"
            ))  # fmt: skip
        halted = self._halt(ticket, cfg)  # reviews take long: nothing is pushed for an issue closed meanwhile
        if halted is not None:
            return halted
        return self._publish(ticket, cfg, Candidate(ticket, base, head, tuple(paths)), required, writer_family)

    def _supply_chain(self, cfg: RepoConfig, base: str, head: str) -> list[str]:
        """Dependency-file signals of the change from ``base`` to ``head`` (gate/supplychain.py), kept per pair.
        A change that cannot be read counts as the signal (fails closed)."""
        key = (base, head)
        if key not in self._chain:
            mirror = self.mirrors(cfg.repo)
            try:
                self._chain[key] = supplychain.scan(mirror, mirror.changes(base, mirror.tree_of(head)))
            except (GitError, OSError, ValueError):
                self._chain[key] = ["the change could not be read to look for dependency-file signals"]
        return self._chain[key]

    def _publish(self, ticket: str, cfg: RepoConfig, candidate: Candidate, required: int, writer_family: str) -> Step:
        facts = self.ledger.facts(ticket)
        if facts.get("handover_wait_since") is not None:
            self._fact(ticket, handover_wait_since=None)
        number = int(str(facts["issue"]))
        title = _one_line(str(facts.get("title", "")))
        if closing_keyword(title):
            title = f"change for issue {number}"
        asked = frozenset(e.id for e in checklist.required(self.ledger, cfg.repo, candidate.paths))
        wrote_all = self._wrote_all(facts)
        policy = ReviewPolicy(
            required, writer_family, asked, wrote_all,
            allow_same_family=self._allow_same_family(cfg, facts, candidate.head_sha, writer_family, wrote_all),
        )
        # Publications go one at a time, so the repository's allowance of pushed, unfinished tickets holds
        # with several workers too (intake checks it as well, but two claimed tickets may publish at once).
        pub_lock = f"publish-{cfg.repo.replace('/', '__')}"
        with locks.held(self.ledger.lock_path(pub_lock)):
            already_pushed = self.ledger.was_pushed(ticket)
            others = self.ledger.published_open(cfg.repo) - int(already_pushed)
            if others >= self._lim(cfg).max_published_open:
                return self._wait_resource(ticket, "the repository's allowance of open pull requests is full")
            self.ledger.mark_pushed(ticket)
            step = self._push_and_open(ticket, cfg, candidate, policy, title, number, required, writer_family)
            if (
                step is not Step.PUBLISHED
                and not already_pushed
                and self.ledger.last_pushed(ticket, f"{cfg.repo}:{branch_of(ticket)}") is None
                and not any(
                    i.ticket_id == ticket and i.kind == "push" for i in self.ledger.unresolved_intents()
                )
            ):
                self.ledger.unmark_pushed(ticket)
            return step

    def _push_and_open(
        self, ticket: str, cfg: RepoConfig, candidate: Candidate, policy: ReviewPolicy, title: str, number: int,
        required: int, writer_family: str,
    ) -> Step:  # fmt: skip
        branch = branch_of(ticket)
        generation = self.ledger.generation()
        earlier = self.ledger.facts(ticket)
        try:
            self.broker.push(cfg.repo, branch, candidate, policy, generation=generation)
            test_line = (
                "- Tests checked by the gate: base vs candidate, new tests fail on the base"
                if self._has_tests(cfg)
                else "- Checked via repository CI checks (tests.required = false)"
            )
            summary = (
                f"Automated change for issue {number}.\n\n"
                f"- Candidate `{candidate.head_sha[:12]}` on `{candidate.base_sha[:12]}`\n"
                f"- Reviewed by {required} model family(ies), one other than the writer's\n"
                f"{test_line}"
            )
            specs = self._verify_specs(cfg, candidate)  # read by the owner's acceptance command
            if specs:
                summary += "\n\n" + "\n".join(specs)
            later = self._follow_ups(ticket, candidate.head_sha)
            if later:
                summary += "\n\nFollow-ups the review raised late (not blocking; worth a later ticket):\n" + "\n".join(
                    f"- {line}" for line in later
                )
            custom_body = str(earlier.get("pr_body") or "")
            decided = _texts(earlier.get("assumptions"))  # the writer's own choices (autonomy.decide_ambiguities)
            if decided and not custom_body:
                summary += "\n\nDecisions & Assumptions (made by the writer where the ticket left it open):\n" + (
                    "\n".join(f"- {line}" for line in decided)
                )
            deferred = _texts(earlier.get("deferred_followups"))  # what a stuck review's triage deferred
            if deferred:
                summary += f"\n\n{DEFERRED_NOTE}\n" + "\n".join(f"- {line}" for line in deferred)
            if custom_body:
                summary += "\n\n---\n\n" + custom_body
            # A pull request that is already open (a rework pushed to it) has the body of the first candidate: it is
            # written again when the specs, follow-ups, decisions or template body listed in it changed.
            stale = (
                _texts(earlier.get("verify_specs")) != specs
                or _texts(earlier.get("follow_ups")) != later
                or _texts(earlier.get("published_assumptions")) != decided
                or _texts(earlier.get("published_deferred")) != deferred
                or str(earlier.get("published_pr_body") or "") != custom_body
            )
            pull = self.broker.open_pull_request(
                cfg.repo, branch, cfg.base_branch, ticket_id=ticket, issue=number,
                title=f"autopilot: {title}"[:200], summary=summary, generation=generation, refresh_body=stale,
            )  # fmt: skip
        except OutcomeUnknown:
            return self._wait_resource(ticket, "a write to the code host has an unknown outcome", seconds=300)
        except ForgeTemporaryError as error:  # a read before the write (the branch, the pull) failed: try again
            return self._wait_resource(ticket, f"the code host did not answer: {error}"[:300])
        except (Refused, ForgeRejected) as error:
            return self._wait_human(ticket, f"could not publish: {error}")
        self._resolve_pending_threads(ticket, cfg, earlier)
        # What stays to do after the merge, for the report (the pull request body is not read again once merged):
        # written once per published head, in the same write as the rest of what was published.
        kept = ({} if earlier.get("followups_head") == candidate.head_sha else
                {"followups": _followups_fact([*later, *deferred]), "followups_head": candidate.head_sha})
        self._fact(
            ticket, pull=pull.number, branch=branch, review_families=required, writer_family=writer_family,
            verify_specs=specs, follow_ups=later, published_assumptions=decided,
            published_deferred=deferred, published_pr_body=custom_body, **kept,
        )
        self.ledger.move_ticket(ticket, State.PUBLISHED, reason=f"pull request #{pull.number}")
        if cfg.trigger_comments and cfg.trigger_immediately:
            self._trigger_checks(ticket, cfg, pull.number, candidate.head_sha)
        return Step.PUBLISHED

    def _verify_specs(self, cfg: RepoConfig, candidate: Candidate) -> list[str]:
        """The ``Verify-E2E-Spec:`` lines of the candidate: the specs it has, not the ones it deletes."""
        if not cfg.e2e_rules.on:
            return []
        mirror = self.mirrors(cfg.repo)
        alive = [c.path for c in mirror.changes(candidate.base_sha, mirror.tree_of(candidate.head_sha))
                 if c.status != "D"]  # fmt: skip
        # A fix forward names the specs of the merged change too, so the acceptance after its merge drives them again.
        facts = self.ledger.facts(candidate.ticket_id)
        merged = self._merged_specs(cfg, candidate.ticket_id, facts, candidate.head_sha)
        return e2e.verify_lines([*alive, *(p for p in merged if p not in alive)], cfg.e2e_rules)

    def _fix_forward_of(self, facts: Mapping[str, object]) -> FixForward | None:
        """The fix forward the ticket is in (``fix_forwards`` > 0, written by ``Acceptance._fix_forward`` with the
        merge commit that failed, ``fixed_merge_sha``, and what the run reported, ``acceptance_error``), or None."""
        if _int(facts.get("fix_forwards")) <= 0:
            return None
        return FixForward(str(facts.get("fixed_merge_sha") or ""), str(facts.get("acceptance_error") or ""))

    def _fix_forward_arg(self, facts: Mapping[str, object], cfg: RepoConfig, paths: Sequence[str]) -> dict[str, Any]:
        forward = self._fix_forward_of(facts)
        if forward is None:
            return {}
        assets = self._acceptance_assets(facts, cfg, paths)
        return {"fix_forward": dataclasses.replace(forward, specs=tuple(assets)) if assets else forward}

    def _acceptance_assets(self, facts: Mapping[str, object], cfg: RepoConfig, paths: Sequence[str]) -> list[str]:
        """In a fix forward: the acceptance assets among ``paths`` (the end-to-end specs and the files under their
        folders, ``e2e.suite_files``). A fix forward that changes them may make a failing live acceptance pass by
        loosening its test, so its reviewers are told to compare the specs (``FixForward.specs``) and it needs the
        review families of a high-risk change (``_required_families``). Empty outside a fix forward."""
        if self._fix_forward_of(facts) is None or not cfg.e2e_rules.on:
            return []
        return e2e.suite_files(paths, cfg.e2e_rules.specs)

    def _merged_specs(self, cfg: RepoConfig, ticket: str, facts: Mapping[str, object], commit: str) -> list[str]:
        """In a fix forward: the end-to-end specs the ticket's merged changes added or changed that ``commit`` still
        holds, in order. The merged changes are the merge commits its fix forwards recorded (``fixed_merge_sha``, one
        per fix forward, so at most ``max_fix_forwards`` of them), each read against its first parent in the mirror.
        Such a spec is on the base already, so the fix need not touch one to have one. Only this life of the ticket
        counts: a fix forward from before its issue was last reopened was another change. Empty outside a fix
        forward, without end-to-end specs, or for a merge the mirror cannot show (the requirement then stays)."""
        if self._fix_forward_of(facts) is None or not cfg.e2e_rules.on:
            return []
        life = max((e.seq for e in self.ledger.events(kind=EventKind.GATE_DECISION, ticket_id=ticket)
                    if e.payload.get("decision") == "reopened"), default=0)  # fmt: skip
        merges: list[str] = []
        for event in self.ledger.events(kind=EventKind.FACT, ticket_id=ticket):
            sha = event.payload.get("fixed_merge_sha") if event.seq > life else None
            if isinstance(sha, str) and sha and sha not in merges:
                merges.append(sha)
        mirror = self.mirrors(cfg.repo)
        found: list[str] = []
        for sha in merges:
            try:
                parent = mirror.parent(sha)
                if parent is None or not mirror.is_ancestor(sha, commit):
                    continue
                for path in e2e.matching(mirror.changed_paths(parent, sha), cfg.e2e_rules.specs):
                    if path not in found and mirror.file_blob(commit, path) is not None:
                        found.append(path)
            except GitError:
                continue
        return found

    # -- helpers ------------------------------------------------------------

    def _high_risk(self, paths: Sequence[str], cfg: RepoConfig, risks: Sequence[str] = ()) -> bool:
        """A change that needs the high-risk review families: a dependency-file signal (``risks``), a high-risk path
        (``is_high_risk``) or a protected file."""
        return bool(risks) or is_high_risk(paths, cfg.high_risk_dirs) or any(is_protected(p, cfg.protected)
                                                                              for p in paths)  # fmt: skip

    def _required_families(
        self, paths: Sequence[str], cfg: RepoConfig, risks: Sequence[str] = (), *,
        facts: Mapping[str, object] | None = None,
    ) -> int:  # fmt: skip
        """The review families the change needs. With ``facts``: a fix forward that changes acceptance assets
        (``_acceptance_assets``) needs as many as a high-risk change. Once a pull request is already open and the
        repository enforces an external PR review check (``pr_only_checks``), incremental PR-comment rework commits
        without supply-chain signals or unapproved protected edits need one local independent family alongside the
        external PR review check."""
        if facts is not None and self._acceptance_assets(facts, cfg, paths):
            return (cfg.limits_high_risk or self._lim(cfg)).review_families_high_risk
        if (
            facts is not None
            and not risks
            and bool(facts.get("pull"))
            and facts.get("head")
            and any("review" in c.lower() for c in cfg.pr_only_checks)
        ):
            has_protected = any(is_protected(p, cfg.protected) for p in paths)
            rs = facts.get("rules_signed")
            protected_approved = isinstance(rs, Mapping) and rs.get("head") == facts.get("head")
            if not has_protected or protected_approved:
                return self._lim(cfg).review_families
        if self._high_risk(paths, cfg, risks):
            return (cfg.limits_high_risk or self._lim(cfg)).review_families_high_risk
        return self._lim(cfg).review_families

    def _lim(self, cfg: RepoConfig) -> Limits:
        return cfg.limits or self.limits

    def _wrote(self, facts: Mapping[str, object]) -> str:
        """The family that wrote the current head (a backup writer may have written it)."""
        return str(facts.get("head_writer_family") or facts.get("writer_family") or self.writer.capabilities().family)

    def _wrote_all(self, facts: Mapping[str, object]) -> frozenset[str]:
        """Every family whose edits are part of the head (a backup writer, a rework by another family, a handed-on
        unfinished patch): an independent review comes from none of them."""
        return frozenset(_texts(facts.get("writer_families"))) | {self._wrote(facts)}

    def _pick_reviewers(
        self, required: int, writer_family: str, also: frozenset[str] = frozenset()
    ) -> list[AgentAdapter]:
        """Other families first; a family that wrote part of the head only as a further, fresh session (SPEC §5.1),
        deduplicated by family first so multi-agent families never crowd out distinct available families."""
        wrote = {writer_family} | also
        others = [a for a in self.review_agents if a.capabilities().family not in wrote]
        same = [a for a in self.review_agents if a.capabilities().family in wrote]
        picked: list[AgentAdapter] = []
        families: set[str] = set()
        extras: list[AgentAdapter] = []
        for agent in (*others, *same):
            fam = agent.capabilities().family
            if fam not in families:
                picked.append(agent)
                families.add(fam)
            elif agent in same:
                extras.append(agent)
        return (picked + extras)[:required]

    def _reviewed(self, ticket: str, head: str, family: str, asked: Sequence[checklist.Entry]) -> bool:
        return family in checklist.families_passed(self.ledger, ticket, head, {e.id for e in asked})

    def _used_up(self, ticket: str, cfg: RepoConfig, facts: Mapping[str, object]) -> bool:
        """No writer round is left: the review rounds or the writer runs are used up (an owner's resume and a fix
        forward add ``rounds_on_resume``, a reopened issue the full allowance again)."""
        limits = self._lim(cfg)
        extra = (_int(facts.get("owner_resumes")) + _int(facts.get("fix_forwards"))) * limits.rounds_on_resume
        extra += _int(facts.get("reopens")) * limits.max_rounds
        return (self._rounds(ticket) >= limits.max_rounds + extra
                or _int(facts.get("writer_runs")) >= limits.max_writer_runs + 2 * extra)  # fmt: skip

    def _rounds(self, ticket: str) -> int:
        """Review rounds over the ticket's whole life: each candidate head that got a verdict."""
        heads = {e.payload.get("head_sha") for e in self.ledger.events(kind=EventKind.EVIDENCE, ticket_id=ticket)
                 if e.payload.get("kind") == "review" and not e.payload.get("incremental")}  # fmt: skip
        return len(heads)

    def _reviewer_fault(self, ticket: str, why: str) -> Step:
        """A reviewer that cannot give a verdict: wait with graduated backoff (60s, 120s, ... capped at
        ``resource_wait_seconds``) and try later, instead of sleeping 30 minutes on the first transient glitch.
        The environment's trouble (a room that fails, the network) is waited out on its own budget instead of
        counting as a fault."""
        kind = diagnosis.classify(why)
        if kind.environment:
            return self._wait_environment(ticket, kind, why)
        faults = _int(self.ledger.facts(ticket).get("reviewer_faults")) + 1
        self._fact(ticket, reviewer_faults=faults)
        if faults >= MAX_REVIEWER_FAULTS:
            return self._wait_human(ticket, why[:300])
        wait = min(self.limits.resource_wait_seconds, 60 * (2 ** (faults - 1)))
        return self._wait_resource(ticket, why[:300], seconds=wait)

    def _retry_or_human(
        self, ticket: str, facts: Mapping[str, object], why: str, *, runs: int | None = None, detail: str = ""
    ) -> Step:  # fmt: skip
        """A failure of the writer's run (or of a room): the environment's trouble is waited out without blaming
        the writer (``runs``: the writer-run count to hand back); anything else is tried once more, then the owner
        hears it with the end of the failure."""
        kind = diagnosis.classify(why)
        if kind.environment:
            if runs is not None:
                self._fact(ticket, writer_runs=runs)
            return self._wait_environment(ticket, kind, why)
        failures = int(str(facts.get("writer_failures", 0))) + 1
        self._fact(ticket, writer_failures=failures)
        if failures > 1:
            return self._wait_human(ticket, _with_evidence(why) + detail)
        return Step.AGAIN

    def _wait_environment(self, ticket: str, kind: diagnosis.FailureClass, why: str) -> Step:
        """The room, the network, a login or the like is in trouble: an ordinary resource wait that grows (5, 10,
        20, 40 minutes, then hourly), counted per class and never against the writer. Past the budget the owner
        is asked, once, with the end of the failure and its signature."""
        key = f"env_waits.{kind.value}"
        waits = _int(self.ledger.facts(ticket).get(key))
        signature = diagnosis.signature_of(why)
        if waits >= diagnosis.ENVIRONMENT_MAX_WAITS:
            return self._wait_human(ticket, (
                f"the environment problem '{kind.value}' did not pass in {waits} waits (signature {signature}). "
                f"{_with_evidence(why)}"
            ))  # fmt: skip
        self._fact(ticket, **{key: waits + 1}, env_signature=signature)
        if waits + 1 == len(diagnosis.ENVIRONMENT_WAITS) + 1:  # past the quick tries: once, as a plain notice
            self._notify(ticket, f"environment {kind.value}",
                         f"keeps waiting for the environment ({kind.value}, signature {signature}): {_one_line(why)}",
                         urgent=False)  # fmt: skip
        return self._wait_resource(ticket, f"{kind.value}: {_one_line(why)[:300]}",
                                   seconds=diagnosis.wait_seconds(waits))  # fmt: skip

    def _wait_login(self, ticket: str, agent: str, why: str) -> Step:
        """Waiting for ``agent``'s model login: quickly at first, then at the general pace with one notice.
        Counted per agent, so one agent that works does not hide another whose login never comes."""
        key = f"login_waits.{agent}"
        waits = _int(self.ledger.facts(ticket).get(key)) + 1
        self._fact(ticket, **{key: waits})
        if waits <= LOGIN_QUICK_TRIES:
            return self._wait_resource(ticket, why, seconds=LOGIN_WAIT_SECONDS)
        if waits == LOGIN_QUICK_TRIES + 1:
            hours = LOGIN_QUICK_TRIES * LOGIN_WAIT_SECONDS / 3600
            self._notify(ticket, f"login {agent}", f"has waited {hours:g} h for a model login and keeps waiting: {why}",
                         urgent=True)  # fmt: skip
        return self._wait_resource(ticket, why)

    def _login_ok(self, ticket: str, agent: str) -> None:
        """``agent`` ran with a working login: its next shortage starts with quick tries again."""
        key = f"login_waits.{agent}"
        if _int(self.ledger.facts(ticket).get(key)):
            self._fact(ticket, **{key: 0})

    def _wait_resource(self, ticket: str, why: str, *, seconds: int | None = None) -> Step:
        wake = f"at:{self.clock() + (seconds or self.limits.resource_wait_seconds):.0f}"
        benched = {a.name: a.capabilities().config for a in self._all_agents() if self._benched(a.name)}
        if benched or self.ledger.facts(ticket).get("wait_bench_configs"):
            self._fact(ticket, wait_bench_configs=benched or None)
        self.ledger.move_ticket(ticket, State.WAITING_RESOURCE, reason=why, wake=wake)
        return Step.WAITING

    def resume_subject(self, ticket: str) -> str:
        """What an approval to resume ``ticket`` binds: its paused state and the candidate it holds."""
        current = self.ledger.ticket(ticket)
        if current.state not in (State.WAITING_HUMAN, State.EXHAUSTED):
            raise ApprovalError(f"{ticket} is {current.state.value}, not waiting for the owner")
        paused = self.ledger.events(kind=EventKind.TICKET, ticket_id=ticket)[-1].seq  # this pause, not a later one
        return f"{current.state.value}:{self.ledger.facts(ticket).get('head') or '-'}:{paused}"

    def resume(self, ticket: str, *, fresh: bool = False, approval: str = "", automated: bool = False) -> State:
        """The owner sends a paused ticket back to work (SPEC §5 rule 11: every pause has a way back).

        A ticket waiting for the owner goes back to where it waited, one that used up its budget goes back to
        work. Each resume grants ``review.rounds_on_resume`` more review rounds (and twice as many writer
        runs) and starts the writer's failure count over. The candidate is judged again as it stands, since
        the rules or the world may have changed (resuming re-checks the preconditions); ``fresh`` drops it
        and starts again from the current base branch.
        """
        current = self.ledger.ticket(ticket)
        if current.state is State.WAITING_HUMAN:
            target = current.resume_to
        elif current.state is State.EXHAUSTED:
            target = State.RUNNING
        else:
            raise ResumeError(f"{ticket} is {current.state.value}, not waiting for the owner")
        assert target is not None
        if fresh and target is not State.RUNNING:
            raise ResumeError(f"{ticket} waits at {target.value}; only work in progress can start again")
        before_facts = self.ledger.facts(ticket)
        before_key = self._key(before_facts)
        self._reread(ticket)  # the owner often edits the ticket (its acceptance criteria) before resuming it
        after_facts = self.ledger.facts(ticket)
        edited = self._key(after_facts) != before_key
        resumes = _int(after_facts.get("owner_resumes")) + 1
        repo_cfg = self.repos.get(self.ledger.ticket_repo(ticket))
        max_resumes = self._lim(repo_cfg).max_resumes if repo_cfg is not None else self.limits.max_resumes
        if (
            max_resumes > 0
            and current.state is State.EXHAUSTED
            and not fresh
            and not edited
            and resumes > max_resumes
        ):
            raise ResumeError(
                f"{ticket} was already resumed {resumes - 1} time(s) after exhausting its budget without any issue"
                " edit; edit or comment on the issue to narrow scope, or resume with --fresh"
            )
        pend = after_facts.get("pr_notes_pending")
        pending_notes = (
            not fresh
            and isinstance(pend, Mapping)
            and bool(after_facts.get("head"))
            and str(pend.get("head") or "") == str(after_facts.get("head") or "")
        )
        keep_pr_feedback = pending_notes and not edited and bool(_texts(after_facts.get("feedback")))
        reset: dict[str, object] = {"owner_resumes": resumes, "writer_failures": 0, "writer_verify_refusals": 0,
                                    "reviewer_faults": 0, "stuck_triage_done": None, "stuck_triage": None,
                                    **({} if keep_pr_feedback else {"feedback": [], "hints": []}),
                                    "base_syncs": 0, "base_red_waits": 0,
                                    "ci_base_waits": 0, "analysis_blocked_of": None, "edit_woken": None,
                                    # a fresh cost allowance of the same size (``_cost_stop``), with the resume
                                    "cost_allowance_base": round(self._ticket_cost(ticket), 4),
                                    **_env_reset()}  # fmt: skip
        if pending_notes and not keep_pr_feedback and isinstance(pend, Mapping):
            drop = set(_texts(pend.get("keys")))
            reset["pr_notes_seen"] = [k for k in _texts(after_facts.get("pr_notes_seen")) if k not in drop]
            reset["pr_notes_pending"] = None
        reset["stalled_writers"] = []
        if fresh:
            # A new candidate from the base: nobody wrote it yet (2026-12-09: the old writers stayed and a host with
            # two families had no independent reviewer left).
            reset.update(head="", base="", seed_patch=None, seed_start=None, seed_families=None,
                         protected_warned=None, family_reset_done=None, preferred_writer_family=None,
                         writer_families=[], head_writer_family=None, assumptions=[],
                         deferred_followups=[], pr_notes_pending=None, rules_signed=None)  # fmt: skip
        # One transaction: with every slot taken nothing is written (the approval is applied once one frees),
        # and a crash never leaves the ticket moved with the candidate the owner asked to drop.
        human_event: dict[str, object] = {"action": "resume", "fresh": fresh, "approval": approval}
        if automated:
            human_event["automated"] = True
        self.ledger.move_ticket(
            ticket, target, reason="owner resumed", by_owner=True, slot_limit=self.limits.slots,
            along=[(EventKind.HUMAN_ACTION, human_event),
                   (EventKind.FACT, reset)],
        )  # fmt: skip
        return target

    def _refresh_text(self, ticket: str, issue: Issue) -> None:
        """Keep the ticket's title and text as the issue has them now: the writer and the reviewers read them
        on every round, and an edit (narrowed acceptance criteria) must reach them."""
        facts = self.ledger.facts(ticket)
        if (facts.get("title"), facts.get("body")) != (issue.title, issue.body):
            self._fact(ticket, title=issue.title, body=issue.body, kind=_kind(issue))
        self._refresh_context(ticket, issue.body)

    def _refresh_context(self, ticket: str, body: str, *, force: bool = False) -> None:
        """Keep the comments on the ticket's issue and what it links to (``gate/references.py``). Read for the
        tickets being worked only, every ``TEXT_REFRESH_SECONDS`` (``force``: now), and written when changed.
        Never fails: what cannot be read is listed in the context as not read."""
        cfg = self.repos.get(self.ledger.ticket_repo(ticket))
        facts = self.ledger.facts(ticket)
        number = facts.get("issue")
        if cfg is None or not isinstance(number, int) or self.ledger.ticket(ticket).position in _AFTER_MERGE:
            return
        now = self.clock()
        if not force and now - self._context_seen.get(ticket, 0.0) < TEXT_REFRESH_SECONDS:
            return
        self._context_seen[ticket] = now
        before = TicketContext.from_fact(facts.get("context"))
        # The last read that changed nothing was not written: its time still decides when to read the links again.
        read = before
        if before is not None:
            read = replace(before, read_at=max(before.read_at, self._context_read.get(ticket, 0.0)))
        pages = self.pages(cfg.read_hosts) if cfg.read_hosts else None
        found = collect(self.forge, cfg.repo, number, body, pages=pages, now=now, previous=read,
                        image_dir=self._image_dir(ticket), readable=(*self.repos, *cfg.read_repos),
                        protected=cfg.protected)  # fmt: skip
        # Only what the context says counts: reading the same comments, links and images again (a new ``read_at``
        # alone) wrote a new fact every half hour per ticket and grew the ledger for nothing.
        if before is not None and replace(found, read_at=0.0) == replace(before, read_at=0.0):
            self._context_read[ticket] = found.read_at
            return
        self._context_read.pop(ticket, None)
        self._fact(ticket, context=found.to_fact())

    def _refresh_running(self, cfg: RepoConfig) -> None:
        """With every slot taken nothing is claimed, but edits to the tickets being worked still count: the issues
        are looked at every ``TEXT_REFRESH_SECONDS`` for that."""
        now = self.clock()
        if now - self._texts_seen.get(cfg.repo, 0.0) < TEXT_REFRESH_SECONDS:
            return
        self._texts_seen[cfg.repo] = now
        try:
            issues = self.forge.issues(cfg.repo, assignee=cfg.assignee)
        except (ForgeTemporaryError, ForgeRejected) as error:
            self._intake_failed(cfg, error)
            return
        self._intake_worked(cfg)
        for issue in issues:
            ticket = f"{cfg.repo}#{issue.number}"
            try:
                state = self.ledger.ticket(ticket).state
            except LedgerError:
                continue
            if state is not State.ELIGIBLE:
                self._refresh_text(ticket, issue)

    def _reread(self, ticket: str) -> None:
        repo = self.ledger.ticket_repo(ticket)
        cfg, number = self.repos.get(repo), self.ledger.facts(ticket).get("issue")
        if cfg is None or not isinstance(number, int):
            return
        try:
            found = [i for i in self.forge.issues(repo, assignee=cfg.assignee) if i.number == number]
        except (ForgeTemporaryError, ForgeRejected):
            return  # resumed with the text as it was; the next intake pass brings any edit
        if found:
            self._refresh_text(ticket, found[0])
            self._refresh_context(ticket, found[0].body, force=True)  # a comment the owner just wrote counts
