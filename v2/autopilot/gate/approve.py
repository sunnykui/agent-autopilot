"""What each kind of signed approval binds, and what using it does (SPEC §3).

``ask`` reads the current state and writes a request that names exactly what will be approved.
``give`` checks the signature and that this still holds, then uses the approval up — one ledger
transaction, nothing else. The scheduler applies used approvals (``apply``): it is the one writer of
ticket and delivery state, it checks the subject again, and applying twice does nothing more (so a
crash between using the approval and applying it never wastes the owner's signature).
"""

from __future__ import annotations

import argparse
from typing import Any

from autopilot.gate import checklist
from autopilot.gate.approvals import RULES, UNCONVERGED, ApprovalError, Approvals, Request
from autopilot.gate.executor import APPROVAL
from autopilot.gate.flow import ResumeError
from autopilot.kernel.interfaces import Notice
from autopilot.kernel.ledger import EventKind, LedgerError, SlotsFull, StaleGeneration
from autopilot.kernel.states import TransitionError

BRAKE_ACTIONS = ("brake-stop", "brake-go", "brake-auto")
STUCK_SECONDS = 3600  # an approval still not applied this long after its request expired is reported once


# What the thing approved is (gone, moved on, not allowed): the approval is closed and the owner told. Anything
# else (a busy database, the code host or a mirror failing for a while, no free slot) is tried again.
def _final(error: Exception) -> bool:
    if isinstance(error, (SlotsFull, StaleGeneration)):
        return False
    return isinstance(error, (ApprovalError, KeyError, ResumeError, TransitionError, LedgerError))


def ask(gate: Any, args: argparse.Namespace) -> Request:
    approvals: Approvals = gate.approvals
    what = args.what
    if what == "merge":
        category, repo, branch, head = gate.flow.merge_subject(args.ticket)
        return approvals.ask(
            category, "merge", repo, branch, head, ticket=args.ticket,
            what=f"merge the pull request of {args.ticket} at {head[:12]} into {branch} ({category})",
        )  # fmt: skip
    if what == "resume":
        action = "resume-fresh" if args.fresh else "resume"
        subject = gate.flow.resume_subject(args.ticket)
        repo = gate.ledger.ticket_repo(args.ticket)
        again = "start again from the base branch" if args.fresh else "carry on with its current candidate"
        return approvals.ask(
            UNCONVERGED, action, repo, "-", subject, ticket=args.ticket,
            what=f"send {args.ticket} back to work ({subject.split(':')[0]}) and {again}",
        )  # fmt: skip
    if what == "checklist":
        changes = checklist.batch(gate.ledger, args.repo)
        if not changes:
            raise ApprovalError(f"no checklist change of {args.repo} waits for a signature")
        return approvals.ask(
            RULES, "checklist", args.repo, "-", checklist.subject(changes),
            what=f"checklist of {args.repo}: {checklist.describe(changes)}",
        )  # fmt: skip
    if what in BRAKE_ACTIONS:
        brake = _brake(gate)
        words = {"brake-stop": "hold merging stopped", "brake-go": "let merging go whatever the quality signals say",
                 "brake-auto": "hand the quality brake back to its signals"}  # fmt: skip
        return approvals.ask(
            RULES, what, args.repo, "-", brake.hold_subject(args.repo), what=f"{words[what]} in {args.repo}"
        )  # fmt: skip
    delivery = _delivery(gate)
    reason = "outside" if what == "adopt" else args.reason
    subject = delivery.release_subject(args.repo, args.target, reason, adopt=what == "adopt")
    text = (
        f"accept what {args.target} declares now ({subject.split(' ')[-1][:19]}) as the gate's record and lift"
        f" its {reason} freeze"
        if what == "adopt"
        else f"lift the {reason} freeze of {args.target}; main is at {subject.split(' ')[1][:12]}"
    )
    return approvals.ask(UNCONVERGED, what, args.repo, args.target, f"{reason} {subject}", what=text)


def give(gate: Any, request_id: str, signature: bytes, *, automated: bool = False) -> str:
    """Check the signature and that what it approves still holds, then use the approval up."""
    approvals: Approvals = gate.approvals
    request = approvals.check(request_id, signature)
    if _current(gate, request) != request.subject:
        raise ApprovalError("what this approves has moved on since it was asked for; ask again")
    approvals.spend(request, automated=automated)
    what = request.ticket if request.ticket != "-" else request.target
    return f"approved ({request.action} {what}); the next pass applies it"


def apply(gate: Any) -> list[str]:
    """Apply every used approval whose effect is not recorded yet (the scheduler, once per pass)."""
    approvals: Approvals = gate.approvals
    notes = []
    for request in approvals.unapplied():
        try:
            note = _apply(gate, request)
        except Exception as error:  # noqa: BLE001 - one approval never blocks the others
            if not _final(error):  # a passing trouble: tried again next pass
                if not isinstance(error, SlotsFull) and approvals.clock() > request.expires + STUCK_SECONDS:
                    why = f"approval {request.id} ({request.action}) keeps failing: {type(error).__name__}: {error}"
                    _tell(gate, f"approval:{request.id}:stuck", request.repo, "approval not applied yet", why)
                continue
            note = f"approval {request.id} was used but could not be applied: {error}; ask again"
        # Told first (stored once under the approval's key), then marked: a crash in between only tells twice.
        if not _tell(gate, f"approval:{request.id}:applied", request.repo, "approval applied", note):
            continue
        try:
            approvals.mark_applied(request, note)
        except Exception:  # noqa: BLE001 - applying again finds the effect recorded and only marks it
            continue
        notes.append(note)
    return notes


def _tell(gate: Any, key: str, repo: str, title: str, body: str) -> bool:
    try:
        gate.flow.notifier.notify(Notice(key, f"{repo}: {title}", body, False))
    except Exception:  # noqa: BLE001 - not marked: told and marked on a later pass
        return False
    return True


def _current(gate: Any, request: Request) -> str:
    """What the request's subject is now (an exception when the thing approved no longer waits)."""
    if request.action == "merge":
        category, repo, branch, head = gate.flow.merge_subject(request.ticket)
        if (category, repo, branch) != (request.category, request.repo, request.target):
            raise ApprovalError(f"{request.ticket} has moved on since the approval was asked for; ask again")
        return str(head)
    if request.action in ("resume", "resume-fresh"):
        return str(gate.flow.resume_subject(request.ticket))
    if request.action == "checklist":
        return checklist.subject(checklist.batch(gate.ledger, request.repo))
    if request.action in BRAKE_ACTIONS:
        return str(_brake(gate).hold_subject(request.repo))
    reason = request.subject.split(" ", 1)[0]
    subject = _delivery(gate).release_subject(request.repo, request.target, reason, adopt=request.action == "adopt")
    return f"{reason} {subject}"


def _apply(gate: Any, request: Request) -> str:
    ledger = gate.ledger
    if request.action == "merge":
        if any(
            e.payload.get("kind") == APPROVAL and e.payload.get("approval") == request.id
            for e in ledger.events(kind=EventKind.EVIDENCE, ticket_id=request.ticket)
        ):
            return f"approved: {request.ticket} goes on"
        if request.category != RULES:  # e.g. used under an older version that let the gate merge migrations
            raise ApprovalError(f"a {request.category} approval to merge is no longer applied by the gate")
        gate.flow.grant(request)
        return f"approved: {request.ticket} at {request.subject[:12]} is pushed and merged once CI passes"
    if request.action in ("resume", "resume-fresh"):
        if any(
            e.payload.get("action") == "resume" and e.payload.get("approval") == request.id
            for e in ledger.events(kind=EventKind.HUMAN_ACTION, ticket_id=request.ticket)
        ):
            return f"approved: {request.ticket} went back to work"
        if gate.flow.resume_subject(request.ticket) != request.subject:
            raise ApprovalError(f"{request.ticket} has moved on since the approval was asked for")
        target = gate.flow.resume(
            request.ticket,
            fresh=request.action == "resume-fresh",
            approval=request.id,
            automated=gate.approvals.is_automated(request.id),
        )
        return f"approved: {request.ticket} goes back to {target.value}"
    if request.action == "checklist":
        try:
            return checklist.apply_batch(ledger, request.repo, request.subject, request.id)
        except ValueError as error:
            raise ApprovalError(str(error)) from None
    if request.action in BRAKE_ACTIONS:
        mode = {"brake-stop": "stop", "brake-go": "go", "brake-auto": ""}[request.action]
        brake = _brake(gate)
        # Signed for the state it was asked in: another hold applied since (two approvals asked in one state both
        # pass their checks before either is applied) makes this one stale. The same approval found applied
        # again after a crash only goes on to be marked.
        applied = brake.hold_approval(request.repo) == request.id
        if not applied and brake.hold_subject(request.repo) != request.subject:
            raise ApprovalError("the quality brake changed since this was asked for; ask again")
        if not applied:  # found applied again after a crash: holding again would move a hand-back's window on
            brake.hold(request.repo, mode, request.id)
        held = {"stop": "held stopped", "go": "let go whatever the signals say",
                "": "left to the quality signals again"}  # fmt: skip
        return f"approved: merging in {request.repo} is {held[mode]}"
    delivery = _delivery(gate)
    if any(
        e.payload.get("action") == "delivery_release" and e.payload.get("approval") == request.id
        for e in ledger.events(kind=EventKind.HUMAN_ACTION)
    ):
        return f"approved: {request.repo} {request.target} released"
    reason, _, subject = request.subject.partition(" ")
    return str(
        delivery.release(
            request.repo, request.target, reason, adopt=request.action == "adopt", subject=subject,
            approval=request.id,
        )
    )  # fmt: skip


def _brake(gate: Any) -> Any:
    if gate.brake is None:
        raise ApprovalError("the quality brake is not set up on this host")
    return gate.brake


def _delivery(gate: Any) -> Any:
    if gate.delivery is None:
        raise ApprovalError("no repository on this host delivers")
    return gate.delivery
