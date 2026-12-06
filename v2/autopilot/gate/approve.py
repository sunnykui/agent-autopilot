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

from autopilot.gate.approvals import RULES, UNCONVERGED, ApprovalError, Approvals, Request
from autopilot.gate.executor import APPROVAL
from autopilot.gate.flow import ResumeError
from autopilot.kernel.interfaces import Notice
from autopilot.kernel.ledger import EventKind, LedgerError, SlotsFull
from autopilot.kernel.states import TransitionError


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


def give(gate: Any, request_id: str, signature: bytes) -> str:
    """Check the signature and that what it approves still holds, then use the approval up."""
    approvals: Approvals = gate.approvals
    request = approvals.check(request_id, signature)
    if _current(gate, request) != request.subject:
        raise ApprovalError("what this approves has moved on since it was asked for; ask again")
    approvals.spend(request)
    what = request.ticket if request.ticket != "-" else request.target
    return f"approved ({request.action} {what}); the next pass applies it"


def apply(gate: Any) -> list[str]:
    """Apply every used approval whose effect is not recorded yet (the scheduler, once per pass)."""
    approvals: Approvals = gate.approvals
    notes = []
    for request in approvals.unapplied():
        try:
            note = _apply(gate, request)
        except SlotsFull:
            continue  # applied once a slot is free
        except (ApprovalError, KeyError, ResumeError, TransitionError, LedgerError) as error:
            note = f"approval {request.id} was used but could not be applied: {error}"
        approvals.mark_applied(request, note)
        gate.flow.notifier.notify(Notice(f"approval:{request.id}:applied", f"{request.repo}: approval applied",
                                         note, False))  # fmt: skip
        notes.append(note)
    return notes


def _current(gate: Any, request: Request) -> str:
    """What the request's subject is now (an exception when the thing approved no longer waits)."""
    if request.action == "merge":
        category, repo, branch, head = gate.flow.merge_subject(request.ticket)
        if (category, repo, branch) != (request.category, request.repo, request.target):
            raise ApprovalError(f"{request.ticket} has moved on since the approval was asked for; ask again")
        return str(head)
    if request.action in ("resume", "resume-fresh"):
        return str(gate.flow.resume_subject(request.ticket))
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
        assert request.category == RULES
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
        target = gate.flow.resume(request.ticket, fresh=request.action == "resume-fresh", approval=request.id)
        return f"approved: {request.ticket} goes back to {target.value}"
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


def _delivery(gate: Any) -> Any:
    if gate.delivery is None:
        raise ApprovalError("no repository on this host delivers")
    return gate.delivery
