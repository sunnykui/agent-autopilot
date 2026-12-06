"""What each kind of signed approval binds, and what using it does (SPEC §3).

``ask`` reads the current state and writes a request that names exactly what will be approved.
``give`` checks the signature, checks that this still holds, uses the approval up and then acts. The
actor re-checks the subject when it applies the approval (the delivery scheduler, the ticket flow), so
an approval never applies to anything that moved after it was asked for.
"""

from __future__ import annotations

import argparse
from typing import Any

from autopilot.gate.approvals import UNCONVERGED, ApprovalError, Approvals, Request
from autopilot.gate.flow import ResumeError
from autopilot.kernel.ledger import LedgerError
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
        else f"lift the {reason} freeze of {args.target}; main is at {subject[:12]}"
    )
    return approvals.ask(UNCONVERGED, what, args.repo, args.target, f"{reason} {subject}", what=text)


def give(gate: Any, request_id: str, signature: bytes) -> str:
    request = gate.approvals.check(request_id, signature)
    if request.action == "merge":
        if gate.flow.merge_subject(request.ticket) != (
            request.category, request.repo, request.target, request.subject
        ):  # fmt: skip
            raise ApprovalError(f"{request.ticket} has moved on since the approval was asked for; ask again")
        gate.approvals.spend(request)
        gate.flow.grant(request)
        return f"approved: {request.ticket} is merged on the next pass"
    if request.action in ("resume", "resume-fresh"):
        if gate.flow.resume_subject(request.ticket) != request.subject:
            raise ApprovalError(f"{request.ticket} has moved on since the approval was asked for; ask again")
        gate.approvals.spend(request)
        try:
            target = gate.flow.resume(request.ticket, fresh=request.action == "resume-fresh")
        except (ResumeError, TransitionError, LedgerError) as error:
            raise ApprovalError(f"approval used, but {request.ticket} could not be resumed: {error}") from error
        return f"approved: {request.ticket} goes back to {target.value}; the next pass picks it up"
    delivery = _delivery(gate)
    reason, _, subject = request.subject.partition(" ")
    adopt = request.action == "adopt"
    if delivery.release_subject(request.repo, request.target, reason, adopt=adopt) != subject:
        raise ApprovalError("the base branch or the declared version moved since the approval was asked for; ask again")
    gate.approvals.spend(request)
    delivery.request(request.repo, request.target, reason, adopt=adopt, subject=subject, approval=request.id)
    return f"approved: the next pass lifts the {reason} freeze of {request.repo} {request.target}"


def _delivery(gate: Any) -> Any:
    if gate.delivery is None:
        raise ApprovalError("no repository on this host delivers")
    return gate.delivery
