"""Ticket state machine."""

from __future__ import annotations

import enum
from dataclasses import dataclass


class State(enum.Enum):
    ELIGIBLE = "eligible"
    CLAIMED = "claimed"
    RUNNING = "running"
    PUBLISHED = "published"
    ENQUEUED = "enqueued"
    MERGED = "merged"
    DEPLOYED = "deployed"
    VERIFIED = "verified"
    CLOSED = "closed"
    WAITING_HUMAN = "waiting_human"
    WAITING_RESOURCE = "waiting_resource"
    EXHAUSTED = "exhausted"
    RELEASED = "released"
    ROLLED_BACK = "rolled_back"
    REVERTING = "reverting"


class TransitionError(ValueError):
    """Raised when a transition is not allowed."""


S = State
WAITING = frozenset({S.WAITING_HUMAN, S.WAITING_RESOURCE})
TERMINAL = frozenset({S.CLOSED, S.RELEASED})

_AFTER_MERGE = frozenset({S.MERGED, S.DEPLOYED, S.VERIFIED, S.ROLLED_BACK, S.REVERTING})

_FLOW: dict[State, frozenset[State]] = {
    S.ELIGIBLE: frozenset({S.CLAIMED}),
    S.CLAIMED: frozenset({S.RUNNING, S.RELEASED}),
    S.RUNNING: frozenset({S.PUBLISHED, S.EXHAUSTED, S.RELEASED}),
    S.PUBLISHED: frozenset({S.ENQUEUED, S.RUNNING, S.EXHAUSTED, S.RELEASED}),
    S.ENQUEUED: frozenset({S.MERGED, S.RUNNING, S.RELEASED}),
    S.MERGED: frozenset({S.DEPLOYED, S.ROLLED_BACK, S.RUNNING}),
    S.DEPLOYED: frozenset({S.VERIFIED, S.ROLLED_BACK}),
    S.VERIFIED: frozenset({S.CLOSED, S.ROLLED_BACK}),
    S.ROLLED_BACK: frozenset({S.REVERTING}),
    S.REVERTING: frozenset({S.RUNNING}),
    S.EXHAUSTED: frozenset({S.RUNNING, S.RELEASED}),
}

_OWNER_AFTER_MERGE = frozenset({S.VERIFIED, S.CLOSED, S.ROLLED_BACK})


@dataclass(frozen=True)
class TicketState:
    """State of one ticket."""

    state: State
    resume_to: State | None = None
    wake: str | None = None

    def __post_init__(self) -> None:
        waiting = self.state in WAITING
        if waiting and (self.resume_to is None or not self.wake):
            raise TransitionError(f"{self.state.value} needs a resume state and a wake condition")
        if waiting and self.resume_to is not None and (self.resume_to in WAITING or self.resume_to in TERMINAL):
            raise TransitionError("cannot resume into a waiting or terminal state")
        if not waiting and (self.resume_to is not None or self.wake is not None):
            raise TransitionError(f"{self.state.value} must not carry a resume state or wake condition")

    @property
    def position(self) -> State:
        """Where the ticket stands in the flow, looking through a wait."""
        if self.resume_to is not None:
            return self.resume_to
        return self.state


def initial() -> TicketState:
    return TicketState(S.ELIGIBLE)


def allowed_targets(current: TicketState, *, by_owner: bool = False) -> frozenset[State]:
    if current.state in TERMINAL:
        return frozenset()
    if current.state in WAITING:
        if current.resume_to is None:
            raise TransitionError(f"waiting state {current.state.value} is missing resume_to")
        targets = {current.resume_to}
        if S.RELEASED in _FLOW[current.resume_to]:
            targets.add(S.RELEASED)
        if by_owner and current.resume_to in _AFTER_MERGE:
            targets |= _OWNER_AFTER_MERGE
        targets |= WAITING - {current.state}
        return frozenset(targets)
    if current.state is S.EXHAUSTED:
        return _FLOW[S.EXHAUSTED] if by_owner else frozenset()
    return _FLOW[current.state] | WAITING


def transition(
    current: TicketState,
    target: State,
    *,
    wake: str | None = None,
    by_owner: bool = False,
) -> TicketState:
    """Return the next state or raise ``TransitionError``."""
    if target not in allowed_targets(current, by_owner=by_owner):
        raise TransitionError(f"{current.state.value} → {target.value} is not allowed")
    if target in WAITING:
        if not wake:
            raise TransitionError(f"{target.value} needs a wake condition")
        return TicketState(target, resume_to=current.position, wake=wake)
    if wake is not None:
        raise TransitionError("a wake condition only applies to waiting states")
    return TicketState(target)


def occupies_slot(current: TicketState) -> bool:
    """Execution slots are held only while claimed or running (SPEC §3, §5.4 rule 2)."""
    return current.state in (S.CLAIMED, S.RUNNING)


def is_terminal(current: TicketState) -> bool:
    return current.state in TERMINAL
