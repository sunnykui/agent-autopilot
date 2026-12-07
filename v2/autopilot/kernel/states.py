"""Ticket state machine (SPEC §4.2).

Main line::

    eligible → claimed → running → published → enqueued → merged
             → deployed → verified → closed

Side states: ``waiting_human`` and ``waiting_resource`` (both carry a wake
condition and remember where to resume), ``exhausted``, ``released``,
``rolled_back → reverting → running``.

Pure functions only; persistence lives in the ledger.
"""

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

# States in which the ticket's change is (or was) on the main branch.
_AFTER_MERGE = frozenset({S.MERGED, S.DEPLOYED, S.VERIFIED, S.ROLLED_BACK, S.REVERTING})

# Ordinary transitions. Entering a waiting state is allowed from every state
# listed here as a key (see ``transition``); leaving one is handled separately.
_FLOW: dict[State, frozenset[State]] = {
    S.ELIGIBLE: frozenset({S.CLAIMED}),
    S.CLAIMED: frozenset({S.RUNNING, S.RELEASED}),
    S.RUNNING: frozenset({S.PUBLISHED, S.EXHAUSTED, S.RELEASED}),
    S.PUBLISHED: frozenset({S.ENQUEUED, S.RUNNING, S.EXHAUSTED, S.RELEASED}),
    S.ENQUEUED: frozenset({S.MERGED, S.RUNNING, S.RELEASED}),
    # Merged work that failed acceptance on the live environment goes back to work as a fix on top of it
    # (fix-forward, gate/acceptance.py); nothing is taken out of the main branch.
    S.MERGED: frozenset({S.DEPLOYED, S.ROLLED_BACK, S.RUNNING}),
    S.DEPLOYED: frozenset({S.VERIFIED, S.ROLLED_BACK}),
    S.VERIFIED: frozenset({S.CLOSED, S.ROLLED_BACK}),
    S.ROLLED_BACK: frozenset({S.REVERTING}),
    S.REVERTING: frozenset({S.RUNNING}),
    # Only the owner restores review rounds or takes the ticket over.
    S.EXHAUSTED: frozenset({S.RUNNING, S.RELEASED}),
}

# What the owner may additionally decide when taking over a waiting ticket
# whose change is already on the main branch (SPEC §6.3 "接管并解除").
_OWNER_AFTER_MERGE = frozenset({S.VERIFIED, S.CLOSED, S.ROLLED_BACK})


@dataclass(frozen=True)
class TicketState:
    """State of one ticket.

    ``resume_to`` and ``wake`` are set exactly when the ticket is waiting.
    ``wake`` describes what ends the wait (a time, an approval id, a freeze
    release event); it is opaque to the state machine but must not be empty.
    """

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
        assert current.resume_to is not None
        targets = {current.resume_to}
        # Waiting is not a side door: giving the ticket up is possible only where
        # the position it waits at allows it. After merge the change is on the
        # main branch, so only the owner's declared outcomes apply.
        if S.RELEASED in _FLOW[current.resume_to]:
            targets.add(S.RELEASED)
        if by_owner and current.resume_to in _AFTER_MERGE:
            targets |= _OWNER_AFTER_MERGE
        # Switching between the two kinds of waiting keeps the resume state.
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
    """Return the next state or raise ``TransitionError``.

    Entering a waiting state needs ``wake`` and remembers the current position.
    Leaving it goes back to that position (the caller re-queues and re-checks
    preconditions), to ``released``, or — owner only, after merge — to one of
    the outcomes the owner may declare.
    """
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
