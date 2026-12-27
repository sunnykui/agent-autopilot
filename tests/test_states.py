from __future__ import annotations

import unittest

from autopilot.kernel.states import (
    TERMINAL,
    WAITING,
    State,
    TicketState,
    TransitionError,
    allowed_targets,
    initial,
    occupies_slot,
    transition,
)

S = State
MAIN_LINE = [
    S.CLAIMED,
    S.RUNNING,
    S.PUBLISHED,
    S.ENQUEUED,
    S.MERGED,
    S.DEPLOYED,
    S.VERIFIED,
    S.CLOSED,
]


def walk(*targets: State) -> TicketState:
    current = initial()
    for target in targets:
        current = transition(current, target)
    return current


class StateMachineTest(unittest.TestCase):
    def test_main_line(self) -> None:
        self.assertEqual(walk(*MAIN_LINE).state, S.CLOSED)

    def test_skipping_a_gate_is_refused(self) -> None:
        for path, target in [
            ((S.CLAIMED, S.RUNNING), S.MERGED),
            ((S.CLAIMED, S.RUNNING, S.PUBLISHED), S.MERGED),
            ((S.CLAIMED, S.RUNNING, S.PUBLISHED, S.ENQUEUED, S.MERGED), S.CLOSED),
            ((S.CLAIMED, S.RUNNING, S.PUBLISHED, S.ENQUEUED, S.MERGED, S.DEPLOYED), S.CLOSED),
        ]:
            with self.subTest(target=target), self.assertRaises(TransitionError):
                transition(walk(*path), target)

    def test_terminal_states_have_no_exit(self) -> None:
        for state in TERMINAL:
            self.assertEqual(allowed_targets(TicketState(state), by_owner=True), frozenset())

    def test_waiting_needs_wake_and_resumes_where_it_was(self) -> None:
        running = walk(S.CLAIMED, S.RUNNING)
        with self.assertRaises(TransitionError):
            transition(running, S.WAITING_RESOURCE)
        waiting = transition(running, S.WAITING_RESOURCE, wake="at:1700000000")
        self.assertEqual(waiting.resume_to, S.RUNNING)
        self.assertFalse(occupies_slot(waiting))
        with self.assertRaises(TransitionError):
            transition(waiting, S.PUBLISHED)
        self.assertEqual(transition(waiting, S.RUNNING), running)

    def test_switching_wait_kind_keeps_the_resume_state(self) -> None:
        waiting = transition(walk(S.CLAIMED, S.RUNNING), S.WAITING_RESOURCE, wake="login")
        human = transition(waiting, S.WAITING_HUMAN, wake="approval:abc")
        self.assertEqual(human.resume_to, S.RUNNING)

    def test_owner_outcomes_only_after_merge_and_only_by_owner(self) -> None:
        merged = walk(*MAIN_LINE[:5])
        frozen = transition(merged, S.WAITING_HUMAN, wake="freeze:target")
        with self.assertRaises(TransitionError):
            transition(frozen, S.VERIFIED)
        self.assertEqual(transition(frozen, S.VERIFIED, by_owner=True).state, S.VERIFIED)
        before_merge = transition(walk(S.CLAIMED, S.RUNNING), S.WAITING_HUMAN, wake="approval")
        with self.assertRaises(TransitionError):
            transition(before_merge, S.CLOSED, by_owner=True)

    def test_waiting_is_not_a_side_door_out_of_a_merged_ticket(self) -> None:
        for prefix in (MAIN_LINE[:5], MAIN_LINE[:6], MAIN_LINE[:7], [*MAIN_LINE[:6], S.ROLLED_BACK]):
            waiting = transition(walk(*prefix), S.WAITING_HUMAN, wake="w")
            for by_owner in (False, True):
                with self.subTest(at=prefix[-1], by_owner=by_owner), self.assertRaises(TransitionError):
                    transition(waiting, S.RELEASED, by_owner=by_owner)
        before_merge = transition(walk(S.CLAIMED, S.RUNNING, S.PUBLISHED), S.WAITING_HUMAN, wake="w")
        self.assertEqual(transition(before_merge, S.RELEASED).state, S.RELEASED)

    def test_exhausted_only_moves_by_owner(self) -> None:
        exhausted = walk(S.CLAIMED, S.RUNNING, S.EXHAUSTED)
        self.assertEqual(allowed_targets(exhausted), frozenset())
        self.assertEqual(transition(exhausted, S.RUNNING, by_owner=True).state, S.RUNNING)

    def test_rollback_loop(self) -> None:
        current = walk(*MAIN_LINE[:6], S.ROLLED_BACK, S.REVERTING, S.RUNNING)
        self.assertEqual(current.state, S.RUNNING)

    def test_a_merged_ticket_that_failed_acceptance_goes_back_to_work_but_later_states_do_not(self) -> None:
        merged = walk(*MAIN_LINE[:5])
        self.assertEqual(merged.state, S.MERGED)
        self.assertEqual(transition(merged, S.RUNNING).state, S.RUNNING)
        for later in (S.DEPLOYED, S.VERIFIED):
            with self.assertRaises(TransitionError):
                transition(walk(*MAIN_LINE[: MAIN_LINE.index(later) + 1]), S.RUNNING)

    def test_slots(self) -> None:
        self.assertTrue(occupies_slot(walk(S.CLAIMED)))
        self.assertTrue(occupies_slot(walk(S.CLAIMED, S.RUNNING)))
        self.assertFalse(occupies_slot(walk(S.CLAIMED, S.RUNNING, S.PUBLISHED)))

    def test_invalid_shapes(self) -> None:
        with self.assertRaises(TransitionError):
            TicketState(S.WAITING_HUMAN)
        with self.assertRaises(TransitionError):
            TicketState(S.RUNNING, resume_to=S.CLAIMED)
        with self.assertRaises(TransitionError):
            TicketState(S.WAITING_HUMAN, resume_to=S.CLOSED, wake="x")

    def test_every_pause_has_a_way_back(self) -> None:
        """Contract (SPEC §5.4 rule 11): from every reachable state a terminal state is reachable."""
        seen: set[TicketState] = set()
        frontier = [initial()]
        edges: dict[TicketState, set[TicketState]] = {}
        while frontier:
            current = frontier.pop()
            if current in seen:
                continue
            seen.add(current)
            edges[current] = set()
            for target in allowed_targets(current, by_owner=True):
                nxt = transition(current, target, wake="w" if target in WAITING else None, by_owner=True)
                edges[current].add(nxt)
                frontier.append(nxt)
        self.assertEqual({s.state for s in seen}, set(State))
        can_finish = {s for s in seen if s.state in TERMINAL}
        changed = True
        while changed:
            changed = False
            for state, nexts in edges.items():
                if state not in can_finish and nexts & can_finish:
                    can_finish.add(state)
                    changed = True
        self.assertEqual(seen - can_finish, set())


if __name__ == "__main__":
    unittest.main()
