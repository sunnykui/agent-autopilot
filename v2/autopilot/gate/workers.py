"""Ticket workers: the scheduler hands each ticket that holds a slot to a process of its own.

The scheduler keeps everything short (reconciling, waking, merging, delivery, intake); the long part of a
ticket (writer, tests, reviews, publishing) runs in a worker, ``autopilot work-ticket``, with its own
ledger connection. A worker takes the ticket's lock first and does nothing without it, so a ticket is
worked by one process at a time whoever started it; the scheduler takes the same lock for its own steps
on a ticket.

A worker that exits with a failure, or outlives its deadline (then it is stopped), is a crash: recorded
on the ticket (the throughput ramp counts it as an incident), and after ``MAX_CRASHES`` in a row the
ticket goes to the owner. A clean exit resets the count. Rooms a crashed worker may have left are
cleaned once no worker is alive.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import signal
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from autopilot.gate.ramp import WORKER_CRASH
from autopilot.kernel import locks
from autopilot.kernel.ledger import EventKind, Ledger

MAX_CRASHES = 3


def ticket_lock(ledger: Ledger, ticket: str) -> Path:
    return ledger.lock_path("ticket-" + hashlib.sha256(ticket.encode()).hexdigest()[:16])


def holding_lock(ledger: Ledger, ticket: str) -> Path:
    """Held while ``autopilot ticket hold`` stops a worker and takes the ticket's lock: keeps the scheduler from
    counting the stop as a crash or starting another worker before ``hold_and_release`` runs."""
    return ledger.lock_path("holding-" + hashlib.sha256(ticket.encode()).hexdigest()[:16])


@dataclass
class _Running:
    proc: subprocess.Popen[bytes]
    started: float


@dataclass
class Workers:
    ledger: Ledger
    command: Callable[[str], Sequence[str]]  # the argv of a worker for a ticket
    clock: Callable[[], float]
    deadline_seconds: float
    on_too_many: Callable[[str, str], None]  # (ticket, why): the ticket goes to the owner
    clean_rooms: Callable[[], None]  # remove rooms left behind (only called with no worker alive)
    # Its own process group: a hung worker is stopped with everything it started (the launcher stops its rooms).
    spawn: Callable[[Sequence[str]], subprocess.Popen[bytes]] = lambda argv: subprocess.Popen(  # noqa: S603
        argv, start_new_session=True
    )
    _live: dict[str, _Running] = field(default_factory=dict)
    _dirty: bool = False

    def busy(self, ticket: str) -> bool:
        return (
            ticket in self._live
            or locks.is_held(ticket_lock(self.ledger, ticket))
            or locks.is_held(holding_lock(self.ledger, ticket))
        )

    def running_tickets(self) -> list[str]:
        return list(self._live)

    def stop(self, ticket: str) -> bool:
        """Stop a running worker whose issue is now held or gone on the code host: never counted as a crash."""
        running = self._live.pop(ticket, None)
        if running is None:
            return False
        self._dirty = True
        _stop(running.proc)
        if not self._live:
            self._dirty = False
            self.clean_rooms()
        return True

    def alive(self) -> int:
        return len(self._live)

    def start(self, ticket: str) -> bool:
        """Start a worker for ``ticket`` unless one is at it already (here or in another process)."""
        if self.busy(ticket):
            return False
        self._live[ticket] = _Running(self.spawn(list(self.command(ticket))), self.clock())
        return True

    def reap(self) -> list[tuple[str, str]]:
        """Collect finished workers, stop overdue ones; returns (ticket, what happened) for each one."""
        out = []
        for ticket, running in list(self._live.items()):
            code = running.proc.poll()
            overdue = code is None and self.clock() - running.started > self.deadline_seconds
            if code is None and not overdue:
                continue
            del self._live[ticket]  # first: whatever follows, this exit is accounted for once
            if overdue:
                _stop(running.proc)
                out.append((ticket, self._crashed(ticket, f"ran over {self.deadline_seconds:.0f}s and was stopped")))
            elif code == 0:
                if self.ledger.facts(ticket).get("worker_crashes"):
                    self.ledger.record(EventKind.FACT, ticket, {"worker_crashes": 0})
                out.append((ticket, "done"))
            elif locks.is_held(holding_lock(self.ledger, ticket)):
                self._dirty = True
                out.append((ticket, "held"))
            else:
                out.append((ticket, self._crashed(ticket, f"exited with status {code}")))
        if self._dirty and not self._live:
            self._dirty = False
            self.clean_rooms()
        return out

    def _crashed(self, ticket: str, how: str) -> str:
        self._dirty = True
        crashes = int(str(self.ledger.facts(ticket).get("worker_crashes") or 0)) + 1
        self.ledger.record(EventKind.FACT, ticket, {"worker_crashes": crashes, WORKER_CRASH: how})
        if crashes >= MAX_CRASHES:
            # The owner gets it with a fresh count: after a resume it has MAX_CRASHES tries again.
            self.ledger.record(EventKind.FACT, ticket, {"worker_crashes": 0})
            self.on_too_many(ticket, f"its worker failed {crashes} times in a row; the last {how}")
        return f"crashed: {how}"

    def wait_all(self) -> list[tuple[str, str]]:
        """Wait for every worker (a single pass, ``run --once``)."""
        out = []
        while self._live:
            for running in self._live.values():
                with contextlib.suppress(subprocess.TimeoutExpired):  # overdue: reap stops it
                    running.proc.wait(timeout=max(1.0, self.deadline_seconds - (self.clock() - running.started)))
            out += self.reap()
        return out


def _stop(proc: subprocess.Popen[bytes], grace: float = 30.0) -> None:
    """Stop a worker's whole process group: politely (the launcher then stops its rooms), then for sure."""
    for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, None)):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, sig)
        try:
            proc.wait(timeout=wait)
            return
        except subprocess.TimeoutExpired:
            continue
