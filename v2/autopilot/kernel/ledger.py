"""The ledger: an append-only audit log plus state tables (SPEC §4.3).

* The gate is the only writer. Nothing else gets write access to the file.
* Every change to a state table is written in the same transaction as the
  audit event that explains it. The ``events`` table rejects UPDATE and DELETE.
* Every outward write (push, PR, comment, merge, deploy, rollback) is recorded
  as an intent before it is executed and as a result afterwards. After a
  restart, open intents are reconciled against the remote before anything is
  re-sent.
* Intents carry a write generation. After a cut-over the generation advances
  and intents of an older generation can no longer be sent.
"""

from __future__ import annotations

import contextlib
import enum
import json
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .states import TERMINAL, State, TicketState, TransitionError, initial, occupies_slot, transition

Payload = Mapping[str, object]


class LedgerError(RuntimeError):
    pass


class SlotsFull(LedgerError):
    """No free execution slot; the ticket stays where it is."""


class StaleGeneration(LedgerError):
    """The intent belongs to a write generation that is no longer current."""


class EventKind(enum.Enum):
    TICKET = "ticket"
    ATTEMPT = "attempt"
    INTENT = "intent"
    EVIDENCE = "evidence"
    GATE_DECISION = "gate_decision"
    COST = "cost"
    HUMAN_ACTION = "human_action"
    PHASE_TIMING = "phase_timing"
    GENERATION = "generation"
    FACT = "fact"  # what the flow knows about a ticket (base, candidate, pull request); the latest value wins


class IntentStatus(enum.Enum):
    PREPARED = "prepared"  # recorded, provably not sent yet
    SENDING = "sending"  # handed to the sender; whether it went out is unknown
    DONE = "done"  # the remote accepted it
    FAILED = "failed"  # proven not to have happened
    RECONCILING = "reconciling"  # outcome could not be determined yet
    NEEDS_HUMAN = "needs_human"  # reconciliation gave up


class Verdict(enum.Enum):
    PASS = "pass"
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class Event:
    seq: int
    ts: float
    kind: EventKind
    ticket_id: str | None
    attempt_id: str | None
    payload: dict[str, object]


@dataclass(frozen=True)
class Intent:
    op_id: str
    ticket_id: str | None
    kind: str
    target: str
    precondition: str | None
    generation: int
    status: IntentStatus
    reconcile_count: int
    result: dict[str, object] | None


@dataclass(frozen=True)
class Attempt:
    attempt_id: str
    ticket_id: str
    outcome: str | None


_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    ticket_id TEXT,
    attempt_id TEXT,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_by_ticket ON events (ticket_id, kind, seq);
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT, 'events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
BEGIN SELECT RAISE(ABORT, 'events is append-only'); END;
CREATE TABLE IF NOT EXISTS tickets (
    ticket_id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    state TEXT NOT NULL,
    resume_to TEXT,
    wake TEXT,
    pushed INTEGER NOT NULL DEFAULT 0,
    updated_seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS attempts (
    attempt_id TEXT PRIMARY KEY,
    ticket_id TEXT NOT NULL REFERENCES tickets (ticket_id),
    started_seq INTEGER NOT NULL,
    outcome TEXT,
    ended_seq INTEGER
);
CREATE TABLE IF NOT EXISTS intents (
    op_id TEXT PRIMARY KEY,
    ticket_id TEXT,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    precondition TEXT,
    generation INTEGER NOT NULL,
    status TEXT NOT NULL,
    reconcile_count INTEGER NOT NULL DEFAULT 0,
    result TEXT,
    updated_seq INTEGER NOT NULL
);
"""

# Outcome unknown, to be reconciled against the remote.
_OPEN_INTENT = (IntentStatus.PREPARED.value, IntentStatus.SENDING.value, IntentStatus.RECONCILING.value)
# Not settled yet: blocks a new intent for the same write.
_UNRESOLVED_INTENT = (*_OPEN_INTENT, IntentStatus.NEEDS_HUMAN.value)


@dataclass(frozen=True)
class _Rows:
    _rows: list[Any]
    lastrowid: int | None
    rowcount: int

    def fetchall(self) -> list[Any]:
        return self._rows

    def fetchone(self) -> Any:
        return self._rows[0] if self._rows else None


class _LockedConn:
    """Serializes in-process thread access to one ``sqlite3.Connection`` under a shared ``RLock``."""

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock) -> None:
        self._conn = conn
        self._lock = lock

    @property
    def in_transaction(self) -> bool:
        return self._conn.in_transaction

    def execute(self, sql: str, parameters: Sequence[Any] = ()) -> _Rows:
        with self._lock:
            cur = self._conn.execute(sql, parameters)
            return _Rows(cur.fetchall(), cur.lastrowid, cur.rowcount)

    def executescript(self, sql_script: str) -> None:
        with self._lock:
            self._conn.executescript(sql_script)

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class Ledger:
    """Single-writer ledger backed by one SQLite file (thread-safe across in-process workers)."""

    def __init__(
        self,
        path: Path | str,
        *,
        clock: Callable[[], float] = time.time,
        new_id: Callable[[], str] = lambda: uuid.uuid4().hex,
    ) -> None:
        self.path = Path(path)
        self._clock = clock
        self._new_id = new_id
        self._facts_cache: dict[str, tuple[int, dict[str, object]]] = {}
        self._readonly = False
        self._lock = threading.RLock()
        # Several processes (and parallel review threads) share the file: wait for a busy database instead of
        # failing at once, and serialize in-process thread access under ``self._lock``.
        raw_conn = sqlite3.connect(str(path), isolation_level=None, timeout=60, check_same_thread=False)
        self._db = _LockedConn(raw_conn, self._lock)
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.execute("PRAGMA synchronous = FULL")
        self._db.executescript(_SCHEMA)
        self._db.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('generation', '1')")

    @classmethod
    def open_readonly(cls, path: Path | str, *, clock: Callable[[], float] = time.time) -> Ledger:
        """Open an existing ledger for reading only (status, comparison): nothing is created (not the file, not its
        schema) and every write is refused. A missing file is an error, never an empty ledger."""
        found = Path(path)
        if not found.is_file():
            raise LedgerError(f"no ledger at {found}")
        self = cls.__new__(cls)
        self.path, self._clock, self._readonly = found, clock, True
        self._lock = threading.RLock()
        self._new_id = lambda: uuid.uuid4().hex
        uri = f"{found.resolve().as_uri()}?mode=ro"
        raw_conn = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=60, check_same_thread=False)
        self._db = _LockedConn(raw_conn, self._lock)
        self._db.execute("PRAGMA query_only = ON")
        return self

    def close(self) -> None:
        self._db.close()

    def lock_path(self, name: str) -> Path:
        """The file of a lock the gate's processes share for this ledger (``autopilot.kernel.locks``)."""
        return Path(f"{self.path}.{name}.lock")

    # -- transactions -----------------------------------------------------

    @contextlib.contextmanager
    def _tx(self) -> Iterator[None]:
        if self._readonly:
            raise LedgerError("the ledger was opened read-only")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def _append(self, kind: EventKind, ticket_id: str | None, payload: Payload, attempt_id: str | None = None) -> int:
        cur = self._db.execute(
            "INSERT INTO events (ts, kind, ticket_id, attempt_id, payload) VALUES (?, ?, ?, ?, ?)",
            (self._clock(), kind.value, ticket_id, attempt_id, _dump(payload)),
        )
        seq = cur.lastrowid
        assert seq is not None
        return seq

    # -- audit log --------------------------------------------------------

    def record(self, kind: EventKind, ticket_id: str | None, payload: Payload, *, attempt_id: str | None = None) -> int:
        """Append a plain audit event (gate decision, cost, human action, phase timing)."""
        if kind in _OWN_METHOD_KINDS:
            raise LedgerError(f"{kind.value} events are written by their own methods")
        with self._tx():
            return self._append(kind, ticket_id, payload, attempt_id)

    def record_all(self, events: Sequence[tuple[EventKind, str | None, Payload]]) -> None:
        """Append several plain events in one transaction: all of them or none."""
        if any(kind in _OWN_METHOD_KINDS for kind, _, _ in events):
            raise LedgerError("only plain events are recorded together")
        with self._tx():
            for kind, ticket_id, payload in events:
                self._append(kind, ticket_id, payload)

    def spend_once(self, token: str, ticket_id: str | None, payload: Payload) -> bool:
        """Use ``token`` up: true (and ``payload`` recorded as the owner's action) the first time only, also
        when two processes try at once."""
        with self._tx():
            cur = self._db.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)", (f"spent:{token}", str(self._clock()))
            )
            if cur.rowcount != 1:
                return False
            self._append(EventKind.HUMAN_ACTION, ticket_id, payload)
            return True

    def events(
        self,
        *,
        kind: EventKind | None = None,
        ticket_id: str | None = None,
        after: int = 0,
        no_ticket: bool = False,
        since: float | None = None,
        contains: str | None = None,
    ) -> list[Event]:
        """Events in order; ``after``: only those with a greater sequence number."""
        sql = "SELECT seq, ts, kind, ticket_id, attempt_id, payload FROM events"
        where: list[str] = ["seq > ?"]
        args: list[object] = [after]
        if kind is not None:
            where.append("kind = ?")
            args.append(kind.value)
        if no_ticket:
            where.append("ticket_id IS NULL")
        elif ticket_id is not None:
            where.append("ticket_id = ?")
            args.append(ticket_id)
        if since is not None:
            where.append("ts >= ?")
            args.append(since)
        if contains is not None:
            where.append("instr(payload, ?) > 0")
            args.append(contains)
        sql += " WHERE " + " AND ".join(where)
        rows = self._db.execute(sql + " ORDER BY seq", args).fetchall()
        return [Event(r[0], r[1], EventKind(r[2]), r[3], r[4], json.loads(r[5])) for r in rows]

    # -- tickets ----------------------------------------------------------

    def create_ticket(self, ticket_id: str, repo: str) -> TicketState:
        state = initial()
        with self._tx():
            if self._db.execute("SELECT 1 FROM tickets WHERE ticket_id = ?", (ticket_id,)).fetchone():
                raise LedgerError(f"ticket already exists: {ticket_id}")
            seq = self._append(EventKind.TICKET, ticket_id, {"repo": repo, "to": state.state.value})
            self._db.execute(
                "INSERT INTO tickets (ticket_id, repo, state, updated_seq) VALUES (?, ?, ?, ?)",
                (ticket_id, repo, state.state.value, seq),
            )
        return state

    def facts(self, ticket_id: str) -> dict[str, object]:
        """Everything recorded with ``record(EventKind.FACT, ...)`` for the ticket, later values winning."""
        with self._lock:
            cached_seq, base = self._facts_cache.get(ticket_id, (0, {}))
            rows = self._db.execute(
                "SELECT seq, payload FROM events WHERE ticket_id = ? AND kind = ? AND seq > ? ORDER BY seq",
                (ticket_id, EventKind.FACT.value, cached_seq),
            ).fetchall()
            if not rows:
                return dict(base)
            merged = dict(base)
            last_seq = cached_seq
            for seq, raw in rows:
                merged.update(json.loads(raw))
                last_seq = int(seq)
            self._facts_cache[ticket_id] = (last_seq, merged)
            return dict(merged)

    def spent(self, ticket_id: str) -> float:
        """What the ticket's model runs have cost so far (USD): the sum of its cost events, every stage, every life;
        a run whose cost is not known counts 0."""
        return sum(float(usd) for e in self.events(kind=EventKind.COST, ticket_id=ticket_id)
                   if not isinstance(usd := e.payload.get("usd"), bool) and isinstance(usd, (int, float)))  # fmt: skip

    def tickets(self, *states: State) -> list[str]:
        """Ticket ids, oldest first, optionally only those in ``states``."""
        rows = self._db.execute("SELECT ticket_id, state FROM tickets ORDER BY rowid").fetchall()
        wanted = {s.value for s in states}
        return [row[0] for row in rows if not wanted or row[1] in wanted]

    def ticket(self, ticket_id: str) -> TicketState:
        row = self._db.execute(
            "SELECT state, resume_to, wake FROM tickets WHERE ticket_id = ?", (ticket_id,)
        ).fetchone()
        if row is None:
            raise LedgerError(f"no such ticket: {ticket_id}")
        return TicketState(State(row[0]), State(row[1]) if row[1] else None, row[2])

    def move_ticket(
        self,
        ticket_id: str,
        target: State,
        *,
        reason: str,
        wake: str | None = None,
        by_owner: bool = False,
        slot_limit: int | None = None,
        along: Sequence[tuple[EventKind, Payload]] = (),
    ) -> TicketState:
        """Apply one state transition and log it. Raises ``TransitionError`` if not allowed.

        ``along`` are plain events recorded in the same transaction (a move and what it means are then
        never half written).

        A move that takes an execution slot (claiming, resuming a waiting
        ticket, rework, an owner-restored round) needs ``slot_limit`` and is
        refused with ``SlotsFull`` when no slot is free. The check and the move
        happen in one transaction.
        """
        if any(kind in _OWN_METHOD_KINDS for kind, _ in along):
            raise LedgerError("only plain events go along with a move")
        with self._tx():
            before = self.ticket(ticket_id)
            after = transition(before, target, wake=wake, by_owner=by_owner)
            if occupies_slot(after) and not occupies_slot(before):
                if slot_limit is None:
                    raise LedgerError(f"moving to {target.value} takes a slot; slot_limit is required")
                limit = min(slot_limit, self.slot_cap())  # the throughput ramp may allow fewer than configured
                if self.slots_in_use() >= limit:
                    raise SlotsFull(f"all {limit} execution slot(s) are in use")
            seq = self._append(
                EventKind.TICKET,
                ticket_id,
                {
                    "from": before.state.value,
                    "to": after.state.value,
                    "resume_to": after.resume_to.value if after.resume_to else None,
                    "wake": after.wake,
                    "by_owner": by_owner,
                    "reason": reason,
                },
            )
            self._db.execute(
                "UPDATE tickets SET state = ?, resume_to = ?, wake = ?, updated_seq = ?,"
                " pushed = pushed OR ? WHERE ticket_id = ?",
                (
                    after.state.value,
                    after.resume_to.value if after.resume_to else None,
                    after.wake,
                    seq,
                    int(after.state is State.PUBLISHED),
                    ticket_id,
                ),
            )
            for kind, payload in along:
                self._append(kind, ticket_id, payload)
        return after

    def reopen_ticket(
        self, ticket_id: str, *, reason: str, along: Sequence[tuple[EventKind, Payload]] = ()
    ) -> TicketState:
        """Start a finished (closed or released) ticket again as fresh work: its issue was reopened or assigned
        again. The state machine has no way out of a terminal state, so this is the one explicit way back, only
        to ``eligible``; the old moves stay in the log and ``along`` (plain events) is written in the same
        transaction. The ticket counts as not pushed again: its earlier pull request is finished."""
        if any(kind in _OWN_METHOD_KINDS for kind, _ in along):
            raise LedgerError("only plain events go along with a move")
        with self._tx():
            before = self.ticket(ticket_id)
            if before.state not in TERMINAL:
                raise TransitionError(f"{before.state.value} is not finished: it cannot be started again")
            after = initial()
            seq = self._append(
                EventKind.TICKET,
                ticket_id,
                {"from": before.state.value, "to": after.state.value, "resume_to": None, "wake": None,
                 "by_owner": False, "reopened": True, "reason": reason},
            )  # fmt: skip
            self._db.execute(
                "UPDATE tickets SET state = ?, resume_to = NULL, wake = NULL, updated_seq = ?, pushed = 0"
                " WHERE ticket_id = ?",
                (after.state.value, seq, ticket_id),
            )
            for kind, payload in along:
                self._append(kind, ticket_id, payload)
        return after

    def adopt_merged(
        self, ticket_id: str, repo: str, *, reason: str, along: Sequence[tuple[EventKind, Payload]] = ()
    ) -> TicketState:
        """Take over a ticket another host merged, to accept it here (gate/claims.py): new, eligible (seen, not
        claimed), or finished here before, it starts at ``merged``. Like :meth:`reopen_ticket`, the one explicit
        way in; the change is on the main branch already, so the ticket counts as pushed, and ``along`` (plain
        events) goes in the same transaction."""
        if any(kind in _OWN_METHOD_KINDS for kind, _ in along):
            raise LedgerError("only plain events go along with a move")
        after = TicketState(State.MERGED, None, None)
        with self._tx():
            row = self._db.execute("SELECT state FROM tickets WHERE ticket_id = ?", (ticket_id,)).fetchone()
            if row is not None and State(row[0]) not in TERMINAL and State(row[0]) is not State.ELIGIBLE:
                raise TransitionError(f"{ticket_id} is {row[0]} here: it is not taken over")
            seq = self._append(
                EventKind.TICKET,
                ticket_id,
                {"repo": repo, "from": row[0] if row else None, "to": after.state.value, "resume_to": None,
                 "wake": None, "by_owner": False, "adopted": True, "reason": reason},
            )  # fmt: skip
            if row is None:
                self._db.execute(
                    "INSERT INTO tickets (ticket_id, repo, state, updated_seq, pushed) VALUES (?, ?, ?, ?, 1)",
                    (ticket_id, repo, after.state.value, seq),
                )
            else:
                self._db.execute(
                    "UPDATE tickets SET state = ?, resume_to = NULL, wake = NULL, updated_seq = ?, pushed = 1"
                    " WHERE ticket_id = ?",
                    (after.state.value, seq, ticket_id),
                )
            for kind, payload in along:
                self._append(kind, ticket_id, payload)
        return after

    def slots_in_use(self) -> int:
        """Tickets holding an execution slot. Waiting tickets do not count."""
        return sum(1 for _, state in self._all_tickets() if occupies_slot(state))

    def mark_pushed(self, ticket_id: str) -> None:
        """Count the ticket as pushed from the moment a push is decided: if the push fails, its outcome is
        unknown or the process dies, the branch may still be on the remote."""
        self._db.execute("UPDATE tickets SET pushed = 1 WHERE ticket_id = ?", (ticket_id,))

    def unmark_pushed(self, ticket_id: str) -> None:
        """Release the pushed reservation when a pre-flight check refused the push before any remote write."""
        with self._tx():
            self._db.execute("UPDATE tickets SET pushed = 0 WHERE ticket_id = ?", (ticket_id,))

    def bump_wake(self, ticket_id: str, wake: str) -> None:
        """Extend the wake timer of a ticket still parked in ``WAITING_RESOURCE`` without state-transition churn."""
        with self._tx():
            self._db.execute(
                "UPDATE tickets SET wake = ? WHERE ticket_id = ? AND state = ?",
                (wake, ticket_id, State.WAITING_RESOURCE.value),
            )

    def was_pushed(self, ticket_id: str) -> bool:
        row = self._db.execute("SELECT pushed FROM tickets WHERE ticket_id = ?", (ticket_id,)).fetchone()
        return bool(row and row[0])

    def published_open(self, repo: str) -> int:
        """Tickets of ``repo`` that were pushed to the remote and are not finished yet."""
        rows = self._db.execute("SELECT state FROM tickets WHERE repo = ? AND pushed = 1", (repo,)).fetchall()
        return sum(1 for (state,) in rows if State(state) not in TERMINAL)

    def _all_tickets(self) -> list[tuple[str, TicketState]]:
        rows = self._db.execute("SELECT ticket_id, state, resume_to, wake FROM tickets").fetchall()
        return [(r[0], TicketState(State(r[1]), State(r[2]) if r[2] else None, r[3])) for r in rows]

    # -- attempts ---------------------------------------------------------

    def start_attempt(self, ticket_id: str, detail: Payload | None = None) -> str:
        attempt_id = self._new_id()
        with self._tx():
            self.ticket(ticket_id)
            seq = self._append(EventKind.ATTEMPT, ticket_id, _merge({"event": "start"}, detail), attempt_id)
            self._db.execute(
                "INSERT INTO attempts (attempt_id, ticket_id, started_seq) VALUES (?, ?, ?)",
                (attempt_id, ticket_id, seq),
            )
        return attempt_id

    def finish_attempt(self, attempt_id: str, outcome: str, detail: Payload | None = None) -> None:
        """Record how a run ended. Every run gets an outcome, including killed ones."""
        if not outcome:
            raise LedgerError("an attempt needs a non-empty outcome")
        with self._tx():
            row = self._db.execute(
                "SELECT ticket_id, outcome FROM attempts WHERE attempt_id = ?", (attempt_id,)
            ).fetchone()
            if row is None:
                raise LedgerError(f"no such attempt: {attempt_id}")
            if row[1] is not None:
                raise LedgerError(f"attempt already finished: {attempt_id}")
            seq = self._append(
                EventKind.ATTEMPT,
                row[0],
                _merge({"event": "finish", "outcome": outcome}, detail),
                attempt_id,
            )
            self._db.execute(
                "UPDATE attempts SET outcome = ?, ended_seq = ? WHERE attempt_id = ?",
                (outcome, seq, attempt_id),
            )

    def unfinished_attempts(self) -> list[Attempt]:
        """Attempts with no outcome. After a restart the gate must back-fill each one."""
        rows = self._db.execute(
            "SELECT attempt_id, ticket_id, outcome FROM attempts WHERE outcome IS NULL ORDER BY started_seq"
        ).fetchall()
        return [Attempt(*r) for r in rows]

    # -- outward writes ---------------------------------------------------

    def slot_cap(self) -> int:
        """The most slots any move may fill (the throughput ramp's level); no cap until one is set."""
        row = self._db.execute("SELECT value FROM meta WHERE key = 'slot_cap'").fetchone()
        return int(row[0]) if row else 1 << 30

    def set_slot_cap(self, cap: int, payload: Payload, *, seen: int | None = None) -> bool:
        """Set the cap and record why, in one transaction. ``seen``: the last event the decision read; if
        anything was recorded since, nothing is set (False) and the caller decides again."""
        if cap < 1:
            raise LedgerError("the slot cap is at least 1")
        with self._tx():
            last = self._db.execute("SELECT COALESCE(MAX(seq), 0) FROM events").fetchone()[0]
            if seen is not None and last != seen:
                return False
            self._db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('slot_cap', ?)", (str(cap),))
            self._append(EventKind.FACT, "ramp", {"ramp": {**payload, "level": cap}})
        return True

    def generation(self) -> int:
        row = self._db.execute("SELECT value FROM meta WHERE key = 'generation'").fetchone()
        return int(row[0])

    def advance_generation(self, reason: str) -> int:
        """Start a new write generation; open intents of older generations become unsendable."""
        with self._tx():
            new = self.generation() + 1
            self._append(EventKind.GENERATION, None, {"generation": new, "reason": reason})
            self._db.execute("UPDATE meta SET value = ? WHERE key = 'generation'", (str(new),))
        return new

    def ticket_repo(self, ticket_id: str) -> str:
        row = self._db.execute("SELECT repo FROM tickets WHERE ticket_id = ?", (ticket_id,)).fetchone()
        if row is None:
            raise LedgerError(f"no such ticket: {ticket_id}")
        return str(row[0])

    def seconds_since_send(self, op_id: str) -> float | None:
        """How long ago the intent was handed to the sender; ``None`` if it never was."""
        row = self._db.execute(
            "SELECT ts FROM events WHERE kind = ? AND json_extract(payload, '$.op_id') = ?"
            " AND json_extract(payload, '$.event') = 'sending' ORDER BY seq LIMIT 1",
            (EventKind.INTENT.value, op_id),
        ).fetchone()
        return None if row is None else max(0.0, self._clock() - float(row[0]))

    def prepare_intent(
        self,
        kind: str,
        target: str,
        *,
        generation: int,
        precondition: str | None = None,
        ticket_id: str | None = None,
        detail: Payload | None = None,
    ) -> str:
        """Step 1 of an outward write: record what is about to be done.

        ``precondition`` is the version of the target observed before the write
        (a head SHA, a release generation). ``generation`` is the write
        generation the caller started under.
        """
        op_id = self._new_id()
        with self._tx():
            self._require_generation(generation)
            clash = self._db.execute(
                f"SELECT op_id, status FROM intents WHERE kind = ? AND target = ?"
                f" AND status IN ({', '.join('?' * len(_UNRESOLVED_INTENT))})",
                (kind, target, *_UNRESOLVED_INTENT),
            ).fetchone()
            if clash is not None:
                raise LedgerError(
                    f"{kind} on {target} already has an unsettled intent {clash[0]} ({clash[1]});"
                    " settle it before issuing the write again"
                )
            seq = self._append(
                EventKind.INTENT,
                ticket_id,
                _merge(
                    {
                        "op_id": op_id,
                        "event": "prepare",
                        "kind": kind,
                        "target": target,
                        "precondition": precondition,
                        "generation": generation,
                    },
                    detail,
                ),
            )
            self._db.execute(
                "INSERT INTO intents (op_id, ticket_id, kind, target, precondition, generation,"
                " status, updated_seq) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (op_id, ticket_id, kind, target, precondition, generation, IntentStatus.PREPARED.value, seq),
            )
        return op_id

    def begin_send(self, op_id: str) -> Intent:
        """Call right before sending; succeeds exactly once per intent.

        Refuses intents of an old write generation. Marks the intent as handed
        to the sender in the same transaction, so after a crash it cannot be
        sent a second time: from here on only reconciliation against the remote
        (``complete_intent`` / ``fail_intent``) settles it.
        """
        with self._tx():
            intent = self.intent(op_id)
            self._require_generation(intent.generation)
            if intent.status is not IntentStatus.PREPARED:
                raise LedgerError(f"intent {op_id} is {intent.status.value}, not sendable")
            seq = self._append(EventKind.INTENT, intent.ticket_id, {"op_id": op_id, "event": "sending"})
            self._db.execute(
                "UPDATE intents SET status = ?, updated_seq = ? WHERE op_id = ?",
                (IntentStatus.SENDING.value, seq, op_id),
            )
        return intent

    def complete_intent(self, op_id: str, result: Payload) -> None:
        """Step 2: the remote accepted the write (seen directly or found during reconciliation)."""
        self._close_intent(op_id, IntentStatus.DONE, result)

    def fail_intent(self, op_id: str, result: Payload) -> None:
        """The write is proven not to have happened (rejected, or absent on the remote)."""
        self._close_intent(op_id, IntentStatus.FAILED, result)

    def reconcile_undecided(self, op_id: str, *, max_tries: int) -> IntentStatus:
        """Reconciliation could not tell whether the write happened.

        Keeps the intent open; after ``max_tries`` undecided rounds it is handed
        to the owner. Nothing is re-sent while the outcome is unknown.
        """
        with self._tx():
            intent = self.intent(op_id)
            if intent.status.value not in _OPEN_INTENT:
                raise LedgerError(f"intent {op_id} is already {intent.status.value}")
            count = intent.reconcile_count + 1
            status = IntentStatus.NEEDS_HUMAN if count >= max_tries else IntentStatus.RECONCILING
            seq = self._append(
                EventKind.INTENT,
                intent.ticket_id,
                {"op_id": op_id, "event": "undecided", "count": count, "status": status.value},
            )
            self._db.execute(
                "UPDATE intents SET status = ?, reconcile_count = ?, updated_seq = ? WHERE op_id = ?",
                (status.value, count, seq, op_id),
            )
        return status

    def open_intents(self) -> list[Intent]:
        """Intents whose outcome is unknown. Reconcile these first after a restart."""
        rows = self._db.execute(
            f"SELECT {_INTENT_COLS} FROM intents WHERE status IN (?, ?, ?) ORDER BY updated_seq", _OPEN_INTENT
        ).fetchall()
        return [_intent(r) for r in rows]

    def unresolved_intents(self) -> list[Intent]:
        """Open intents plus those handed to the owner; each blocks re-issuing the same write."""
        rows = self._db.execute(
            f"SELECT {_INTENT_COLS} FROM intents WHERE status IN (?, ?, ?, ?) ORDER BY updated_seq",
            _UNRESOLVED_INTENT,
        ).fetchall()
        return [_intent(r) for r in rows]

    def intent(self, op_id: str) -> Intent:
        row = self._db.execute(f"SELECT {_INTENT_COLS} FROM intents WHERE op_id = ?", (op_id,)).fetchone()
        if row is None:
            raise LedgerError(f"no such intent: {op_id}")
        return _intent(row)

    def last_pushed(self, ticket_id: str, target: str) -> str | None:
        """The head the ticket's latest push to ``target`` (``repo:branch``) that is known to have happened put
        there, or None: what the gate itself last showed on that branch."""
        row = self._db.execute(
            "SELECT op_id FROM intents WHERE ticket_id = ? AND kind = 'push' AND target = ? AND status = ?"
            " ORDER BY updated_seq DESC LIMIT 1",
            (ticket_id, target, IntentStatus.DONE.value),
        ).fetchone()
        return None if row is None else str(self.intent_detail(row[0]).get("sha") or "") or None

    def intent_detail(self, op_id: str) -> dict[str, object]:
        """What was recorded when the intent was prepared (needed to reconcile it)."""
        found = self.intent(op_id)
        candidates = self.events(
            kind=EventKind.INTENT,
            ticket_id=found.ticket_id,
            no_ticket=found.ticket_id is None,
            contains=f'"{op_id}"',
        )
        for event in candidates:
            if event.payload.get("op_id") == op_id and event.payload.get("event") == "prepare":
                return event.payload
        raise LedgerError(f"intent {op_id} has no prepare event")

    def _close_intent(self, op_id: str, status: IntentStatus, result: Payload) -> None:
        with self._tx():
            intent = self.intent(op_id)
            if intent.status.value not in _UNRESOLVED_INTENT:
                raise LedgerError(f"intent {op_id} is already {intent.status.value}")
            seq = self._append(
                EventKind.INTENT,
                intent.ticket_id,
                {"op_id": op_id, "event": status.value, "result": dict(result)},
            )
            self._db.execute(
                "UPDATE intents SET status = ?, result = ?, updated_seq = ? WHERE op_id = ?",
                (status.value, _dump(result), seq, op_id),
            )

    def _require_generation(self, generation: int) -> None:
        current = self.generation()
        if generation != current:
            raise StaleGeneration(f"write generation {generation} is not current ({current})")

    # -- evidence ---------------------------------------------------------

    def record_evidence(
        self,
        ticket_id: str,
        kind: str,
        head_sha: str,
        verdict: Verdict,
        *,
        family: str | None = None,
        detail: Payload | None = None,
    ) -> int:
        """Evidence is bound to one head commit; it never carries over to another head."""
        if not head_sha:
            raise LedgerError("evidence must be bound to a head commit")
        with self._tx():
            self.ticket(ticket_id)
            return self._append(
                EventKind.EVIDENCE,
                ticket_id,
                _merge(
                    {"kind": kind, "head_sha": head_sha, "verdict": verdict.value, "family": family},
                    detail,
                ),
            )

    def latest_evidence(self, ticket_id: str, head_sha: str) -> dict[tuple[str, str | None], Verdict]:
        """Latest verdict per (kind, family) for exactly this head."""
        out: dict[tuple[str, str | None], Verdict] = {}
        for event in self.events(kind=EventKind.EVIDENCE, ticket_id=ticket_id):
            if event.payload.get("head_sha") != head_sha:
                continue
            kind, family = event.payload.get("kind"), event.payload.get("family")
            if not isinstance(kind, str) or not (family is None or isinstance(family, str)):
                continue
            out[(kind, family)] = Verdict(str(event.payload.get("verdict")))
        return out

    def review_families_passed(self, ticket_id: str, head_sha: str) -> frozenset[str]:
        """Model families whose latest independent review of this head passed."""
        return frozenset(
            family
            for (kind, family), verdict in self.latest_evidence(ticket_id, head_sha).items()
            if kind == "review" and family is not None and verdict is Verdict.PASS
        )


_OWN_METHOD_KINDS = frozenset(
    {EventKind.TICKET, EventKind.ATTEMPT, EventKind.INTENT, EventKind.EVIDENCE, EventKind.GENERATION}
)

_INTENT_COLS = "op_id, ticket_id, kind, target, precondition, generation, status, reconcile_count, result"


def _intent(row: tuple[object, ...]) -> Intent:
    op_id, ticket_id, kind, target, precondition, generation, status, count, result = row
    assert isinstance(op_id, str) and isinstance(kind, str) and isinstance(target, str)
    assert isinstance(generation, int) and isinstance(count, int) and isinstance(status, str)
    return Intent(
        op_id=op_id,
        ticket_id=ticket_id if isinstance(ticket_id, str) else None,
        kind=kind,
        target=target,
        precondition=precondition if isinstance(precondition, str) else None,
        generation=generation,
        status=IntentStatus(status),
        reconcile_count=count,
        result=json.loads(result) if isinstance(result, str) else None,
    )


def _merge(fixed: dict[str, object], detail: Payload | None) -> dict[str, object]:
    """Add free-form detail to an event; it may not replace any of the fixed fields."""
    if detail:
        clash = sorted(set(fixed) & set(detail))
        if clash:
            raise LedgerError(f"detail may not override: {', '.join(clash)}")
        return {**detail, **fixed}
    return fixed


def _dump(payload: Payload) -> str:
    return json.dumps(dict(payload), sort_keys=True, ensure_ascii=False)
