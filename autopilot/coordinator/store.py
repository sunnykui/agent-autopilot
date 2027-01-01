"""Private single-owner inbox. Only this process writes its database.

SQLite serializes admission, correction, leases and release. No transport, model
or repository operation runs inside a transaction.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import astuple, dataclass
from pathlib import Path

from autopilot.coordinator.commands import command, number, ref
from autopilot.coordinator.routing import owner_edits

type Describe = Callable[[str, str], str]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tasks(
 id INTEGER PRIMARY KEY AUTOINCREMENT, rev INTEGER NOT NULL, state TEXT NOT NULL,
 source TEXT NOT NULL, instruction TEXT NOT NULL, parent TEXT NOT NULL,
 created REAL NOT NULL, updated REAL NOT NULL, stamp INTEGER NOT NULL,
 generation INTEGER NOT NULL DEFAULT 0, lease REAL NOT NULL DEFAULT 0, tries INTEGER NOT NULL DEFAULT 0,
 result TEXT, digest TEXT, reason TEXT NOT NULL DEFAULT '', profile TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS inbox(
 mid TEXT PRIMARY KEY, task INTEGER NOT NULL, rev INTEGER NOT NULL, state TEXT NOT NULL, received REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS events(
 seq INTEGER PRIMARY KEY, at REAL NOT NULL, task INTEGER NOT NULL, rev INTEGER NOT NULL,
 action TEXT NOT NULL, generation INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox(
 seq INTEGER PRIMARY KEY, op TEXT UNIQUE NOT NULL, task INTEGER NOT NULL, rev INTEGER NOT NULL, kind TEXT NOT NULL,
 parent TEXT NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL, created REAL NOT NULL, remote TEXT,
 attempts INTEGER NOT NULL DEFAULT 0, UNIQUE(task,rev,kind,parent)
);
CREATE TABLE IF NOT EXISTS seals(op TEXT PRIMARY KEY, digest TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS sendable ON outbox(status, seq);
CREATE INDEX IF NOT EXISTS claims ON tasks(state,lease,id);
CREATE TABLE IF NOT EXISTS charges(at REAL NOT NULL, task INTEGER NOT NULL, rev INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS metering(
 task INTEGER NOT NULL,rev INTEGER NOT NULL,generation INTEGER NOT NULL,tokens INTEGER,usd REAL,at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS runs(
 task INTEGER NOT NULL,rev INTEGER NOT NULL,generation INTEGER NOT NULL,kind TEXT NOT NULL, project TEXT NOT NULL,
 started REAL NOT NULL, deadline REAL NOT NULL, PRIMARY KEY(task,rev,generation)
);
CREATE TABLE IF NOT EXISTS minutes(
 task INTEGER PRIMARY KEY,baseline INTEGER NOT NULL,brief INTEGER NOT NULL,
 review INTEGER NOT NULL,rework INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS requests(mid TEXT PRIMARY KEY, digest TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS rejected(mid TEXT PRIMARY KEY,at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS feedback(
 task INTEGER PRIMARY KEY, rev INTEGER NOT NULL, rating TEXT NOT NULL, at REAL NOT NULL
);
"""

_TERMINAL = ("cancelled", "expired")
_BUSY = ("queued", "running")
_DISPLAY = {
    "queued": "已保存，等待执行",
    "running": "正在处理",
    "needs_input": "等待材料",
    "paused": "已暂停后续动作",
    "cancelled": "已取消个人任务",
    "complete": "已核验，成果可取",
    "partial": "部分完成，仍有缺项",
    "failed": "未完成",
    "expired": "已清理",
    "resource": "等待资源",
}


@dataclass(frozen=True)
class Address:
    tenant: str
    app: str
    owner: str
    chat: str

    def fingerprint(self) -> str:
        if not all(astuple(self)):
            raise ValueError("missing identity")
        return hashlib.sha256(json.dumps(astuple(self)).encode()).hexdigest()


@dataclass(frozen=True)
class Envelope:
    address: Address
    mid: str
    sent_ms: int
    text: str
    reply_to: str = ""
    kind: str = "p2p"
    sender_type: str = "user"


@dataclass(frozen=True)
class Receipt:
    task: str
    rev: int
    state: str
    duplicate: bool = False


@dataclass(frozen=True)
class Work:
    task: str
    rev: int
    generation: int
    source: str
    instruction: str
    parent: str
    profile: str


@dataclass(frozen=True)
class View:
    task: str
    rev: int
    state: str
    result: str | None
    digest: str | None
    reason: str


@dataclass(frozen=True)
class Outgoing:
    op: str
    task: str
    rev: int
    parent: str
    body: str
    address: Address


class Store:
    def __init__(self, home: Path, address: Address, clock: Callable[[], float] = time.time) -> None:
        self.address, self.clock = address, clock
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
        if home.is_symlink() or home.stat().st_mode & 0o077 or home.stat().st_uid != os.geteuid():
            raise PermissionError("use a private, owned directory (0700)")
        self.path = home / "inbox.db"
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            st = os.fstat(fd)
            if st.st_mode & 0o077 or st.st_uid != os.geteuid() or st.st_nlink != 1:
                raise PermissionError("database is not private")
        finally:
            os.close(fd)
        with self.connection() as c:
            c.executescript(_SCHEMA)
            c.execute("BEGIN IMMEDIATE")
            c.execute("INSERT OR IGNORE INTO meta VALUES ('owner',?)", (address.fingerprint(),))
            if c.execute("SELECT value FROM meta WHERE key='owner'").fetchone()[0] != address.fingerprint():
                raise PermissionError("different conversation or owner")
            c.execute("INSERT OR IGNORE INTO meta VALUES ('schema','1')")
            if c.execute("SELECT value FROM meta WHERE key='schema'").fetchone()[0] != "1":
                raise ValueError("unsupported database version")

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        c = sqlite3.connect(self.path, timeout=2, isolation_level=None)
        try:
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA synchronous=FULL")
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA secure_delete=ON")
            c.execute("PRAGMA trusted_schema=OFF")
            with c:
                yield c
        finally:
            c.close()

    @contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        with self.connection() as c:
            c.execute("BEGIN IMMEDIATE")
            if c.execute("SELECT value FROM meta WHERE key='owner'").fetchone()[0] != self.address.fingerprint():
                raise PermissionError("identity changed")
            yield c

    @staticmethod
    def _row(c: sqlite3.Connection, tid: int) -> sqlite3.Row:
        row: sqlite3.Row | None = c.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
        if not row:
            raise ValueError("unknown task")
        return row

    def _event(self, c: sqlite3.Connection, tid: int, event: str) -> None:
        c.execute(
            "INSERT INTO events(at,task,rev,action,generation) SELECT ?,id,rev,?,generation FROM tasks WHERE id=?",
            (self.clock(), event, tid),
        )

    def _queue(self, c: sqlite3.Connection, tid: int, mid: str, kind: str, body: str) -> None:
        row = self._row(c, tid)
        rev = row["rev"]
        prefix = f"{ref(tid)} v{rev}　"
        op = uuid.uuid4().hex
        if c.execute(
            "INSERT INTO outbox(op,task,rev,kind,parent,body,status,created) VALUES(?,?,?,?,?,?,'pending',?)"
            " ON CONFLICT(task,rev,kind,parent) DO NOTHING",
            (op, tid, rev, kind, mid, prefix + body, self.clock()),
        ).rowcount:
            seal = self._seal(op, tid, rev, mid, prefix + body)
            c.execute("INSERT INTO seals VALUES(?,?)", (op, seal))
            if self.address.app == "private-page":
                c.execute("UPDATE outbox SET status='available' WHERE op=?", (op,))

    def _seal(self, op: str, tid: int, rev: int, parent: str, body: str) -> str:
        return hashlib.sha256(json.dumps([self.address.fingerprint(), op, tid, rev, parent, body]).encode()).hexdigest()

    def _intact(self, c: sqlite3.Connection, item: sqlite3.Row) -> bool:
        t = self._row(c, item["task"])
        if t["result"] is not None and hashlib.sha256(t["result"].encode()).hexdigest() != t["digest"]:
            return False
        if not c.execute("SELECT 1 FROM inbox WHERE mid=? AND task=?", (item["parent"], item["task"])).fetchone():
            return False
        seal = self._seal(item["op"], item["task"], item["rev"], item["parent"], item["body"])
        return bool(c.execute("SELECT 1 FROM seals WHERE op=? AND digest=?", (item["op"], seal)).fetchone())

    def get(self, task: str) -> View:
        with self.connection() as c:
            r = self._row(c, number(task))
            return View(task, r["rev"], r["state"], r["result"], r["digest"], r["reason"])

    def recent(self) -> list[Receipt]:
        with self.connection() as c:
            return [
                Receipt(ref(r[0]), r[1], r[2])
                for r in c.execute("SELECT id,rev,state FROM tasks ORDER BY id DESC LIMIT 20")
            ]

    def accept(
        self, event: Envelope, *, expected: tuple[str, int] | None = None, describe: Describe | None = None
    ) -> Receipt:
        if event.address != self.address or event.kind != "p2p" or event.sender_type != "user":
            raise PermissionError("not an owner message")
        if not (0 < len(event.mid) <= 200 and 0 < event.sent_ms < 2**63 and 0 < len(event.text.strip()) <= 24000):
            raise ValueError("invalid message")
        with self.write() as c:
            if c.execute("SELECT 1 FROM meta WHERE key='frozen'").fetchone():
                raise PermissionError("intake is disabled")
            old = c.execute("SELECT task,rev,state FROM inbox WHERE mid=?", (event.mid,)).fetchone()
            if self.address.app == "private-page":
                digest = hashlib.sha256(json.dumps([event.text, expected]).encode()).hexdigest()
                previous = c.execute("SELECT digest FROM requests WHERE mid=?", (event.mid,)).fetchone()
                if old and (not previous or previous[0] != digest):
                    raise ValueError("request key already used for different input")
                if not old:
                    if expected:
                        task, rev = expected
                        if self._row(c, number(task))["rev"] != rev:
                            raise ValueError("refresh the task before changing it")
                    c.execute("INSERT INTO requests VALUES(?,?)", (event.mid, digest))
            if old:
                return Receipt(ref(old[0]), old[1], old[2], True)
            tid, reply = self._apply(c, event, versioned=expected is not None)
            if expected and tid != number(expected[0]):
                raise ValueError("task mismatch")
            row = self._row(c, tid)
            c.execute("INSERT INTO inbox VALUES(?,?,?,?,?)", (event.mid, tid, row["rev"], row["state"], self.clock()))
            if describe and row["state"] == "queued" and row["parent"] == event.mid:
                reply += "\n" + describe(row["source"], row["instruction"])
            for pos in range(0, len(reply), 2500):
                part = f"（{1 + pos // 2500}/{(len(reply) + 2499) // 2500}）" if len(reply) > 2500 else ""
                self._queue(c, tid, event.mid, f"receipt-{pos}", part + reply[pos : pos + 2500])
            return Receipt(ref(tid), row["rev"], row["state"])

    def _apply(self, c: sqlite3.Connection, msg: Envelope, *, versioned: bool = False) -> tuple[int, str]:
        text = msg.text.strip()
        op, words, found = command(text, bool(msg.reply_to))
        if op == "list":
            items = c.execute("SELECT id,state FROM tasks ORDER BY id DESC LIMIT 8").fetchall()
            if not items:
                raise ValueError("no recent tasks")
            return int(items[0][0]), "最近任务\n" + "\n".join(f"{ref(i)} {_DISPLAY[state]}" for i, state in items)
        if msg.reply_to:
            linked = c.execute(
                "SELECT task,rev FROM inbox WHERE mid=? UNION SELECT task,rev FROM outbox WHERE remote=?",
                (msg.reply_to, msg.reply_to),
            ).fetchall()
            if not linked:
                raise ValueError("unknown reply target")
            if op == "resume" and self._row(c, int(linked[0][0]))["rev"] != linked[0][1]:
                return int(linked[0][0]), "引用的是旧版，未恢复。请核对最新状态再继续。"
            found.update(int(row[0]) for row in linked)
        if not op:
            text = words
            if len(re.findall(r"https?://", text, re.I)) > 6:
                raise ValueError("at most six links")
            cur = c.execute(
                "INSERT INTO tasks(rev,state,source,instruction,parent,created,updated,stamp)"
                " VALUES(1,'queued',?,'',?,?,?,?)",
                (text, msg.mid, self.clock(), self.clock(), msg.sent_ms),
            )
            tid = int(cur.lastrowid or 0)
            self._event(c, tid, "received")
            return tid, "已保存，仅做只读分析。用编号查询、暂停或改要求。"
        if op == "resume" and not found:
            latest = c.execute("SELECT id FROM tasks ORDER BY id DESC LIMIT 1").fetchone()
            if latest:
                return latest[0], "请带任务编号继续。没有自动恢复任何任务。"
        if not found or op == "all":
            candidates = c.execute(
                "SELECT id,state,EXISTS(SELECT 1 FROM outbox o WHERE o.task=t.id AND o.rev=t.rev "
                "AND o.status='pending' AND o.kind='result') FROM tasks t WHERE state NOT IN ('cancelled','expired')"
            )
            for i, state, pending in candidates:
                if op in ("all", "pause", "cancel"):
                    active = state in _BUSY or pending or (op == "cancel" and state == "paused")
                elif op == "resume":
                    active = state in ("paused", "resource", "failed")
                else:
                    active = state != "complete" or pending or op in ("read", "status", "rate")
                if active:
                    found.add(int(i))
        if not found:
            raise ValueError("specify a task")
        rows = [self._row(c, tid) for tid in sorted(found)]
        if len(rows) != 1 or op == "all":
            if op in ("edit", "cancel", "pause", "all"):
                for r in rows:
                    if r["state"] in (*_BUSY, "complete", "partial") and msg.sent_ms >= r["stamp"]:
                        self._revise(c, r, msg, "paused", "")
            ids = "、".join(ref(r["id"]) for r in rows[:10])
            lead = "已暂缓相关动作。" if op in ("edit", "cancel", "pause", "all") else ""
            return rows[0]["id"], f"{lead}请指定编号。{ids}" if op != "all" else f"已暂停。{ids}"
        r = rows[0]
        tid = int(r["id"])
        state = str(r["state"])
        if op in ("read", "status"):
            return tid, str(r["result"] if op == "read" and r["result"] else _DISPLAY[state] + " " + r["reason"])
        if op == "rate":
            if state not in ("partial", "complete", "failed") and words != "未完成":
                if versioned:
                    raise ValueError("no result to rate")
                return tid, "尚无交付结果，暂不记录评价。"
            if not c.execute("SELECT 1 FROM feedback WHERE task=?", (tid,)).fetchone():
                c.execute("INSERT INTO feedback VALUES(?,?,?,?)", (tid, r["rev"], words, self.clock()))
                return tid, "已记录首次评价。"
            return tid, "已保留原始评价。"
        if state in _TERMINAL or (
            not versioned
            and (msg.sent_ms < r["stamp"] or (msg.sent_ms == r["stamp"] and op not in ("pause", "cancel")))
        ):
            if versioned:
                raise ValueError("no further changes allowed")
            return tid, "未应用过期指令或任务已结束。" + _DISPLAY[state]
        if op == "resume" and state not in ("paused", "resource", "failed"):
            if versioned:
                raise ValueError("not resumable")
            return tid, "当前状态不支持继续。" + _DISPLAY[state]
        new = {"pause": "paused", "cancel": "cancelled"}.get(op, "queued")
        if op == "edit" and not words:
            return tid, _DISPLAY[state]
        if state == "paused" and op == "edit":
            new = "paused"
        self._revise(c, r, msg, new, words if op == "edit" else "")
        unknown = c.execute(
            "SELECT 1 FROM outbox WHERE task=? AND status IN ('inflight','unknown')",
            (tid,),
        ).fetchone()
        tail = "此前有已发起请求，回执待核。" if unknown else ""
        return tid, _DISPLAY[new] + "。旧版已禁止新动作。独立工程任务不受影响。" + tail

    def _revise(self, c: sqlite3.Connection, old: sqlite3.Row, msg: Envelope, state: str, words: str) -> None:
        tid = int(old["id"])
        instruction = str(old["instruction"])
        if words:
            instruction = (instruction + "\n" + words).strip()
        if len(instruction) > 32000:
            raise ValueError("instruction limit reached")
        c.execute("UPDATE outbox SET status='void' WHERE task=? AND status='pending'", (tid,))
        c.execute(
            "UPDATE tasks SET rev=rev+1, state=?, parent=?, stamp=MAX(stamp,?), updated=?, lease=0,"
            " instruction=?, result=NULL,digest=NULL,reason='',tries=0,profile='' WHERE id=?",
            (state, msg.mid, msg.sent_ms, self.clock(), instruction, tid),
        )
        self._event(c, tid, "revision-" + state)

    def claim(self, lease_seconds: int = 90, profile: str = "") -> Work | None:
        if not 1 <= lease_seconds <= 1800:
            raise ValueError("invalid lease duration")
        with self.write() as c:
            if c.execute("SELECT 1 FROM meta WHERE key='frozen'").fetchone():
                return None
            now = self.clock()
            exhausted = c.execute(
                "UPDATE tasks SET state='failed',reason='retry limit',lease=0,updated=? "
                "WHERE state='running' AND lease<=? AND tries>=2 RETURNING id,parent",
                (now, now),
            ).fetchall()
            for i, parent in exhausted:
                self._event(c, i, "exhausted")
                self._queue(c, i, parent, "failed", "两次尝试中断，已停止重试。核对资源后可以继续。")
            row = c.execute(
                "SELECT * FROM tasks WHERE state='queued' OR (state='running' AND lease<=?) "
                "ORDER BY updated,id LIMIT 1",
                (now,),
            ).fetchone()
            if not row:
                return None
            tid = int(row["id"])
            if row["profile"] and row["profile"] != profile:
                c.execute("UPDATE tasks SET state='paused',reason='changed scope' WHERE id=?", (tid,))
                self._event(c, tid, "scope-change")
                return None
            c.execute(
                "UPDATE tasks SET state='running',generation=generation+1,lease=?,updated=?,tries=tries+1,"
                "profile=? WHERE id=?",
                (now + lease_seconds, now, profile, tid),
            )
            self._event(c, tid, "claim")
            return Work(
                ref(tid), row["rev"], row["generation"] + 1, row["source"], row["instruction"], row["parent"], profile
            )

    def _live(self, c: sqlite3.Connection, work: Work) -> bool:
        return bool(
            c.execute(
                "SELECT 1 FROM tasks WHERE id=? AND rev=? AND generation=? AND state='running' AND lease>?"
                " AND profile=?"
                " AND NOT EXISTS (SELECT 1 FROM meta WHERE key='frozen')",
                (number(work.task), work.rev, work.generation, self.clock(), work.profile),
            ).fetchone()
        )

    def active(self, work: Work) -> bool:
        with self.connection() as c:
            return self._live(c, work)

    def begin(self, work: Work, kind: str, project: str, seconds: int) -> bool:
        with self.write() as c:
            if not self._live(c, work):
                return False
            now = self.clock()
            tid = number(work.task)
            c.execute("UPDATE tasks SET lease=MIN(lease,?) WHERE id=?", (now + seconds, tid))
            c.execute(
                "INSERT INTO runs VALUES(?,?,?,?,?,?,?)",
                (tid, work.rev, work.generation, kind, project, now, now + seconds),
            )
            return True

    def authorize_read(self, work: Work) -> bool:
        with self.write() as c:
            if not self._live(c, work):
                return False
            self._event(c, number(work.task), "release-read")
            return True

    def meter(self, work: Work, tokens: int | None, usd: float | None) -> None:
        with self.write() as c:
            c.execute(
                "INSERT INTO metering VALUES(?,?,?,?,?,?)",
                (number(work.task), work.rev, work.generation, tokens, usd, self.clock()),
            )

    def stats(self) -> dict[str, int]:
        with self.connection() as c:
            now = self.clock()

            def age(query: str) -> int:
                value = c.execute(query).fetchone()[0]
                return max(0, int(now - value)) if value is not None else 0

            return {
                "oldest_pending": age("SELECT min(created) FROM outbox WHERE status='pending'"),
                "oldest_waiting": age("SELECT min(updated) FROM tasks WHERE state='queued'"),
                # Zero fences a revoked lease even if the clock moves backwards. Its end
                # is recorded separately. Older ledgers can only bound it by last update.
                "oldest_expired": age(
                    "SELECT min(COALESCE(NULLIF(lease,0),"
                    " (SELECT at FROM events WHERE task=t.id AND rev=t.rev AND generation=t.generation"
                    " AND action='lease-ended' ORDER BY seq DESC LIMIT 1),updated))"
                    " FROM tasks t WHERE state='running'"
                ),
                "failed_sends": int(c.execute("SELECT count(*) FROM outbox WHERE status='failed'").fetchone()[0]),
                "tasks": int(c.execute("SELECT count(*) FROM tasks").fetchone()[0]),
                "calls": int(c.execute("SELECT count(*) FROM charges WHERE at>=?", (now - 86400,)).fetchone()[0]),
                "tokens": int(
                    c.execute("SELECT coalesce(sum(tokens),0) FROM metering WHERE at>=?", (now - 86400,)).fetchone()[0]
                ),
                "waiting": int(
                    c.execute(
                        "SELECT count(*) FROM tasks WHERE state='queued' OR (state='running' AND lease<=?)", (now,)
                    ).fetchone()[0]
                ),
                "running": int(
                    c.execute("SELECT count(*) FROM tasks WHERE state='running' AND lease>?", (now,)).fetchone()[0]
                ),
                "unknown": int(
                    c.execute("SELECT count(*) FROM outbox WHERE status IN ('unknown','inflight')").fetchone()[0]
                ),
                "pending": int(c.execute("SELECT count(*) FROM outbox WHERE status='pending'").fetchone()[0]),
            }

    def reserve(self, work: Work, limit: int) -> bool:
        """Consume a call before launching it. A timeout still counts."""
        with self.write() as c:
            if not self._live(c, work):
                return False
            now = self.clock()
            if c.execute("SELECT COUNT(*) FROM charges WHERE at>=?", (now - 86400,)).fetchone()[0] >= limit:
                return False
            tid = number(work.task)
            if c.execute("SELECT count(*) FROM charges WHERE task=? AND rev=?", (tid, work.rev)).fetchone()[0] >= 2:
                return False
            c.execute("INSERT INTO charges VALUES(?,?,?)", (now, tid, work.rev))
            self._event(c, tid, "reserve")
            return True

    def progress(self, work: Work, body: str) -> bool:
        with self.write() as c:
            if not self._live(c, work):
                return False
            self._queue(c, number(work.task), work.parent, "precheck", body)
            return True

    def finish(self, work: Work, result: str, *, partial: bool = False, summary: str = "") -> bool:
        if not result.strip() or len(result) > 30000:
            raise ValueError("empty or oversized result")
        digest = hashlib.sha256(result.encode()).hexdigest()
        with self.write() as c:
            if not self._live(c, work):
                return False
            state = "partial" if partial else "complete"
            tid = number(work.task)
            c.execute(
                "UPDATE tasks SET state=?,result=?,digest=?,reason='',lease=0,updated=? WHERE id=?",
                (state, result, digest, self.clock(), tid),
            )
            self._event(c, tid, state)
            note = (summary or result)[:2000]
            hint = "" if self.address.app == "private-page" else "\n回复“全文”查看证据。"
            self._queue(c, tid, work.parent, "result", f"{_DISPLAY[state]}\n{note}" + hint)
            return True

    def wait(self, work: Work, reason: str, state: str = "needs_input") -> bool:
        if state not in ("needs_input", "failed", "resource", "queued"):
            raise ValueError("unknown wait reason")
        with self.write() as c:
            if not self._live(c, work):
                return False
            tid = number(work.task)
            if state == "queued" and self._row(c, tid)["tries"] >= 2:
                state = "failed"
            c.execute(
                "UPDATE tasks SET state=?,reason=?,updated=?,lease=0 WHERE id=?",
                (state, reason, self.clock(), tid),
            )
            self._event(c, tid, state)
            if state != "queued":
                self._queue(c, tid, work.parent, state, _DISPLAY[state] + "。" + reason)
            return True

    def release(self) -> Outgoing | None:
        """Linearization point. Once released, a send is potentially in flight."""
        with self.write() as c:
            if c.execute("SELECT 1 FROM meta WHERE key='frozen'").fetchone():
                return None
            row = c.execute(
                "SELECT o.* FROM outbox o JOIN tasks t ON t.id=o.task AND t.rev=o.rev "
                "WHERE o.status='pending' ORDER BY o.seq LIMIT 1"
            ).fetchone()
            if not row:
                return None
            if not self._intact(c, row):
                c.execute("INSERT OR REPLACE INTO meta VALUES('frozen','integrity')")
                self._event(c, row["task"], "integrity-error")
                return None
            c.execute("UPDATE outbox SET status='inflight',attempts=attempts+1 WHERE op=?", (row["op"],))
            self._event(c, row["task"], "release-" + row["kind"])
            return Outgoing(row["op"], ref(row["task"]), row["rev"], row["parent"], row["body"], self.address)

    def delivery(self, op: str) -> str:
        with self.connection() as c:
            r = c.execute("SELECT status FROM outbox WHERE op=?", (op,)).fetchone()
            if not r:
                raise ValueError("unknown operation")
            return str(r[0])

    def ack(self, op: str, remote: str) -> None:
        if not remote:
            raise ValueError("missing remote receipt")
        with self.write() as c:
            if not c.execute(
                "UPDATE outbox SET status='sent',remote=? WHERE op=? AND status IN ('inflight','unknown')",
                (remote, op),
            ).rowcount:
                raise ValueError("operation is not pending acknowledgement")

    def failed(self, op: str, *, uncertain: bool = True) -> None:
        with self.write() as c:
            if uncertain:
                c.execute("UPDATE outbox SET status='unknown' WHERE op=? AND status='inflight'", (op,))
            else:
                c.execute(
                    "UPDATE outbox SET status=CASE WHEN rev!=(SELECT rev FROM tasks WHERE id=outbox.task) THEN 'void' "
                    "WHEN attempts<2 THEN 'pending' ELSE 'failed' END WHERE op=? AND status='inflight'",
                    (op,),
                )

    def _end_leases(self, c: sqlite3.Connection) -> None:
        # Keep the earlier of natural expiry and revocation, once per attempt.
        # Do not change task.updated: it also orders claims and the inbox.
        c.execute(
            "INSERT INTO events(at,task,rev,action,generation)"
            " SELECT min(lease,?),id,rev,'lease-ended',generation FROM tasks WHERE state='running' AND lease>0",
            (self.clock(),),
        )
        c.execute("UPDATE tasks SET lease=0 WHERE state='running' AND lease>0")

    def recover(self) -> None:
        """Called only under the service's exclusive lock on startup."""
        with self.write() as c:
            c.execute("UPDATE outbox SET status='unknown' WHERE status='inflight'")
            self._end_leases(c)

    def cursor(self) -> int:
        with self.connection() as c:
            row = c.execute("SELECT value FROM meta WHERE key='watermark'").fetchone()
            return int(row[0]) if row else 0

    def advance(self, seconds: int) -> None:
        with self.write() as c:
            c.execute(
                "INSERT INTO meta VALUES('watermark',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value "
                "WHERE CAST(meta.value AS INTEGER) < CAST(excluded.value AS INTEGER)",
                (str(seconds),),
            )

    def freeze(self) -> None:
        with self.write() as c:
            c.execute("INSERT OR REPLACE INTO meta VALUES('frozen','yes')")
            self._end_leases(c)

    def frozen(self) -> bool:
        with self.connection() as c:
            return c.execute("SELECT 1 FROM meta WHERE key='frozen'").fetchone() is not None

    def backup(self, destination: Path) -> None:
        """Build a consistent, non-sending recovery copy. Never replace a file."""
        if (
            destination.parent.is_symlink()
            or destination.parent.stat().st_mode & 0o077
            or destination.parent.stat().st_uid != os.geteuid()
        ):
            raise PermissionError("backup directory must be private")
        os.close(os.open(destination, os.O_EXCL | os.O_CREAT | os.O_WRONLY, 0o600))
        backup = sqlite3.connect(destination)
        try:
            with self.connection() as c, backup:
                c.backup(backup)
                backup.execute("INSERT OR REPLACE INTO meta VALUES('frozen','yes')")
                backup.execute("UPDATE outbox SET status='unknown' WHERE status IN ('pending','inflight')")
                backup.execute("UPDATE tasks SET state='paused',lease=0 WHERE state IN ('running','queued')")
                if backup.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    raise ValueError("invalid backup")
        finally:
            backup.close()

    def reject(self, mid: str) -> bool:
        with self.write() as c:
            return bool(c.execute("INSERT OR IGNORE INTO rejected VALUES(?,?)", (mid, self.clock())).rowcount)

    def startup(self, profile: str) -> None:
        with self.write() as c:
            c.execute("INSERT OR IGNORE INTO meta VALUES('policy',?)", (profile,))
            old = c.execute("SELECT value FROM meta WHERE key='policy'").fetchone()[0]
            changed = c.execute(
                "SELECT 1 FROM tasks t JOIN outbox o ON t.id=o.task AND t.rev=o.rev "
                "WHERE o.status='pending' AND t.profile<>'' AND t.profile<>?",
                (profile,),
            ).fetchone()
            if old != profile or changed:
                c.execute("INSERT OR REPLACE INTO meta VALUES('frozen','policy')")
            c.execute("UPDATE outbox SET status='unknown' WHERE status='inflight'")
            self._end_leases(c)

    def reconcile(self, echoes: list[list[str]]) -> int:
        matched = 0
        with self.write() as c:
            for parent, body, remote in echoes:
                if not remote or c.execute("SELECT 1 FROM outbox WHERE remote=?", (remote,)).fetchone():
                    continue
                rows = c.execute(
                    "SELECT op FROM outbox WHERE status='unknown' AND parent=? AND body=?", (parent, body)
                ).fetchall()
                if len(rows) == 1:
                    matched += c.execute(
                        "UPDATE outbox SET status='sent',remote=? WHERE op=?", (remote, rows[0][0])
                    ).rowcount
        return matched

    def prune(self) -> None:
        """Remove completed input after 24h, results and diagnostics after 30d.

        Keep the inbox key and a minimal tombstone so replay cannot regenerate a
        deleted result. Open tasks are never purged by this operation.
        """
        now = self.clock()
        cutoff = now - 30 * 86400
        with self.write() as c:
            c.execute(
                "UPDATE tasks SET source='',instruction='' WHERE updated<? AND source<>'' AND state IN "
                "('complete','partial','cancelled','failed')",
                (now - 86400,),
            )
            expired = c.execute(
                "UPDATE tasks SET result=NULL,digest=NULL,state='expired',reason='',parent='',profile='' "
                "WHERE updated<? AND state IN ('complete','partial','cancelled','failed') RETURNING id",
                (cutoff,),
            ).fetchall()
            for (tid,) in expired:
                c.execute("DELETE FROM seals WHERE op IN (SELECT op FROM outbox WHERE task=?)", (tid,))
                for table in ("outbox", "events", "runs", "feedback", "minutes"):
                    c.execute(f"DELETE FROM {table} WHERE task=?", (tid,))
            c.execute("DELETE FROM rejected WHERE at<?", (cutoff,))
            c.execute("DELETE FROM charges WHERE at<?", (cutoff,))
            c.execute("DELETE FROM metering WHERE at<?", (cutoff,))
            c.execute("DELETE FROM events WHERE at<?", (cutoff,))

    def waiting_inputs(self) -> list[tuple[str, str]]:
        """Only authenticated, runnable input. Never include fetched text or artifacts."""
        if self.address.app != "private-page":
            raise PermissionError("different channel")
        with self.connection() as c:
            return [
                (r[0], r[1])
                for r in c.execute(
                    "SELECT source,instruction FROM tasks WHERE "
                    "(state='queued' OR (state='running' AND lease<=?)) "
                    "AND NOT EXISTS (SELECT 1 FROM meta WHERE key='frozen') ORDER BY updated,id LIMIT 16",
                    (self.clock(),),
                )
            ]

    def page(self, task: str = "", revision: int = 0, *, describe: Describe | None = None) -> dict[str, object]:
        """Expose only the current version after verifying its stored content."""
        if self.address.app != "private-page":
            raise PermissionError("different channel")
        with self.connection() as c:
            c.execute("BEGIN")
            if c.execute("SELECT 1 FROM meta WHERE key='frozen'").fetchone():
                raise PermissionError("intake is disabled")
            if task and revision:
                t = self._row(c, number(task))
                if t["rev"] != revision or not t["result"] or t["state"] not in ("complete", "partial"):
                    raise ValueError("no current report")
                if hashlib.sha256(t["result"].encode()).hexdigest() != t["digest"]:
                    raise PermissionError("report integrity")
                return {"task": task, "rev": revision, "digest": t["digest"], "body": t["result"]}
            items = []
            rows = (
                [self._row(c, number(task))]
                if task
                else c.execute("SELECT * FROM tasks ORDER BY updated DESC,id DESC LIMIT 30").fetchall()
            )
            for row in rows:
                tid = row["id"]
                notices = {}
                for note in c.execute(
                    "SELECT * FROM outbox WHERE task=? AND rev=? AND status='available' "
                    "AND kind IN ('result','precheck') ORDER BY seq",
                    (tid, row["rev"]),
                ):
                    if not self._intact(c, note):
                        raise PermissionError("report integrity")
                    notices[note["kind"]] = note["body"].partition("　")[2]
                if describe and row["state"] in _BUSY and "precheck" not in notices:
                    notices["precheck"] = describe(row["source"], row["instruction"])
                rating = c.execute("SELECT rating,rev FROM feedback WHERE task=?", (tid,)).fetchone()
                edits = owner_edits(row["instruction"])
                request = next((s for s in reversed(edits) if s), "").removeprefix("改为 ")
                items.append(
                    {
                        "task": ref(tid),
                        "rev": row["rev"],
                        "state": row["state"],
                        "label": _DISPLAY[row["state"]],
                        "title": row["source"].split("\n")[0][:120],
                        "request": request if len(request) <= 220 else request[:219] + "…",
                        "created": int(row["created"]),
                        "updated": int(row["updated"]),
                        "rating": rating[0] if rating else "",
                        "rating_rev": rating[1] if rating else None,
                        "reason": row["reason"],
                        **notices,
                    }
                )
            return {"tasks": items}
