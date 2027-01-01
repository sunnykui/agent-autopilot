"""Owner-only receive loop. Outbound sends and the sole model slot are independent."""

from __future__ import annotations

import fcntl
import json
import os
import tempfile
import threading
import time
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict, replace
from pathlib import Path
from types import TracebackType
from typing import Self

from autopilot.coordinator.bridge import Controller
from autopilot.coordinator.isolation import Json, LaunchDenied
from autopilot.coordinator.lark import Channel, TransportError
from autopilot.coordinator.store import Outgoing


@contextmanager
def exclusive(path: Path) -> Iterator[None]:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or path.stat().st_mode & 0o077 or path.stat().st_uid != os.geteuid():
        raise PermissionError("state must be private")
    fd = os.open(path / "runtime.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def heartbeat(home: Path, stats: Json) -> None:
    data = {"at": int(time.time()), **stats}
    with tempfile.NamedTemporaryFile(mode="w", dir=home, delete=False) as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, home / "health.json")


class Runtime:
    def __init__(self, core: Controller, channel: Channel):
        self.core, self.channel = core, channel
        self.cursor = 0
        self.running = threading.Event()
        self.pool = ThreadPoolExecutor(max_workers=2)
        self.worker: Future[Json] | None = None
        self.sender: Future[None] | None = None
        self.lock = exclusive(core.home)
        self.online = False

    def __enter__(self) -> Self:
        self.lock.__enter__()
        try:
            if (
                self.channel.binding.address != self.core.address
                or self.channel.binding.allowed != self.core.policy.gateway.approved
            ):
                raise LaunchDenied("binding mismatch")
            info = self.core.call("start")
            if info["frozen"]:
                raise LaunchDenied("frozen state")
            self.channel.verify()
            self.cursor = info["cursor"]
            return self
        except BaseException:
            self.lock.__exit__(None, None, None)
            self.pool.shutdown()
            raise

    def __exit__(self, kind: type[BaseException] | None, err: BaseException | None, tb: TracebackType | None) -> None:
        self.running.clear()
        try:
            self.pool.shutdown(wait=True, cancel_futures=False)
            self.flush()
        finally:
            self.lock.__exit__(kind, err, tb)

    def flush(self) -> None:
        if self.sender is not None:
            self.sender.result()
            self.sender = None
        if self.worker is not None:
            self.worker.result()
            self.worker = None

    def _send(self, out: Outgoing) -> None:
        try:
            remote = self.channel.reply(out)
        except (TransportError, PermissionError, ValueError):
            self.core.call("lost", key=out.op)
            return
        self.core.call("ack", key=out.op, remote=remote)

    def cycle(self) -> Json:
        for task in (self.sender, self.worker):
            if task and task.done():
                task.result()
        # After restart rehydrate approved parents and check unknown receipts.
        # On disconnect do not advance past an incomplete page or send blindly.
        events = self.channel.poll(max(0, self.cursor - 60) if self.online else 0)
        arrived = int(time.time() * 1000)
        if self.channel.binding.public:
            gateway = self.core.policy.gateway
            texts = tuple(dict.fromkeys((*gateway.approved, *(e.text for e in events))))
            if len(texts) > 1000 or sum(len(s) for s in texts) > 750000:
                raise LaunchDenied("review the bound inbox window")
            self.core = replace(self.core, policy=replace(self.core.policy, gateway=replace(gateway, approved=texts)))
        echoes = [[parent, body, mid] for (parent, body), mid in self.channel.echoes.items()]
        response = self.core.call("intake", events=[asdict(e) for e in events], echoes=echoes)
        committed = int(time.time() * 1000)
        self.cursor = response["cursor"]
        self.online = True
        stats = self.core.call("stats")
        if stats["frozen"]:
            raise LaunchDenied("intake disabled")
        if not stats["running"] and response["saved"]:
            self.running.clear()
        if stats["pending"] and (not self.sender or self.sender.done()):
            raw = self.core.call("next")["send"]
            if raw:
                self.sender = self.pool.submit(self._send, self.core.outgoing(raw))
        if stats["waiting"] and (not self.worker or self.worker.done()):
            self.running = threading.Event()
            self.running.set()
            self.worker = self.pool.submit(self.core.call, "work", active=self.running.is_set)
        heartbeat(self.core.home, stats | {"transport": "ok"})
        return response | {"arrived_ms": arrived, "saved_ms": committed, "stats": stats}

    def serve(self, seconds: int, stop: threading.Event) -> None:
        if not 1 <= seconds <= 172800:
            raise ValueError("use a bounded service window")
        deadline = time.monotonic() + seconds
        failures = 0
        while not stop.is_set() and time.monotonic() < deadline:
            start = time.monotonic()
            try:
                status = self.cycle()
                if status["saved"] or status["matched"]:
                    print(json.dumps(status), flush=True)
                failures = 0
            except TransportError:
                failures += 1
                self.online = False
                self.running.clear()
                heartbeat(self.core.home, self.core.call("stats") | {"transport": "unknown"})
                if failures >= 2:
                    raise
            delay = 2.0 if failures else max(0.0, 1.2 - (time.monotonic() - start))
            stop.wait(max(0, min(deadline - time.monotonic(), delay)))
