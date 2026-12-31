"""Pull-only alternative for a private tailnet. No tokens or proxy headers.

The public launcher must never start this alongside the chat transport. Only
the authenticated browser can request the current local view or full result.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict, dataclass, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from autopilot.coordinator.bridge import Controller
from autopilot.coordinator.commands import command, number
from autopilot.coordinator.isolation import Json, LaunchDenied
from autopilot.coordinator.runtime import exclusive, heartbeat
from autopilot.coordinator.store import Address, Envelope, Store

type Request = socket.socket | tuple[bytes, socket.socket]
_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_CONTROL = {"pause": "暂停", "resume": "继续", "cancel": "取消"}
_RATINGS = ("直接可用", "修改后用", "重做完成", "未完成")


@dataclass(frozen=True)
class Access:
    owner: int
    server: str
    devices: tuple[str, ...]
    allowed: tuple[str, ...]
    public: bool = False

    def __post_init__(self) -> None:
        if (
            type(self.owner) is not int
            or self.owner <= 0
            or not self.server
            or not self.devices
            or len(self.devices) > 32
            or len(set(self.devices)) != len(self.devices)
            or not all(isinstance(t, str) and 1 <= len(t) <= 23000 for t in self.allowed)
            or len(self.allowed) > 1000
            or sum(len(t) for t in self.allowed) > 750000
            or self.server in self.devices
            or type(self.public) is not bool
            or (not self.public and not self.allowed)
            or not all(isinstance(x, str) and x.strip() for x in (self.server, *self.devices, *self.allowed))
        ):
            raise ValueError("incomplete private network identity")

    def address(self) -> Address:
        scope = json.dumps([sorted(self.devices), self.public, sorted(self.allowed)]).encode()
        return Address("tailnet-" + hashlib.sha256(scope).hexdigest(), "private-page", str(self.owner), self.server)

    @classmethod
    def load(cls, path: Path) -> Access:
        if path.is_symlink() or path.stat().st_mode & 0o077 or path.stat().st_uid != os.geteuid():
            raise PermissionError("owner-only configuration required")
        data = json.loads(path.read_text())
        if not isinstance(data["devices"], list) or not isinstance(data["allowed"], list):
            raise ValueError("invalid device list")
        return cls(**(data | {"devices": tuple(data["devices"]), "allowed": tuple(data["allowed"])}))


def _vpn(*args: str) -> Json:
    try:
        r = subprocess.run(
            ["/usr/bin/tailscale", *args],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=3,
            env={"PATH": "/usr/bin:/bin"},
        )
        if r.returncode or len(r.stdout) > 5_000_000:
            raise LaunchDenied("private identity unavailable")
        data = json.loads(r.stdout)
        if not isinstance(data, dict):
            raise LaunchDenied("invalid identity")
        return data
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raise LaunchDenied("could not verify peer") from None


def identity(access: Access, status: Json) -> str:
    try:
        host = status["Self"]
        if (
            status["BackendState"] == "Running"
            and host["Online"] is True
            and host["UserID"] == access.owner
            and host["ID"] == access.server
            and not host.get("Tags")
        ):
            for ip in host["TailscaleIPs"]:
                if isinstance(ip, str) and ipaddress.ip_address(ip) in _NETWORK:
                    return ip
    except (TypeError, KeyError, ValueError, AttributeError):
        pass
    raise LaunchDenied("unverified private interface")


def trusted_peer(access: Access, ip: str, info: Json) -> bool:
    try:
        node = info["Node"]
        return (
            ipaddress.ip_address(ip) in _NETWORK
            and info["UserProfile"]["ID"] == access.owner == node["User"]
            and node["StableID"] in access.devices
            and not node.get("Tags")
            and node.get("Online") is True
            and ip + "/32" in node["Addresses"]
        )
    except (TypeError, KeyError, ValueError, AttributeError):
        return False


def accept_web(db: Store, payload: Json, approved: tuple[str, ...], public: bool) -> Json:
    """Translate typed controls into the same versioned admission transaction."""
    key, action = payload.get("id"), payload.get("action")
    if (
        db.address.app != "private-page"
        or not isinstance(key, str)
        or not re.fullmatch("[0-9a-f]{32}", key)
        or not isinstance(action, str)
    ):
        raise ValueError("invalid client request")
    permitted = {"id", "action"}
    expected = None
    text = payload.get("text", "")
    if action != "submit":
        permitted.update(("task", "rev"))
        task, rev = payload.get("task"), payload.get("rev")
        if not isinstance(task, str) or type(rev) is not int or rev < 1:
            raise ValueError("need a task and revision")
        number(task)
        expected = task, rev
    if action in ("submit", "revise", "append"):
        permitted.add("text")
        if not isinstance(text, str) or not text.strip() or len(text) > 23000:
            raise ValueError("invalid scope")
        if not public and text not in approved:
            raise PermissionError("only approved public samples")
        if action == "submit":
            body = "新建 " + text
        else:
            if command(text, False)[2] or re.search(r"\b[Ss]-\d{6,}\b", text):
                raise ValueError("use the task control")
            body = payload["task"] + (" 补充 " if action == "append" else " 改为 ") + text
    elif action in _CONTROL:
        body = payload["task"] + " " + _CONTROL[action]
    elif action == "rate" and text in _RATINGS:
        permitted.add("text")
        body = payload["task"] + " " + text
    else:
        raise ValueError("invalid action")
    if set(payload) != permitted:
        raise ValueError("unexpected fields")
    return asdict(db.accept(Envelope(db.address, key, int(db.clock() * 1000), body), expected=expected))


class Desk:
    def __init__(self, controller: Controller, access: Access):
        if access.address() != controller.address or access.allowed != controller.policy.gateway.approved:
            raise LaunchDenied("binding mismatch")
        self.controller = controller
        self.access = access
        self.changed = threading.Event()
        self.lock = threading.Lock()
        self.live = threading.Event()

    @staticmethod
    def _checked(value: Json) -> Json:
        if value.get("error") == "forbidden":
            raise PermissionError("not allowed")
        if "error" in value:
            raise ValueError("reload the current version")
        return value

    def submit(self, request: Json) -> Json:
        with self.lock:
            result = self._checked(self.controller.call("web-submit", payload=request, public=self.access.public))
            if not result["duplicate"]:
                if (
                    request["action"] in ("pause", "revise", "append", "cancel")
                    and not self.controller.call("stats")["running"]
                ):
                    self.live.clear()
                self.changed.set()
            return result

    def worker(self) -> Controller:
        if not self.access.public:
            return self.controller
        urls = tuple(self.controller.call("queue-urls")["urls"])
        policy = self.controller.policy
        return replace(self.controller, policy=replace(policy, gateway=replace(policy.gateway, approved=urls)))

    def snapshot(self, task: str = "") -> Json:
        return self._checked(self.controller.call("page", task=task))

    def full(self, task: str, revision: int) -> Json:
        if revision < 1:
            raise ValueError("revision required")
        return self._checked(self.controller.call("page", task=task, rev=revision))


class PhoneServer(ThreadingHTTPServer):
    daemon_threads = False
    # Rebind after our previous server closed an HTTP connection (TIME_WAIT).
    # Never join a live listener. The owner and state locks remain mandatory.
    allow_reuse_address = True
    allow_reuse_port = False
    request_queue_size = 8

    def __init__(self, addr: tuple[str, int], desk: Desk, guard: Callable[[str], bool]):
        self.capacity = threading.BoundedSemaphore(8)
        self.desk = desk
        self.guard = guard
        self.index = Path(__file__).with_name("phone.html").read_bytes()
        script = self.index.split(b"<script>", 1)[1].split(b"</script>", 1)[0]
        self.script = base64.b64encode(hashlib.sha256(script).digest()).decode()
        super().__init__(addr, PhoneHandler, bind_and_activate=False)
        try:
            ip = ipaddress.ip_address(addr[0])
            if ip in _NETWORK:
                self.socket.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_BINDTODEVICE", 25), b"tailscale0\0")
            elif not ip.is_loopback:
                raise LaunchDenied("only a verified private interface")
            self.server_bind()
            self.server_activate()
        except BaseException:
            self.server_close()
            raise
        self.authority = f"{addr[0]}:{self.server_port}"
        self.origin = "http://" + self.authority

    def process_request(self, request: Request, client_address: Any) -> None:
        if not self.capacity.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.capacity.release()
            raise

    def process_request_thread(self, request: Request, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.capacity.release()

    def handle_error(self, request: Request, client_address: Any) -> None:
        # Default socketserver tracebacks include the peer's private address.
        # An interrupted response is uncertain and retried using the request ID.
        pass


class PhoneHandler(BaseHTTPRequestHandler):
    server: PhoneServer
    timeout = 5
    server_version = "Steward"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def answer(self, status: int, data: Json | bytes) -> None:
        html = isinstance(data, bytes)
        encoded = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", ("text/html" if html else "application/json") + "; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; "
            f"script-src 'sha256-{self.server.script}'; connect-src 'self'; base-uri 'none'; "
            "form-action 'none'; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(encoded)

    def _allowed(self, write: bool) -> bool:
        headers = self.headers
        return (
            headers.get_all("Host") == [self.server.authority]
            and not any(h in headers for h in ("X-Forwarded-For", "Forwarded", "Transfer-Encoding", "X-Forwarded-Host"))
            and self.server.guard(self.client_address[0])
            and (not self.path.startswith("/api/") or headers.get_all("X-Steward") == ["1"])
            and (
                not write
                or (
                    headers.get_all("Origin") == [self.server.origin]
                    and headers.get_content_type() == "application/json"
                )
            )
        )

    def _handle(self, write: bool) -> None:
        try:
            if not self._allowed(write):
                raise PermissionError
            if not write and self.path == "/":
                self.answer(200, self.server.index)
                return
            if self.path == "/api/tasks":
                if not write:
                    self.answer(200, self.server.desk.snapshot())
                    return
                sizes = self.headers.get_all("Content-Length") or []
                if len(sizes) != 1 or not 0 < int(sizes[0]) <= 110000:
                    raise ValueError
                payload = json.loads(self.rfile.read(int(sizes[0])).decode("utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError
                # The body may have been delayed until the window closed.
                if not self.server.guard(self.client_address[0]):
                    raise PermissionError
                self.answer(200, self.server.desk.submit(payload))
                return
            if not write and (match := re.fullmatch(r"/api/tasks/(S-\d{6,12})/(\d{1,10})", self.path)):
                self.answer(200, self.server.desk.full(match[1], int(match[2])))
                return
            if not write and (single := re.fullmatch(r"/api/tasks/(S-\d{6,12})", self.path)):
                self.answer(200, self.server.desk.snapshot(single[1]))
                return
            self.answer(404, {})
        except PermissionError:
            self.answer(403, {"error": "access"})
        except (ValueError, TypeError, KeyError, RecursionError):
            self.answer(409, {"error": "refresh"})
        except (LaunchDenied, OSError, subprocess.SubprocessError):
            self.answer(503, {"error": "offline"})

    def do_GET(self) -> None:
        self._handle(False)

    def do_POST(self) -> None:
        self._handle(True)


def run_private(controller: Controller, access: Access, seconds: int, port: int, stop: threading.Event) -> None:
    """Serve a bounded foreground window. One worker, no proactive sends."""
    if not 1 <= seconds <= 172800 or not 1024 <= port <= 65535:
        raise ValueError("use a bounded private window and unprivileged port")
    desk = Desk(controller, access)
    deadline = time.monotonic() + seconds

    def allowed(ip: str) -> bool:
        if stop.is_set() or time.monotonic() >= deadline or ipaddress.ip_address(ip) not in _NETWORK:
            return False
        if identity(access, _vpn("status", "--json")) != host:
            return False
        valid = trusted_peer(access, ip, _vpn("whois", "--json", ip))
        return valid and not stop.is_set() and time.monotonic() < deadline

    with exclusive(controller.home), ThreadPoolExecutor(max_workers=1) as pool:
        if controller.call("start")["frozen"]:
            raise LaunchDenied("frozen state")
        host = identity(access, _vpn("status", "--json"))
        server = PhoneServer((host, port), desk, allowed)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()
        worker: Future[Json] | None = None
        next_health = 0.0
        desk.changed.set()
        try:
            while not stop.is_set() and time.monotonic() < deadline:
                if not thread.is_alive():
                    raise LaunchDenied("private endpoint unavailable")
                now = time.monotonic()
                if now >= next_health or desk.changed.is_set():
                    desk.changed.clear()
                    if worker and worker.done():
                        worker.result()
                        worker = None
                    if now >= next_health:
                        if identity(access, _vpn("status", "--json")) != host:
                            raise LaunchDenied("interface changed")
                        next_health = now + 45
                    with desk.lock:
                        stats = controller.call("stats")
                        if stats["frozen"]:
                            raise LaunchDenied("intake disabled")
                        if stats["waiting"] and worker is None and not stop.is_set() and time.monotonic() < deadline:
                            desk.live.set()
                            worker = pool.submit(desk.worker().call, "work", active=desk.live.is_set)
                            worker.add_done_callback(lambda _: desk.changed.set())
                    heartbeat(controller.home, stats | {"transport": "ok"})
                desk.changed.wait(min(0.5, max(0, deadline - time.monotonic())))
        finally:
            stop.set()
            desk.live.clear()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
            heartbeat(controller.home, {"transport": "stopped"})
            if worker:
                worker.result()
