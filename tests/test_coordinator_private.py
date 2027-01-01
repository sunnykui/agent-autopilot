"""One private-network identity, no proxy headers, no unauthenticated routes."""

from __future__ import annotations

import errno
import json
import socket
import threading
from dataclasses import replace
from http.client import HTTPConnection
from typing import Any
from unittest.mock import Mock, patch

from autopilot.coordinator.bridge import Controller, handle
from autopilot.coordinator.isolation import Gateway, LaunchDenied
from autopilot.coordinator.private import Access, Desk, PhoneServer, identity, trusted_peer
from autopilot.coordinator.service import RunPolicy
from autopilot.coordinator.store import Store
from tests.test_coordinator_sources import X
from tests.test_coordinator_store import StoreCase

CLIENT = "100.92.10.10"
HOST = "100.92.10.11"
PEER: dict[str, Any] = {
    "Node": {"StableID": "node-1", "User": 73, "Addresses": [CLIENT + "/32"], "Tags": [], "Online": True},
    "UserProfile": {"ID": 73},
}
ACCESS = Access(73, "node-server", ("node-1", "node-2"), (X, "只回三条风险"), False)
KEY = "ab" * 16


class PrivatePage(StoreCase):
    def setUp(self) -> None:
        super().setUp()
        self.db = Store(self.home / "owner", ACCESS.address())
        self.policy = RunPolicy(Gateway(ACCESS.allowed, (), ("x.com",), True), None)
        self.control = Controller(self.db.path.parent, self.db.address, self.policy)
        self.desk = Desk(self.control, ACCESS)
        self.patch = patch.object(Controller, "call", side_effect=self.call)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def call(self, op: str, **kwargs: Any) -> dict[str, Any]:
        return handle(self.db, self.policy, {"op": op, **kwargs}, Mock())

    def send(self, key: str = KEY, action: str = "submit", **fields: Any) -> dict[str, Any]:
        return self.desk.submit({"id": key, "action": action, **fields})

    def test_tailnet_requires_owner_device_and_bound_address(self) -> None:
        self.assertTrue(trusted_peer(ACCESS, CLIENT, PEER))
        for k, v in (
            ("User", 82),
            ("StableID", "other"),
            ("Tags", ["tag:other"]),
            ("Online", False),
            ("Addresses", ["10.0.0.1/32"]),
        ):
            self.assertFalse(trusted_peer(ACCESS, CLIENT, PEER | {"Node": PEER["Node"] | {k: v}}))
        self.assertFalse(trusted_peer(ACCESS, CLIENT, PEER | {"UserProfile": {"ID": 5}}))
        self.assertFalse(trusted_peer(ACCESS, "127.0.0.1", PEER))
        info: dict[str, Any] = {
            "BackendState": "Running",
            "Self": {"UserID": 73, "ID": "node-server", "Online": True, "TailscaleIPs": [HOST], "Tags": []},
        }
        self.assertEqual(identity(ACCESS, info), HOST)
        for k, v in (
            ("ID", "other"),
            ("UserID", 100),
            ("Tags", ["tag:host"]),
            ("TailscaleIPs", ["0.0.0.0"]),
            ("TailscaleIPs", ["8.8.8.8"]),
            ("Online", False),
        ):
            with self.assertRaises(LaunchDenied):
                identity(ACCESS, info | {"Self": info["Self"] | {k: v}})

    def test_duplicate_submit_delivery_and_exact_fulltext_no_rerun(self) -> None:
        t = self.send(text=X)
        self.assertEqual(t["task"], "S-000001")
        self.assertFalse(t["duplicate"])
        self.assertTrue(self.send(text=X)["duplicate"])
        with self.assertRaises(ValueError):
            self.send(text="只回三条风险")
        w = self.db.claim()
        if not w:
            self.fail()
        self.db.finish(w, "<script>unsafe()</script> example", summary="short")
        page = self.desk.snapshot()
        self.assertEqual(len(page["tasks"]), 1)
        self.assertIn("short", str(page))
        self.assertNotIn("unsafe()", str(page))
        value = self.desk.full(t["task"], 1)
        self.assertIn("unsafe()", value["body"])
        self.assertEqual(value["digest"], self.db.get(t["task"]).digest)
        self.assertIsNone(self.db.claim())
        self.assertFalse(self.db.release())
        with self.assertRaises(ValueError):
            self.desk.full(t["task"], 2)

    def test_only_preapproved_text_current_revision_and_no_cross_domain_commands(self) -> None:
        with self.assertRaises(PermissionError):
            self.send(text="unapproved private material")
        t = self.send(text=X)
        task = t["task"]
        self.send("cd" * 16, "revise", task=task, rev=1, text="只回三条风险")
        self.assertEqual(self.db.get(task).rev, 2)
        with self.assertRaises(ValueError):
            self.send("ef" * 16, "cancel", task=task, rev=1)
        with self.assertRaises(ValueError):
            self.send("ee" * 16, "write", task=task, rev=2)
        with self.assertRaises(ValueError):
            self.send("ba" * 16, "pause", task=task, rev=2, recipient="other")
        self.send("fa" * 16, "pause", task=task, rev=2)
        self.assertEqual(self.db.get(task).state, "paused")
        self.send("fb" * 16, "resume", task=task, rev=3)
        self.send("fc" * 16, "cancel", task=task, rev=4)
        self.assertIsNone(self.db.claim())

    def test_web_submit_cannot_smuggle_another_command(self) -> None:

        access = replace(ACCESS, public=True)
        self.db = Store(self.home / "public", access.address())
        d = self.desk = Desk(Controller(self.db.path.parent, self.db.address, self.policy), access)
        self.send(text=X)
        d.submit({"id": "ff" * 16, "action": "submit", "text": "取消 S-000001"})
        self.assertEqual(self.db.get("S-000001").state, "queued")
        self.assertEqual(len(self.db.recent()), 2)
        with self.assertRaises(ValueError):
            d.submit({"id": "ac" * 16, "action": "revise", "task": "S-000001", "rev": 1, "text": "暂停 S-000002"})

    def test_frozen_page_never_releases_pending_results_or_creates_jobs(self) -> None:
        self.send(text=X)
        self.db.freeze()
        with self.assertRaises(PermissionError):
            self.desk.snapshot()
        with self.assertRaises(PermissionError):
            self.send("cf" * 16, text=X)

    def test_restart_same_private_endpoint_after_server_initiated_close(self) -> None:
        guard = Mock(return_value=True)
        with PhoneServer(("127.0.0.1", 0), self.desk, guard) as first:
            endpoint = ("127.0.0.1", first.server_port)
            # Close from the server side first, as for an HTTP/1.0 response.
            with socket.create_connection(endpoint, timeout=3) as client:
                accepted, _ = first.socket.accept()
                with accepted:
                    accepted.shutdown(socket.SHUT_WR)
                    self.assertEqual(client.recv(1), b"")
                    client.shutdown(socket.SHUT_WR)
                    accepted.settimeout(3)
                    self.assertEqual(accepted.recv(1), b"")
        with PhoneServer(endpoint, self.desk, guard) as restarted:
            self.assertEqual(restarted.server_port, endpoint[1])

    def test_active_private_listener_cannot_be_shared(self) -> None:
        guard = Mock(return_value=False)
        with PhoneServer(("127.0.0.1", 0), self.desk, guard) as first:
            endpoint = ("127.0.0.1", first.server_port)
            with self.assertRaises(OSError) as conflict, PhoneServer(endpoint, self.desk, guard):
                self.fail("a second listener was admitted")
            self.assertEqual(conflict.exception.errno, errno.EADDRINUSE)
            if hasattr(socket, "SO_REUSEPORT"):
                self.assertFalse(first.socket.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT))

    def test_origin_host_json_and_peer_guards_on_real_socket(self) -> None:
        guard = Mock(return_value=False)
        http = PhoneServer(("127.0.0.1", 0), self.desk, guard)
        thread = threading.Thread(target=http.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(http.server_close)
        self.addCleanup(http.shutdown)
        port = http.server_port
        origin = "http://127.0.0.1:" + str(port)
        headers = {"Content-Type": "application/json", "Origin": origin, "X-Steward": "1"}

        def get(path: str = "/", method: str = "GET", custom: dict[str, str] | None = None) -> tuple[int, str]:
            conn = HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                content = json.dumps({"id": KEY, "action": "submit", "text": X}) if method == "POST" else None
                conn.request(method, path, content, headers=custom or {})
                r = conn.getresponse()
                self.assertIn("no-store", r.getheader("Cache-Control") or "")
                return r.status, r.read().decode()
            finally:
                conn.close()

        self.assertEqual(get(custom={"Tailscale-User-Login": "owner", "X-Forwarded-For": CLIENT})[0], 403)
        guard.return_value = True
        self.assertEqual(get()[0], 200)
        self.assertEqual(get("/api/tasks")[0], 403)
        self.assertEqual(get("/api/tasks", "POST", headers | {"Origin": "https://attacker.invalid"})[0], 403)
        self.assertEqual(get("/api/tasks", "POST", headers | {"Content-Type": "text/plain"})[0], 403)
        self.assertEqual(get("/api/tasks", "POST", headers | {"Host": "other.example.org"})[0], 403)
        self.assertEqual(get("/api/tasks", "POST", headers | {"X-Forwarded-For": CLIENT})[0], 403)
        self.assertFalse(self.db.recent())
        self.assertEqual(get("/api/tasks", "POST", headers)[0], 200)
        self.assertIn("S-000001", get("/api/tasks", custom={"X-Steward": "1"})[1])
        self.assertEqual(get("/api/tasks", "POST", headers)[0], 200)
        self.assertEqual(len(self.db.recent()), 1)
        self.assertEqual(get("/../inbox.db")[0], 404)

    def test_id_lookup_revision_at_same_time_and_device_change(self) -> None:
        self.db.clock = lambda: 55.0
        t = self.send(text=X)
        task = t["task"]
        self.send("01" * 16, "revise", task=task, rev=1, text="只回三条风险")
        self.assertEqual(self.db.get(task).rev, 2)
        self.assertEqual(self.desk.snapshot(task)["tasks"][0]["rev"], 2)
        with self.assertRaises(ValueError):
            self.desk.full(task, 0)
        with self.assertRaises(ValueError):
            self.desk.snapshot("S-000007")
        self.assertNotEqual(ACCESS.address(), replace(ACCESS, devices=("node-2",)).address())
        self.assertNotEqual(ACCESS.address(), replace(ACCESS, public=True).address())

    def test_page_separates_the_effective_request_from_material_and_feedback(self) -> None:
        self.db.clock = lambda: 100.0
        task = self.send(text=X)["task"]
        original = self.desk.snapshot()["tasks"][0]
        self.assertEqual(original["title"], X)
        self.assertEqual(original["request"], "")
        job = self.db.claim()
        assert job
        self.db.finish(job, "private detail", summary="brief")
        self.send("01" * 16, "rate", task=task, rev=1, text="修改后用")
        self.db.clock = lambda: 700.0
        self.send("02" * 16, "revise", task=task, rev=1, text="只回三条风险")
        self.send("03" * 16, "append", task=task, rev=2, text=X)
        entry = self.desk.snapshot(task)["tasks"][0]
        self.assertEqual(entry["title"], X)
        self.assertEqual(entry["request"], "只回三条风险")
        self.assertEqual(entry["rev"], 3)
        self.assertEqual((entry["created"], entry["updated"]), (100, 700))
        self.assertEqual((entry["rating"], entry["rating_rev"]), ("修改后用", 1))
        self.assertNotIn("result", entry)
        self.assertNotIn("private detail", str(entry))
        self.assertNotIn("instruction", entry)
        self.assertNotIn("source", entry)

    def test_page_never_promotes_pasted_lines_or_retains_pruned_input(self) -> None:
        access = replace(ACCESS, public=True)
        self.db = Store(self.home / "preview", access.address())
        self.desk = Desk(Controller(self.db.path.parent, self.db.address, self.policy), access)
        task = self.send(text="原始标题\n未公开的第二行")["task"]
        self.send("02" * 16, "revise", task=task, rev=1, text="甲" * 240 + "\n别把第二行当作新要求")
        self.send("03" * 16, "append", task=task, rev=2, text="原文片段\n其他材料")
        self.send("04" * 16, "cancel", task=task, rev=3)
        item = self.desk.snapshot()["tasks"][0]
        self.assertEqual(item["title"], "原始标题")
        self.assertTrue(item["request"].endswith("…"))
        self.assertLessEqual(len(item["request"]), 220)
        self.assertNotIn("第二行", str(item))
        self.assertNotIn("原文片段", str(item))
        self.db.clock = lambda: item["updated"] + 86402.0
        self.db.prune()
        cleaned = self.desk.snapshot(task)["tasks"][0]
        self.assertEqual((cleaned["title"], cleaned["request"]), ("", ""))

    def test_recent_window_orders_by_activity_and_exact_lookup_can_reach_older_tasks(self) -> None:
        now = 250.0
        self.db.clock = lambda: now
        tasks = [self.send(f"{n:032x}", text=X)["task"] for n in range(32)]
        self.assertEqual([t["task"] for t in self.desk.snapshot()["tasks"]], tasks[:1:-1])
        self.assertEqual(self.desk.snapshot(tasks[0])["tasks"][0]["task"], tasks[0])
        now += 5
        self.send("fe" * 16, "revise", task=tasks[0], rev=1, text="只回三条风险")
        recent = self.desk.snapshot()["tasks"]
        self.assertEqual(len(recent), 30)
        self.assertEqual((recent[0]["task"], recent[0]["rev"], recent[0]["updated"]), (tasks[0], 2, 255))
        self.assertNotIn(tasks[1], [t["task"] for t in recent])

    def test_public_input_rehydrates_pending_urls_after_process_exit(self) -> None:
        access = replace(ACCESS, public=True, allowed=())
        self.db = Store(self.home / "test-public", access.address())
        self.policy = RunPolicy(Gateway((), (), ("x.com",), True), None)
        self.desk = Desk(Controller(self.db.path.parent, self.db.address, self.policy), access)
        task = self.send(text=X)["task"]
        self.db.recover()
        self.assertEqual(self.desk.worker().policy.gateway.approved, (X,))
        self.send("fc" * 16, "cancel", task=task, rev=1)
        self.assertFalse(self.desk.worker().policy.gateway.approved)

    def test_foreground_deadline_closes_listener_and_records_health(self) -> None:
        from autopilot.coordinator.operations import health
        from autopilot.coordinator.private import run_private

        info = {
            "BackendState": "Running",
            "Self": {"UserID": 73, "ID": "node-server", "Online": True, "TailscaleIPs": [HOST], "Tags": []},
        }
        self.send(text="只回三条风险")
        with (
            patch("autopilot.coordinator.private._vpn", return_value=info),
            patch("autopilot.coordinator.private.PhoneServer") as server,
        ):
            done = threading.Event()
            server.return_value.serve_forever.side_effect = lambda **_: done.wait(4)
            server.return_value.shutdown.side_effect = done.set
            run_private(self.control, ACCESS, 1, 8327, threading.Event())
            server.assert_called_once()
            server.return_value.shutdown.assert_called_once()
            server.return_value.server_close.assert_called_once()
        self.assertIn("transport", health(self.control.home)["alarms"])
        self.assertEqual(self.db.get("S-000001").state, "needs_input")
        with self.assertRaises(ValueError):
            run_private(self.control, ACCESS, 0, 8327, threading.Event())

    def test_no_listen_with_unverified_identity_or_frozen_store(self) -> None:
        from autopilot.coordinator.private import run_private

        with (
            patch("autopilot.coordinator.private._vpn", return_value={}),
            patch("autopilot.coordinator.private.PhoneServer") as server,
        ):
            with self.assertRaises(LaunchDenied):
                run_private(self.control, ACCESS, 1, 8327, threading.Event())
            self.db.freeze()
            with self.assertRaises(LaunchDenied):
                run_private(self.control, ACCESS, 1, 8327, threading.Event())
            server.assert_not_called()

    def test_unknown_device_liveness_and_overlarge_scope_are_denied(self) -> None:
        peer = dict(PEER["Node"])
        del peer["Online"]
        self.assertFalse(trusted_peer(ACCESS, CLIENT, PEER | {"Node": peer}))
        self.assertFalse(trusted_peer(ACCESS, CLIENT, PEER | {"Node": PEER["Node"] | {"Online": 1}}))
        with self.assertRaises(ValueError):
            replace(ACCESS, allowed=("a" * 23001,))
        with self.assertRaises(ValueError):
            replace(ACCESS, devices=("node-1",) * 2)

    def test_private_api_never_allows_getting_old_or_tampered_artifact(self) -> None:
        task = self.send(text=X)["task"]
        w = self.db.claim()
        if not w:
            self.fail()
        self.db.finish(w, "published version one", summary="short")
        self.send("ac" * 16, "revise", task=task, rev=1, text="只回三条风险")
        with self.assertRaises(ValueError):
            self.desk.full(task, 1)
        self.assertNotIn("short", str(self.desk.snapshot(task)))
        w = self.db.claim()
        if not w:
            self.fail()
        self.db.finish(w, "published version two", summary="brief")
        with self.db.write() as db:
            db.execute("UPDATE tasks SET result='changed' WHERE id=1")
        with self.assertRaises(PermissionError):
            self.desk.snapshot(task)
        with self.assertRaises(PermissionError):
            self.desk.full(task, 2)

    def test_no_partial_action_after_payload_rollback(self) -> None:
        import sqlite3

        with self.db.write() as db:
            db.execute("CREATE TRIGGER full BEFORE INSERT ON inbox BEGIN SELECT RAISE(ABORT,'disk full'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.send(text=X)
        with self.db.write() as db:
            db.execute("DROP TRIGGER full")
        self.assertFalse(self.desk.snapshot()["tasks"])
        receipt = self.send(text=X)
        self.assertEqual(receipt["task"], "S-000001")
        self.assertFalse(receipt["duplicate"])
