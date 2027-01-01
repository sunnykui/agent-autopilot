"""The same single-operation protocol runs inside a networkless Linux worker."""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import Any

from autopilot.coordinator.bridge import Controller, handle
from autopilot.coordinator.isolation import Gateway, LaunchDenied, ModelSettings
from autopilot.coordinator.service import RunPolicy
from autopilot.coordinator.store import Address, Outgoing
from autopilot.kernel.interfaces import Usage
from tests.test_coordinator_sources import PROJECT, X
from tests.test_coordinator_store import StoreCase
from tests.test_coordinator_verify import TEXT, draft


class Bridge(StoreCase):
    def setUp(self) -> None:
        super().setUp()
        self.policy = RunPolicy(
            Gateway((X, "改成只回三条风险"), (PROJECT,), ("x.com",), True), ModelSettings("example", 4, 60)
        )
        self.req: dict[str, Any] = json.loads(
            json.dumps({"policy": asdict(self.policy), "address": asdict(self.store.address)})
        )

    def respond(self, name: str, payload: Any) -> Any:
        if name == "read":
            self.assertEqual(payload["urls"], [X])
            return [{"url": X, "status": "full", "text": TEXT}]
        if name == "model":
            return {"proposal": draft(), "usage": asdict(Usage(True, total_tokens=125))}
        raise AssertionError(name)

    def call(self, op: str, **kwargs: Any) -> dict[str, Any]:
        return handle(self.store, self.policy, {"op": op, **kwargs}, self.respond)

    def test_cursor_only_after_commit_and_reconcile_once_after_crash(self) -> None:
        event = self.message(X)
        self.call("start")
        a = self.call("intake", events=[asdict(event)], echoes=[])
        self.assertEqual(a["saved"], 1)
        self.assertEqual(self.call("intake", events=[asdict(event)], echoes=[])["saved"], 0)
        self.assertEqual(self.store.cursor(), event.sent_ms // 1000)
        self.assertTrue(self.call("work")["worked"])
        item = self.call("next")["send"]
        self.assertEqual(item["task"], self.store.recent()[0].task)
        self.call("start")
        self.assertEqual(self.store.delivery(item["op"]), "unknown")
        self.call("intake", events=[], echoes=[[event.mid, "wrong body", "remote"]])
        self.assertEqual(self.store.delivery(item["op"]), "unknown")
        result = self.call("intake", events=[], echoes=[[event.mid, item["body"], "remote"]])
        self.assertEqual(result["matched"], 1)
        self.assertEqual(self.store.delivery(item["op"]), "sent")
        out = self.call("next")["send"]
        self.assertNotEqual(out["op"], item["op"])
        self.call("ack", key=out["op"], remote="precheck-receipt")
        final = self.call("next")["send"]
        self.assertIn("可取", final["body"])
        self.call("lost", key=final["op"])
        self.assertIsNone(self.call("next")["send"])
        self.assertEqual(self.call("stats")["unknown"], 1)

    def test_unsupported_message_policy_never_stored_or_used_as_destination(self) -> None:
        bad = self.message("not on the test list")
        with self.assertRaises(PermissionError):
            self.call("intake", events=[asdict(bad)], echoes=[])
        self.assertFalse(self.store.recent())
        with self.assertRaises(LaunchDenied):
            self.call("shell", command="hello")

    def test_existing_result_not_sent_when_policy_changed(self) -> None:
        self.call("intake", events=[asdict(self.message(X))], echoes=[])
        self.call("work")
        self.policy = RunPolicy(self.policy.gateway, None)
        self.call("start")
        self.assertIsNone(self.call("next")["send"])
        self.assertTrue(self.store.frozen())

    def test_offline_core_accepts_no_configured_authority_by_accident(self) -> None:
        self.assertNotIn("GITHUB", str(self.req))
        with self.assertRaises(LaunchDenied):
            Controller.from_settings(self.home, self.req | {"credentials": "bad"})
        with self.assertRaises(LaunchDenied):
            Controller.from_settings(self.home, dict(self.req, policy={}))

    def test_private_destination_rechecked_at_high_side(self) -> None:
        controller = Controller.from_settings(self.home, self.req)
        wrong = Outgoing("test", "S-000001", 1, "om_parent", "body", Address("t", "a", "o", "c"))
        with self.assertRaises(LaunchDenied):
            controller.outgoing(asdict(wrong))
        with self.assertRaises(LaunchDenied):
            controller.reply("read", {"urls": ["https://example.org"]}, lambda: True)
        with self.assertRaises(LaunchDenied):
            controller.reply("unknown", {}, lambda: True)
