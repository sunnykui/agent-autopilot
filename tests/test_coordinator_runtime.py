"""Keep the controller responsive to corrections while inference or delivery waits."""

from __future__ import annotations

import dataclasses
import sys
import threading
import time
from typing import Any
from unittest.mock import Mock

from autopilot.coordinator.bridge import Controller, handle
from autopilot.coordinator.isolation import Gateway, LaunchDenied, ModelSettings, execute
from autopilot.coordinator.lark import Binding, Channel, TransportError
from autopilot.coordinator.runtime import Runtime, exclusive
from autopilot.coordinator.service import RunPolicy
from autopilot.kernel.interfaces import Usage
from tests.test_coordinator_sources import PROJECT, X
from tests.test_coordinator_store import StoreCase
from tests.test_coordinator_verify import TEXT, draft


class RuntimeTest(StoreCase):
    def setUp(self) -> None:
        super().setUp()
        self.binding = Binding(self.store.address, "bot", 1, (X, "S-000001 暂停", "S-000001 全文"))
        self.policy = RunPolicy(
            Gateway(self.binding.allowed, (PROJECT,), ("x.com",), True), ModelSettings("example", 3, 10)
        )
        self.controller = Controller(self.home, self.store.address, self.policy)
        self.sent: list[str] = []
        self.events = [self.message(X)]
        self.channel = Mock(spec=Channel)
        self.channel.poll.side_effect = lambda _: list(self.events)
        self.channel.binding = self.binding
        self.channel.echoes = {}
        self.channel.reply.side_effect = self.send
        self.started = threading.Event()
        self.unblock = threading.Event()

    def send(self, item: Any) -> str:
        self.sent.append(item.body)
        return "remote" + str(len(self.sent))

    def model(self, op: str, payload: Any) -> Any:
        if op == "read":
            return [{"url": X, "text": TEXT, "status": "full"}]
        self.started.set()
        self.unblock.wait(2)
        return {"proposal": draft(), "usage": dataclasses.asdict(Usage(False))}

    def fake(self, op: str, **kwargs: Any) -> dict[str, Any]:
        return handle(self.store, self.policy, {"op": op, **kwargs}, self.model)

    def test_daemon_intake_interrupts_stale_work_without_waiting_for_inference(self) -> None:
        from unittest.mock import patch

        with patch.object(Controller, "call", side_effect=self.fake), Runtime(self.controller, self.channel) as rt:
            rt.cycle()
            self.assertTrue(self.started.wait(2))
            self.events.append(self.message("S-000001 暂停"))
            rt.cycle()
            self.assertEqual(self.store.get("S-000001").state, "paused")
            self.unblock.set()
        self.assertNotIn("已核验", str(self.sent))
        self.assertEqual(self.store.get("S-000001").state, "paused")
        self.assertTrue((self.home / "health.json").exists())
        self.assertNotIn(TEXT, (self.home / "health.json").read_text())

    def test_channel_uncertainty_does_not_replay_on_next_cycle(self) -> None:
        from unittest.mock import patch

        self.unblock.set()
        self.channel.reply.side_effect = TransportError("payload never logged")
        with patch.object(Controller, "call", side_effect=self.fake), Runtime(self.controller, self.channel) as rt:
            rt.cycle()
            rt.flush()
            self.assertGreaterEqual(self.store.stats()["unknown"], 1)
            self.assertEqual(self.channel.reply.call_count, 1)
            self.channel.reply.side_effect = self.send
            rt.cycle()
            rt.flush()
        self.assertNotIn("已保存", str(self.sent))
        self.assertEqual(self.store.stats()["unknown"], 1)

    def test_restart_cannot_claim_same_runtime_twice(self) -> None:
        with exclusive(self.home), self.assertRaises(BlockingIOError), exclusive(self.home):
            self.fail("duplicate daemon")

    def test_refuses_to_dispatch_while_transport_history_has_gap(self) -> None:
        from unittest.mock import patch

        self.create(X)
        self.channel.poll.side_effect = TransportError("no access")
        with (
            patch.object(Controller, "call", side_effect=self.fake),
            Runtime(self.controller, self.channel) as rt,
            self.assertRaises(TransportError),
        ):
            rt.cycle()
        self.channel.reply.assert_not_called()
        self.assertEqual(self.store.stats()["pending"], 1)

    def test_pending_receipt_policy_mismatch_fails_before_poll(self) -> None:
        from unittest.mock import patch

        self.store.freeze()
        with (
            patch.object(Controller, "call", side_effect=self.fake),
            self.assertRaises(LaunchDenied),
            Runtime(self.controller, self.channel),
        ):
            pass
        self.channel.poll.assert_not_called()

    def test_cancel_stops_active_child_before_timeout(self) -> None:
        active = threading.Event()
        active.set()
        deadline = threading.Timer(0.08, active.clear)
        deadline.start()
        self.addCleanup(deadline.cancel)
        before = time.monotonic()
        with self.assertRaises(LaunchDenied):
            execute([sys.executable, "-c", "import time;time.sleep(5)"], "payload", 2, active.is_set)
        self.assertLess(time.monotonic() - before, 1.5)
