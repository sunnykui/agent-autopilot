"""Authority checks independent of the worker and network implementation."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from autopilot.coordinator.isolation import (
    Gateway,
    LaunchDenied,
    ModelSettings,
    decode_model,
    namespaces,
    public_fetch,
)
from autopilot.coordinator.routing import route
from tests.test_coordinator_sources import ISSUE, PROJECT, REPO, X


class Boundary(unittest.TestCase):
    def test_only_admitted_urls_and_exact_issue_mapping_leave_the_worker(self) -> None:
        policy = Gateway((X, ISSUE), (PROJECT,), ("x.com",), True)
        good = policy.query(route(X, "", (PROJECT,)))
        self.assertNotIn(PROJECT.goal, str(good))
        self.assertNotIn(PROJECT.principle, str(good))
        self.assertNotIn("owner", good)
        self.assertNotIn("repo", good)
        second = policy.query(route(ISSUE, "", (PROJECT,)))
        self.assertEqual(second["repo"]["sha"], REPO.sha)
        with self.assertRaises(LaunchDenied):
            policy.query(route("https://x.com/other/status/123456789", "", ()))
        with self.assertRaises(LaunchDenied):
            policy.validate(second | {"repo": dict(second["repo"], sha="a" * 40)})
        with self.assertRaises(LaunchDenied):
            policy.validate(good | {"owner": "synthetic-private"})
        with self.assertRaises(LaunchDenied):
            policy.validate(good | {"hosts": ["evil.test"]})

    def test_fetcher_rejects_forbidden_hosts_without_issuing_a_request(self) -> None:
        docs = public_fetch({"urls": ["https://other.test"], "hosts": ["docs.example.org"], "fx": False})
        self.assertEqual(docs[0].status, "denied")

    def test_sandbox_has_no_inherited_environment_home_or_state(self) -> None:
        cmd = namespaces(network=True)
        self.assertIn("--clearenv", cmd)
        self.assertIn("--unshare-all", cmd)
        self.assertNotIn(str(Path.home()), cmd)
        self.assertNotIn("/opt", cmd)
        self.assertNotIn("--share-net", namespaces(network=False))
        self.assertNotIn("--bind", cmd)

    def test_model_account_and_budget_must_be_explicit(self) -> None:
        with self.assertRaises(ValueError):
            ModelSettings("", 0, 30)
        with self.assertRaises(ValueError):
            ModelSettings("test", 3, 5000)
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(LaunchDenied):
            ModelSettings("test", 2, 60).command(Path(tmp))
        self.assertNotIn("GITHUB_TOKEN", str(namespaces(network=True)))

    def test_only_single_message_without_tool_actions_counts_as_success(self) -> None:
        lines = [
            {"type": "thread.started"},
            {"type": "item.completed", "item": {"type": "agent_message", "text": json.dumps({"claim": "hello"})}},
            {"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 4}},
        ]

        def get() -> str:
            return "\n".join(json.dumps(s) for s in lines)

        parsed, usage = decode_model(get())
        self.assertEqual(parsed["claim"], "hello")
        self.assertEqual(usage.total_tokens, 14)
        self.assertIsNone(usage.cost_usd)
        lines.insert(1, {"type": "item.completed", "item": {"type": "command_execution"}})
        with self.assertRaises(LaunchDenied):
            decode_model(get())
        lines.pop(1)
        lines.pop()
        with self.assertRaises(LaunchDenied):
            decode_model(get())

    def test_subscription_check_fails_closed_before_any_generation(self) -> None:
        from subprocess import CompletedProcess
        from unittest.mock import patch

        with (
            patch.object(ModelSettings, "command", return_value=["/runtime/codex", "exec", "-"]),
            patch(
                "autopilot.coordinator.isolation.subprocess.run", return_value=CompletedProcess([], 0, "API key", "")
            ) as check,
            patch("autopilot.coordinator.isolation.execute") as invoke,
            self.assertRaises(LaunchDenied),
        ):
            ModelSettings("example", 1, 20).generate("example", lambda: True)
        invoke.assert_not_called()
        self.assertEqual(check.call_args.args[0][-2:], ["login", "status"])
