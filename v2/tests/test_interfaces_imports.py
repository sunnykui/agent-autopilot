from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from autopilot.kernel import interfaces as api
from autopilot.plugins import fakes
from tools import check_imports

V2_ROOT = Path(__file__).resolve().parent.parent


class FakesConformTest(unittest.TestCase):
    def test_each_interface_has_a_fake(self) -> None:
        pairs: list[tuple[type, object]] = [
            (api.AgentAdapter, fakes.FakeAgent()),
            (api.Check, fakes.FakePathCheck(".github/")),
            (api.DeliveryDriver, fakes.FakeDelivery()),
            (api.Verifier, fakes.FakeVerifier()),
            (api.IsolationBackend, fakes.FakeIsolation()),
            (api.Notifier, fakes.FakeNotifier()),
            (api.Routine, fakes.FakeRoutine()),
        ]
        for protocol, fake in pairs:
            with self.subTest(protocol=protocol.__name__):
                self.assertIsInstance(fake, protocol)
                self.assertIn(protocol.__name__, api.INTERFACE_VERSIONS)

    def test_agent_reports_real_end_reason(self) -> None:
        agent = fakes.FakeAgent(end_reason=api.EndReason.TOOL_DENIED, login="model")
        room = fakes.FakeSandbox(api.Role.WORK, 0)
        result = agent.run(room, api.TaskPackage("t1", "do it"), api.Budget(10))
        self.assertIs(result.end_reason, api.EndReason.TOOL_DENIED)
        self.assertEqual(room.commands[0], ("login", "model", "10"))

    def test_conditional_write(self) -> None:
        delivery = fakes.FakeDelivery()
        v1, v2, v3 = (api.TargetVersion(f"sha256:{n}", n) for n in (1, 2, 3))
        delivery.write("dev", v1, expected=None)
        delivery.write("dev", v2, expected=v1)
        with self.assertRaises(api.PreconditionFailed):
            delivery.write("dev", v3, expected=v1)
        self.assertEqual(delivery.observe("dev").declared, v2)

    def test_sandbox_lifecycle(self) -> None:
        isolation = fakes.FakeIsolation(exit_code=5)
        sandbox = isolation.open(api.Role.EXEC)
        outcome = sandbox.run(["true"], timeout_seconds=5, stdin=b"in")
        self.assertEqual((outcome.exit_code, outcome.stdout), (5, b"in"))
        sandbox.close()
        with self.assertRaises(RuntimeError):
            sandbox.run(["true"], timeout_seconds=5)

    def test_same_cause_is_notified_once(self) -> None:
        notifier = fakes.FakeNotifier()
        for _ in range(2):
            notifier.notify(api.Notice("t1:exhausted", "title", "body"))
        self.assertEqual(len(notifier.sent), 1)


class PipelineTest(unittest.TestCase):
    def test_pipeline_is_validated_data(self) -> None:
        pipeline = api.Pipeline(
            (
                api.StageSpec("write", "agent", on_failure="waiting_resource"),
                api.StageSpec("review", "reviewer", on_failure="write"),
                api.StageSpec("extra", "unused", enabled=False),
            )
        )
        self.assertEqual(pipeline.executors(), {"agent", "reviewer"})
        api.check_executors(pipeline, ["agent", "reviewer"])
        with self.assertRaises(api.PipelineError):
            api.check_executors(pipeline, ["agent"])

    def test_bad_pipelines(self) -> None:
        bad = [
            (api.StageSpec("a", "x"), api.StageSpec("a", "y")),
            (api.StageSpec("a", "x", on_failure="nowhere"),),
            (api.StageSpec("a", "x", timeout_seconds=0),),
            (api.StageSpec("a", "x", retries=-1),),
        ]
        for stages in bad:
            with self.subTest(stages=stages), self.assertRaises(api.PipelineError):
                api.Pipeline(stages)


class ImportRulesTest(unittest.TestCase):
    def test_this_repo_is_clean(self) -> None:
        self.assertEqual(check_imports.violations(V2_ROOT), [])

    def test_violations_are_caught(self) -> None:
        files = {
            "autopilot/__init__.py": "",
            "autopilot/kernel/__init__.py": "",
            "autopilot/kernel/interfaces.py": "",
            "autopilot/kernel/ledger.py": "",
            "autopilot/kernel/bad_abs.py": "import autopilot.plugins.fakes\n",
            "autopilot/kernel/bad_rel.py": "from ..plugins import fakes\n",
            "autopilot/kernel/bad_gate.py": "from autopilot.gate import broker\n",
            "autopilot/kernel/ok.py": "from . import ledger\nfrom .interfaces import X\nimport json\n",
            "autopilot/plugins/__init__.py": "",
            "autopilot/plugins/fakes.py": "from autopilot.kernel.interfaces import X\n",
            "autopilot/plugins/ok.py": "from autopilot.kernel import interfaces\nfrom . import fakes\n",
            "autopilot/plugins/ok_as.py": "import autopilot.kernel.interfaces as api\n",
            "autopilot/plugins/bad_bare.py": "import autopilot.kernel\n",
            "autopilot/plugins/bad_bare_api.py": "import autopilot.kernel.interfaces\n",
            "autopilot/plugins/bad_pkg.py": "from autopilot import kernel\n",
            "autopilot/plugins/bad_up.py": "from .. import kernel\n",
            "autopilot/plugins/bad_star.py": "from autopilot.kernel import *\n",
            "autopilot/kernel/bad_root.py": "import autopilot\n",
            "autopilot/kernel/bad_root_from.py": "from .. import plugins\n",
            "autopilot/gate/bad_root.py": "import autopilot\n",
            "autopilot/plugins/bad_ledger.py": "from autopilot.kernel.ledger import Ledger\n",
            "autopilot/plugins/bad_from.py": "from autopilot.kernel import ledger\n",
            "autopilot/plugins/bad_gate.py": "import autopilot.gate.broker\n",
            "autopilot/gate/__init__.py": "",
            "autopilot/gate/broker.py": "from autopilot.kernel.ledger import Ledger\n",
            "autopilot/gate/bad.py": "from autopilot.plugins.fakes import FakeAgent\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, text in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            flagged = sorted({line.split(":")[0] for line in check_imports.violations(root)})
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(check_imports.main(["check_imports", str(root)]), 1)
        expected = sorted(name for name in files if "/bad" in name)
        self.assertEqual(flagged, expected)


if __name__ == "__main__":
    unittest.main()
