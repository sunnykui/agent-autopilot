"""2026-12-10: tests.required = false with a verify-only project (tool = "none", 1e56e2d) was refused by the
configuration check, so the gate on a host given that configuration stopped at every start."""

from __future__ import annotations

import unittest

from autopilot.kernel.config import ConfigError
from autopilot.wiring import tests_config


def raw(tool: str) -> dict[str, object]:
    project = {"dir": ".", "node": "22", "tool": tool, "verify": "node_modules/.bin/tsc --noEmit"}
    if tool != "none":
        project["command"] = f"node_modules/.bin/{tool}"
    return {"repos": {"o/r": {"tests": {"python": False, "required": False, "projects": [project]}}}}


class TestsConfigTest(unittest.TestCase):
    def test_no_tests_with_a_verify_only_project_is_accepted(self) -> None:
        tests, no_tests = tests_config(raw("none"))
        self.assertEqual(no_tests, {"o/r"})
        self.assertEqual([p.tool for p in tests["o/r"][1]], ["none"])

    def test_no_tests_with_a_test_runner_is_still_refused(self) -> None:
        with self.assertRaises(ConfigError):
            tests_config(raw("vitest"))


if __name__ == "__main__":
    unittest.main()
