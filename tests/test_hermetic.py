"""The test suite never uses the live host's state, cache or configuration (v1: a real brake turned tests red)."""

from __future__ import annotations

import ast
import dataclasses
import importlib
import inspect
import pkgutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

import autopilot
from autopilot.gate.testcheck import LIVE_DEPS_CACHE, TestRules
from autopilot.kernel.ledger import Ledger
from tests.hermetic import LIVE_ROOTS, LivePath, is_live

TESTS = Path(__file__).resolve().parent
# Defaults in the gate's code that name a live folder on purpose, with the reason.
ALLOWED_LIVE_DEFAULTS: dict[str, str] = {
    "autopilot.gate.testcheck.LIVE_DEPS_CACHE": "the name the host's wiring passes; no rule uses it as a default",
    "autopilot.wiring.LIVE_DEPS_CACHE": "the same name, imported by the wiring",
}


def _is_live_text(value: object) -> bool:
    return isinstance(value, str) and any(value == r or value.startswith(r + "/") for r in LIVE_ROOTS)


class DefaultsAreNotLive(unittest.TestCase):
    def test_no_default_in_the_code_points_at_a_live_folder(self) -> None:
        """Every default of a dataclass field or a function parameter, and every module constant."""
        found = []
        for module_info in pkgutil.walk_packages(autopilot.__path__, "autopilot."):
            if module_info.name.endswith("__main__"):
                continue
            module = importlib.import_module(module_info.name)
            for name, value in vars(module).items():
                if _is_live_text(value) and f"{module.__name__}.{name}" not in ALLOWED_LIVE_DEFAULTS:
                    found.append(f"{module.__name__}.{name} = {value!r}")
                if not inspect.isclass(value) or value.__module__ != module.__name__:
                    continue
                if dataclasses.is_dataclass(value):
                    for field in dataclasses.fields(value):
                        if _is_live_text(field.default):
                            found.append(f"{module.__name__}.{value.__name__}.{field.name} = {field.default!r}")
                for _, function in inspect.getmembers(value, inspect.isfunction):
                    for parameter in inspect.signature(function).parameters.values():
                        if _is_live_text(parameter.default):
                            found.append(f"{value.__name__}.{function.__name__}({parameter.name}={parameter.default!r})")
        self.assertEqual(found, [], "a default that reaches the live host: name the path in the host file instead")

    def test_rules_built_without_arguments_have_no_dependency_cache(self) -> None:
        self.assertEqual(TestRules().deps_cache, "")
        self.assertTrue(_is_live_text(LIVE_DEPS_CACHE))  # the live name exists, for the host's wiring only


class TestsDoNotNameLivePaths(unittest.TestCase):
    def test_no_test_file_contains_a_live_path_as_text(self) -> None:
        found = []
        for path in sorted(TESTS.glob("*.py")):
            if path.name in ("hermetic.py", "test_hermetic.py"):
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and _is_live_text(node.value):
                    found.append(f"{path.name}:{node.lineno}: {node.value!r}")
        self.assertEqual(found, [], "tests use temporary folders, never the live ones")


class TheGuardWorks(unittest.TestCase):
    def test_live_paths_are_recognised(self) -> None:
        for path in ("/var/lib/ap2/gate/ledger.db", "/var/cache/ap2-deps", "/etc/autopilot/agents.toml",
                     "/var/lib/ap2/../ap2/x"):  # fmt: skip
            self.assertTrue(is_live(path), path)
        for other in ("/var/lib/ap2x/y", "/var/lib", "/tmp/x", "relative/file", 3):
            self.assertFalse(is_live(other), other)

    def test_opening_or_creating_a_file_in_a_live_folder_is_refused_before_anything_happens(self) -> None:
        with self.assertRaises(LivePath):
            open("/var/lib/ap2/gate/ledger.db", "w")  # noqa: SIM115
        with self.assertRaises(LivePath):
            Path("/etc/autopilot/launcher.json").read_text()
        with self.assertRaises(LivePath):
            sqlite3.connect("/var/lib/ap2/gate/ledger.db")
        with self.assertRaises(LivePath):
            Ledger(Path("/var/lib/ap2/gate/ledger.db"))

    def test_temporary_folders_are_fine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Ledger(Path(tmp) / "ledger.db")
            ledger.close()
            self.assertTrue((Path(tmp) / "ledger.db").exists())


if __name__ == "__main__":
    unittest.main()
