"""No room ever holds the code host's token (SPEC §4.1).

Code steered by issue text (the writer, the repository's own scripts, the test runs, the reviewers) runs in rooms.
Everything it needs from the code host, the gate does for it. These tests start a whole ticket with a recording
isolation backend and a token that exists in the gate's file, the gate's own environment and the forge object, and
check that the token string reaches no room: not its environment, its command line, what is streamed into it, nor
anything left in its home. A static check keeps the setting that names the token file out of every module but the
code host plugin and the read-only shadow run.
"""

from __future__ import annotations

import ast
import json
import os
import secrets
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from unittest import mock

from autopilot import wiring
from autopilot.gate.analysis import Analyst
from autopilot.gate.flow import Step
from autopilot.kernel.interfaces import CheckState, Role, RunOutcome, Sandbox
from tests import test_flow
from tests.test_flow import REPO, ScriptedReviewer

V2 = Path(__file__).resolve().parent.parent
PACKAGE = V2 / "autopilot"
# The modules that may name the token file: the code host plugin reads it; the read-only shadow run builds that
# plugin from a path, and the command line passes the path to it.
# The gate's own process only, never a room: wiring hands the path to the plugin and the doctor, and the doctor
# checks that the file is readable and not blank.
MAY_NAME_THE_TOKEN_FILE = {"plugins/forge_github.py", "shadow.py", "__main__.py", "wiring.py", "gate/doctor.py"}


@dataclass
class Seen:
    """Everything that went into, or was left in, one room."""

    role: Role
    argv: list[list[str]] = field(default_factory=list)
    env: list[Mapping[str, str]] = field(default_factory=list)
    stdin: list[bytes] = field(default_factory=list)
    tree: list[bytes] = field(default_factory=list)  # names and contents found in the home when it was closed

    def everything(self) -> list[bytes]:
        words = [a.encode() for argv in self.argv for a in argv]
        words += [f"{k}={v}".encode() for env in self.env for k, v in env.items()]
        return words + self.stdin + self.tree


class RecordingSandbox:
    def __init__(self, inner: Any, seen: Seen) -> None:
        self.inner, self.seen = inner, seen

    def run(self, argv: Sequence[str], *, timeout_seconds: int, env: Mapping[str, str] | None = None,
            stdin: bytes = b"") -> RunOutcome:  # fmt: skip
        self.seen.argv.append(list(argv))
        self.seen.env.append(dict(env or {}))
        self.seen.stdin.append(stdin)
        return self.inner.run(argv, timeout_seconds=timeout_seconds, env=env, stdin=stdin)  # type: ignore[no-any-return]

    def login(self, name: str, *, min_valid_seconds: int) -> None:
        self.inner.login(name, min_valid_seconds=min_valid_seconds)

    @property
    def home(self) -> Path:
        return self.inner.home  # type: ignore[no-any-return]

    def close(self) -> None:
        for path in sorted(self.inner.home.rglob("*")):
            self.seen.tree.append(str(path.relative_to(self.inner.home)).encode())
            if path.is_file() and not path.is_symlink():
                self.seen.tree.append(path.read_bytes())
        self.inner.close()


def record_rooms(isolation: Any, rooms: list[Seen]) -> None:
    """Make every room this isolation opens a recording one (the holders of the backend need no change)."""
    real_open = isolation.open

    def open_room(role: Role) -> Sandbox:
        seen = Seen(role)
        rooms.append(seen)
        return RecordingSandbox(real_open(role), seen)

    isolation.open = open_room


class NoTokenInAnyRoomTest(unittest.TestCase):
    def setUp(self) -> None:
        self.token = "forge-token-" + secrets.token_hex(20)
        self.t = test_flow.FlowTest("test_issue_to_merge")
        self.t.setUp()
        self.addCleanup(self.t.doCleanups)
        self.rooms: list[Seen] = []
        record_rooms(self.t.rooms, self.rooms)
        # The token is in the three places the gate has it: its own environment, the forge, and the file.
        self.t.forge.token = self.token  # type: ignore[attr-defined]
        patched = mock.patch.dict(os.environ, {"GH_TOKEN": self.token, "GITHUB_TOKEN": self.token})
        patched.start()
        self.addCleanup(patched.stop)

    def test_work_review_exec_and_analysis_rooms_never_see_the_token(self) -> None:
        analyst = ScriptedReviewer("analyst-family", [json.dumps(
            {"verdict": "ready", "reasons": [], "suggestion": "", "plan": "fix add()", "files": ["calc.py"],
             "cases": [{"case": "add(2, 3) returns 5", "check": "test"}]})], name="analyst")  # fmt: skip
        flow = self.t.flow()
        flow.analysts = [analyst]
        flow.analyst = lambda repo: Analyst(self.t.mirror, self.t.ledger, self.t.rooms, timeout_seconds=60)
        self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
        self.t.forge.checks[(REPO, self.t.head_of("o/r#1"))] = CheckState.PASSED
        self.assertEqual(flow.run_once(), [("o/r#1", Step.MERGED)])  # the main-flow run in an exec room too
        roles = {seen.role for seen in self.rooms}
        self.assertTrue({Role.WORK, Role.EXEC, Role.REVIEW} <= roles, roles)  # the check saw every kind of room
        self.assertTrue(analyst.seen)
        for seen in self.rooms:
            self.assertTrue(seen.argv, f"a {seen.role.value} room that ran nothing proves nothing")
            for item in seen.everything():
                self.assertNotIn(self.token.encode(), item, f"the token reached a {seen.role.value} room")

    def test_the_gate_built_from_its_configuration_hands_the_token_file_to_the_forge_alone(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            token_file = root / "forge-token"
            token_file.write_text(self.token)
            host = root / "host.toml"
            host.write_text(
                "[gate]\n"
                f'ledger = "{root}/ledger.db"\nmirrors = "{root}/mirrors"\n'
                f'forge = {{ plugin = "autopilot.plugins.forge_github:GitHubForge", token_file = "{token_file}" }}\n'
                'isolation = { plugin = "autopilot.plugins.isolation_local:LocalIsolation" }\n'
                f'notifier = {{ plugin = "autopilot.plugins.notify_log:LogNotifier", path = "{root}/notices.log" }}\n'
                '[team]\nwriter = "claude"\nreviewers = ["codex"]\n'
                f'agents = "{V2 / "install" / "agents.example.toml"}"\n'
                '[repos."o/r".options]\n"intake.assignee" = "me"\n'
            )
            gate = wiring.build(host)
            self.assertEqual(getattr(gate.flow.forge, "token_file", None), token_file)  # the code host plugin has it
            for name, holder in (("rooms", gate.rooms), ("writer", gate.flow.writer), ("reviewers", gate.reviewers)):
                self.assertEqual(self.mentions(holder, (self.token, str(token_file), "token_file")), [], name)
        # And what the gate hands to its rooms, whoever opens them, is a plain backend with no token setting.
        room = gate.rooms.open(Role.WORK)
        try:
            self.assertFalse([k for k in vars(room) if "token" in k.lower()])
        finally:
            room.close()

    @classmethod
    def mentions(cls, root: object, needles: tuple[str, ...], depth: int = 5) -> list[str]:
        """Attribute paths below ``root`` (data only, a few levels deep) whose text holds any of ``needles``."""
        if isinstance(root, (str, Path)):
            return [repr(root)] if any(n in str(root) for n in needles) else []
        if depth == 0 or isinstance(root, (int, float, bool, bytes, type(None))):
            return []
        if isinstance(root, Mapping):
            children = [*root.keys(), *root.values()]
        elif isinstance(root, (list, tuple, set, frozenset)):
            children = list(root)
        elif hasattr(root, "__dict__") and not isinstance(root, type) and not callable(root):
            children = list(vars(root).values())
        else:
            return []
        return [hit for child in children for hit in cls.mentions(child, needles, depth - 1)]


class OnlyTheForgePluginReadsTheTokenTest(unittest.TestCase):
    def test_only_the_code_host_plugin_and_the_shadow_run_name_the_token_setting(self) -> None:
        offenders: list[str] = []
        for path in sorted(PACKAGE.rglob("*.py")):
            relative = path.relative_to(PACKAGE).as_posix()
            if relative in MAY_NAME_THE_TOKEN_FILE:
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                names = {
                    getattr(node, "id", None), getattr(node, "attr", None), getattr(node, "arg", None),
                    node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None,
                }  # fmt: skip
                named = any(isinstance(n, str) and ("token_file" in n or "github-token" in n) for n in names)
                # A docstring may describe the setting (wiring's example); code may not read it.
                if named and not (isinstance(node, ast.Constant) and len(str(node.value)) > 60):
                    offenders.append(f"{relative}:{getattr(node, 'lineno', 0)}")
        self.assertEqual(offenders, [], "these modules name the token setting; only the code host plugin may read it")

    def test_the_host_scripts_never_read_the_token_file(self) -> None:
        # The install-time probe of the code host plugin runs as the gate user itself and is the one exception.
        scripts = sorted((V2 / "install").glob("*.py")) + sorted((V2 / "install").glob("*.sh"))
        for path in (p for p in scripts if p.name != "probe_forge.py"):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("github-token", text, path.name)
            self.assertNotIn("token_file", text, path.name)


if __name__ == "__main__":
    unittest.main()
