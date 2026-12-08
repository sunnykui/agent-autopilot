"""The writer's room gets the base's cached dependencies (jsprojects.WORK_DEPS), so the writer can type-check and
run related tests itself; the copy never reaches its patch and never replaces a node_modules of the repository."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from autopilot.gate import jsprojects
from autopilot.gate.jsprojects import TestProject
from autopilot.gate.rooms import _BASELINE, _PATCH
from tests import test_flow


def sh(cwd: Path, script: str, *args: str) -> str:
    return subprocess.run(["sh", "-c", script, "sh", *args], cwd=cwd, check=True, capture_output=True).stdout.decode()


class WorkDepsScriptTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        repo = self.home / "repo"
        for project in ("web", "api", "docs"):
            (repo / project).mkdir(parents=True)
            (repo / project / "package.json").write_text("{}\n")
        (repo / "api" / "node_modules").mkdir()
        (repo / "api" / "node_modules" / "own.js").write_text("the repository's own\n")
        self.baseline = sh(self.home, _BASELINE).strip()
        self.cache = self.home / "cache"
        for key in ("k-web", "k-api"):
            mods = self.cache / key / "node_modules" / "pkg"
            mods.mkdir(parents=True)
            (mods / "index.js").write_text(f"module {key}\n")
            (mods / "index.js").chmod(0o444)

    def run_script(self, projects: list[dict[str, str]]) -> list[str]:
        done = subprocess.run([sys.executable, "-I", "-c", jsprojects.WORK_DEPS, "repo", json.dumps(projects)],
                              cwd=self.home, capture_output=True, check=True)  # fmt: skip
        return done.stdout.decode().split()

    def test_cached_dependencies_are_copied_writable_and_stay_out_of_the_patch(self) -> None:
        said = self.run_script([
            {"dir": "web", "cache": str(self.cache / "k-web")}, {"dir": "api", "cache": str(self.cache / "k-api")},
            {"dir": "docs", "cache": str(self.cache / "missing")},
        ])  # fmt: skip
        self.assertEqual(said, ["ready", "web"])  # api has its own node_modules; docs has no cache tree
        copied = self.home / "repo" / "web" / "node_modules" / "pkg" / "index.js"
        self.assertEqual(copied.read_text(), "module k-web\n")
        copied.write_text("a tool writes here\n")  # writable: the room's own copy
        self.assertEqual((self.home / "repo" / "api" / "node_modules" / "own.js").read_text(), "the repository's own\n")
        (self.home / "repo" / "web" / "app.js").write_text("change\n")
        patch = sh(self.home, _PATCH, self.baseline)
        self.assertIn("web/app.js", patch)
        self.assertNotIn("node_modules", patch)


    def test_a_node_modules_without_its_exclude_line_still_stays_out_of_the_patch(self) -> None:
        # A copy cut short (a time-out) before the exclude line: the patch's own filter keeps it out.
        half = self.home / "repo" / "web" / "node_modules" / "pkg"
        half.mkdir(parents=True)
        (half / "index.js").write_text("half a copy\n")
        (self.home / "repo" / "web" / "app.js").write_text("change\n")
        patch = sh(self.home, _PATCH, self.baseline)
        self.assertIn("web/app.js", patch)
        self.assertNotIn("node_modules", patch)

    def test_the_exclude_line_is_written_before_the_copy(self) -> None:
        script = jsprojects.WORK_DEPS
        self.assertLess(script.index("handle.write"), script.index('"cp", "-R"'))


class WriterNoteTest(unittest.TestCase):
    def test_the_note_names_the_checks_per_project(self) -> None:
        projects = (TestProject("apps/web", "vitest", "node_modules/.bin/vitest", node="26",
                                verify="node_modules/.bin/tsc --noEmit"),
                    TestProject("apps/api", "jest", "node_modules/.bin/jest"))  # fmt: skip
        wanted = jsprojects.writer_spec(projects, "/opt/node", {"apps/web": "/c/1"})
        self.assertEqual([p["dir"] for p in wanted], ["apps/web"])
        note = jsprojects.writer_note(wanted)
        self.assertIn("cd apps/web && PATH=/opt/node/26/bin:$PATH node_modules/.bin/tsc --noEmit", note)
        self.assertIn("vitest related --run", note)
        self.assertEqual(jsprojects.writer_note([]), "")


class WriterGetsTheNoteTest(unittest.TestCase):
    def test_the_writer_is_told_what_it_can_run(self) -> None:
        t = test_flow.FlowTest("test_issue_to_merge")
        t.setUp()
        self.addCleanup(t.doCleanups)
        flow = t.flow()
        checkers = flow.checkers

        def with_deps(repo: str):  # type: ignore[no-untyped-def]
            checker = checkers(repo)
            checker.stage_writer_deps = lambda room, tree: "\n\nThis room has the dependencies installed: web"  # type: ignore[method-assign]
            return checker

        flow.checkers = with_deps
        flow.run_once()
        self.assertIn("This room has the dependencies installed: web", t.writer.started[0].instructions)


if __name__ == "__main__":
    unittest.main()
