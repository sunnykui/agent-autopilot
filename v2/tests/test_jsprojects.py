"""Declared JavaScript / TypeScript test projects, run in a local stand-in for the execution room.

The project's "tool" is a small Python stand-in that writes the report jest and vitest write
(``testResults[].assertionResults[]``), so the gate's side runs for real without Node.
"""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path

from autopilot.gate import jsprojects
from autopilot.gate.jsprojects import ProjectError, TestProject
from autopilot.gate.mirror import Identity, Mirror
from autopilot.gate.testcheck import TestChecker, TestRules, module_of, test_paths
from autopilot.kernel.interfaces import Role
from autopilot.kernel.ledger import Ledger, Verdict
from autopilot.plugins.isolation_local import LocalIsolation

# A test file holds lines "check NAME FILE TEXT": the case passes when FILE contains TEXT. A missing FILE
# fails the whole file the way a missing import does. Related tests: the test files given, and the test
# files that name a given file.
TOOL = r"""
import json, os, re, sys
args = sys.argv[1:]
out = [a.split("=", 1)[1] for a in args if a.startswith("--outputFile=")][0]
given = [a for a in args if not a.startswith("-") and a != "related"]
open(".ran", "a").write(" ".join(args) + "\n")
tests = set()
for root, _, names in os.walk("."):
    for name in names:
        if name.endswith(".test.js"):
            path = os.path.join(root, name)[2:]
            text = open(path).read()
            if text.startswith("excluded"):  # left out by the runner's configuration
                continue
            if path in given or any(g in text for g in given):
                tests.add(path)
suites = []
for path in sorted(tests):
    checks = re.findall(r"^check (\S+) (\S+) (.*)$", open(path).read(), re.M)
    missing = [f for _, f, _ in checks if not os.path.exists(f)]
    if missing:
        suites.append({"name": os.path.abspath(path), "status": "failed", "assertionResults": [],
                       "message": "Cannot find module './" + missing[0] + "'"})
        continue
    cases = [{"fullName": n, "status": "passed" if t in open(f).read() else "failed", "failureMessages": ["no"]}
             for n, f, t in checks]
    suites.append({"name": os.path.abspath(path), "status": "passed", "assertionResults": cases})
json.dump({"testResults": suites}, open(out, "w"))
"""

CALC = "export const add = (a, b) => a - b\n"
OLD_TEST = "check zero calc.js =>\n"


def git(cwd: Path, *args: str) -> str:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    done = subprocess.run(["git", *who, *args], cwd=cwd, env=env, capture_output=True, check=True)
    return done.stdout.decode().strip()


def project(**changes: object) -> TestProject:
    values: dict[str, object] = {
        "dir": "web", "tool": "jest", "command": "python3 tool.py", "install": ("touch .installed",), "verify": "",
    }  # fmt: skip
    values.update(changes)
    return TestProject(**values)  # type: ignore[arg-type]


class DeclaredProjectTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name) / "work"
        (self.work / "web").mkdir(parents=True)
        git(self.work, "init", "-q", "-b", "main")
        (self.work / "web" / "package.json").write_text("{}\n")
        (self.work / "web" / "tool.py").write_text(TOOL)
        (self.work / "web" / "calc.js").write_text(CALC)
        (self.work / "web" / "calc.test.js").write_text(OLD_TEST)
        (self.work / "README.md").write_text("app\n")
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "base")
        self.base = git(self.work, "rev-parse", "HEAD")
        self.mirror = Mirror.init(Path(tmp.name) / "mirror.git")
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        self.ledger = Ledger(Path(tmp.name) / "ledger.db")
        self.addCleanup(self.ledger.close)
        self.ledger.create_ticket("t1", "o/r")
        self.use(project())

    def use(self, *projects: TestProject) -> None:
        rules = TestRules(timeout_seconds=60, python=False, projects=projects)
        self.checker = TestChecker(self.mirror, self.ledger, LocalIsolation(), rules)

    def candidate(self, files: Mapping[str, str | None]) -> tuple[str, list[str]]:
        for name, text in files.items():
            if text is None:
                (self.work / name).unlink()
                continue
            (self.work / name).parent.mkdir(parents=True, exist_ok=True)
            (self.work / name).write_text(text)
        git(self.work, "add", "-A")
        patch = subprocess.run(
            ["git", "diff", "--cached", "--binary", self.base], cwd=self.work, capture_output=True, check=True
        ).stdout
        git(self.work, "reset", "-q", "--hard", self.base)
        git(self.work, "clean", "-qfd")
        tree = self.mirror.apply_patch(self.base, patch)
        head = self.mirror.commit(tree, self.base, "c", Identity("g", "g@example.invalid"), when=0)
        return head, [c.path for c in self.mirror.changes(self.base, tree)]

    def check(self, files: Mapping[str, str], kind: str = "fix") -> tuple[Verdict, str, tuple[str, ...]]:
        head, paths = self.candidate(files)
        judgement = self.checker.check("t1", self.base, head, paths, kind)
        return judgement.verdict, " ".join(judgement.reasons), judgement.proving

    def test_a_project_at_the_repository_root(self) -> None:
        for name in ("package.json", "tool.py", "calc.js", "calc.test.js"):
            git(self.work, "mv", f"web/{name}", name)
        git(self.work, "commit", "-q", "-m", "flat")
        self.base = git(self.work, "rev-parse", "HEAD")
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        self.use(project(dir="."))
        fixed = {"calc.js": "export const add = (a, b) => a + b\n", "add.test.js": "check adds calc.js a + b\n"}
        verdict, why, proving = self.check(fixed)
        self.assertIs(verdict, Verdict.PASS, why)
        self.assertEqual(proving, ("add.test.js::adds",))

    def test_the_verify_command_runs_with_the_candidates_tests(self) -> None:
        fixed = {"web/calc.js": "export const add = (a, b) => a + b\n", "web/add.test.js": "check adds calc.js a + b\n"}
        self.use(project(verify="grep -q 'a + b' calc.js && echo typed >> .verified"))
        head, paths = self.candidate(fixed)
        judgement = self.checker.check("t1", self.base, head, paths, "fix")
        self.assertIs(judgement.verdict, Verdict.PASS, judgement.reasons)
        self.assertIs(self.ledger.latest_evidence("t1", head)[("run_record", None)], Verdict.PASS)  # no room at merge
        self.use(project(verify="echo 'calc.js(1): error TS2322' && exit 2"))
        head, paths = self.candidate({**fixed, "web/calc.js": "export const add = (a, b) => b + a\n",
                                      "web/add.test.js": "check adds calc.js b + a\n"})  # fmt: skip
        judgement = self.checker.check("t1", self.base, head, paths, "fix")
        self.assertIs(judgement.verdict, Verdict.FAIL)
        self.assertIn("TS2322", " ".join(judgement.reasons))
        self.assertIs(self.ledger.latest_evidence("t1", head)[("run_record", None)], Verdict.FAIL)

    def test_a_new_test_that_fails_on_the_base_proves_the_fix(self) -> None:
        fixed = {"web/calc.js": "export const add = (a, b) => a + b\n", "web/add.test.js": "check adds calc.js a + b\n"}
        verdict, why, proving = self.check(fixed)
        self.assertIs(verdict, Verdict.PASS, why)
        self.assertEqual(proving, ("web/add.test.js::adds",))

    def test_a_test_that_passes_on_the_base_too_proves_nothing(self) -> None:
        weak = {"web/calc.js": "export const add = (a, b) => a + b\n", "web/add.test.js": "check adds calc.js add\n"}
        verdict, why, _ = self.check(weak)
        self.assertIs(verdict, Verdict.FAIL)
        self.assertIn("no new or changed test fails on the base", why)

    def test_a_test_of_a_module_the_base_lacks_proves_it(self) -> None:
        added = {"web/mul.js": "export const mul = (a, b) => a * b\n", "web/mul.test.js": "check muls mul.js a * b\n"}
        verdict, why, proving = self.check(added, kind="feature")
        self.assertIs(verdict, Verdict.PASS, why)
        self.assertEqual(proving, ("web/mul.test.js::muls",))

    def test_a_related_test_the_change_breaks_is_caught(self) -> None:
        verdict, why, _ = self.check({"web/calc.js": "export const add = (a, b) -- a + b\n"}, kind="refactor")
        self.assertIs(verdict, Verdict.FAIL)
        self.assertIn("web/calc.test.js::zero", why)

    def test_a_new_test_file_the_runner_never_runs_fails_the_candidate(self) -> None:
        # The runner's configuration leaves the second file out: it never runs.
        fixed = {"web/calc.js": "export const add = (a, b) => a + b\n", "web/add.test.js": "check adds calc.js a + b\n",
                 "web/other.test.js": "excluded\ncheck adds calc.js a + b\n"}  # fmt: skip
        verdict, why, _ = self.check(fixed)
        self.assertIs(verdict, Verdict.FAIL)
        self.assertIn("changed test files that were not run: web/other.test.js", why)

    def test_a_report_left_behind_by_the_candidate_is_not_taken(self) -> None:
        # An install step (candidate-controlled in real life) writes a fake passing report and the runner breaks.
        fake = '{"testResults": [{"name": "x", "status": "passed", "assertionResults": [{"fullName": "x"}]}]}'
        self.use(project(install=(f"echo '{fake}' > $HOME/.gate-report-0.json",), command="exit 7; python3 tool.py"))
        verdict, why, _ = self.check({"web/calc.js": "export const add = (a, b) => a + b\n"}, kind="refactor")
        self.assertIs(verdict, Verdict.FAIL)
        self.assertIn("wrote no report (exit 7)", why)

    def test_the_related_tests_run_once_and_dependencies_install_twice(self) -> None:
        log = self.work.parent / "runs.log"
        self.use(project(install=(f"echo install >> {log}",), command=f'printf "%s\\n" "$*" >> {log}; python3 tool.py'))
        fixed = {"web/calc.js": "export const add = (a, b) => a + b\n", "web/add.test.js": "check adds calc.js a + b\n"}
        verdict, why, proving = self.check(fixed)
        self.assertIs(verdict, Verdict.PASS, why)
        lines = log.read_text().splitlines()
        self.assertEqual(lines.count("install"), 2)  # the candidate's room, then the base's (shared with the proof)
        runs = [line for line in lines if line != "install"]
        # The base has nothing to run (the test file is new, nothing fails on the candidate): two runs.
        self.assertEqual(len(runs), 2)
        self.assertIn("calc.js", runs[0].split())  # the candidate: everything related to the change
        for later in runs[1:]:  # the proof: only the changed test file
            self.assertNotIn("calc.js", later.split())
            self.assertIn("add.test.js", later.split())

    def test_deleting_a_file_its_tests_use_is_caught(self) -> None:
        # On the candidate nothing relates to a deleted file; the base finds its tests and they are lost.
        head, paths = self.candidate({"web/calc.js": None, "web/README.txt": "gone\n"})
        judgement = self.checker.check("t1", self.base, head, paths, "refactor")
        self.assertIs(judgement.verdict, Verdict.FAIL)
        self.assertIn("web/calc.test.js::zero", " ".join(judgement.reasons))

    def test_a_test_failing_on_the_base_too_does_not_block(self) -> None:
        (self.work / "web" / "calc.test.js").write_text(OLD_TEST + "check broken calc.js never\n")
        git(self.work, "commit", "-qam", "a failing test on main")
        self.base = git(self.work, "rev-parse", "HEAD")
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        verdict, why, _ = self.check({"web/calc.js": "export const add = (a, b) => a + b // =>\n"}, kind="refactor")
        self.assertIs(verdict, Verdict.PASS, why)
        self.assertIn("1 already failing on the base", why)

    def test_a_failed_install_means_the_tests_could_not_be_collected(self) -> None:
        self.use(project(install=("exit 3",)))
        verdict, why, _ = self.check({"web/calc.js": "export const add = (a, b) => a + b\n"}, kind="refactor")
        self.assertIs(verdict, Verdict.FAIL)
        self.assertIn("'exit 3' failed", why)

    def test_a_change_outside_every_project_runs_no_tests(self) -> None:
        verdict, why, _ = self.check({"README.md": "the app\n"}, kind="refactor")
        self.assertIs(verdict, Verdict.FAIL)
        self.assertIn("no tests were collected", why)

    def test_the_declared_verify_command_is_condition_four(self) -> None:
        self.use(project(verify="test -f .installed && grep -q 'a + b' calc.js"))
        good, _ = self.candidate({"web/calc.js": "export const add = (a, b) => a + b\n"})
        self.assertIs(self.checker.run_record("t1", self.base, good), Verdict.PASS)
        bad, _ = self.candidate({"web/calc.js": "export const add = (a, b) => b - a\n"})
        self.assertIs(self.checker.run_record("t1", self.base, bad), Verdict.FAIL)
        untouched, _ = self.candidate({"README.md": "the app\n"})
        self.assertIs(self.checker.run_record("t1", self.base, untouched), Verdict.PASS)


class OverlayTest(unittest.TestCase):
    def test_the_overlay_never_writes_through_a_link_out_of_the_repository(self) -> None:
        from autopilot.gate.rooms import REPO_DIR, overlay_files
        from autopilot.kernel.interfaces import IsolationError

        room = LocalIsolation().open(Role.EXEC)
        self.addCleanup(room.close)
        room.run(["sh", "-c", f"mkdir -p {REPO_DIR}/web outside && ln -s ../../outside {REPO_DIR}/web/tests"],
                 timeout_seconds=10, stdin=b"")  # fmt: skip
        with self.assertRaises(IsolationError):
            overlay_files(room, {"web/tests/a.test.js": b"x"})
        with self.assertRaises(IsolationError):
            overlay_files(room, {}, ["web/tests/b.js"])
        overlay_files(room, {"web/a.test.js": b"x\n"})
        script = f"cat {REPO_DIR}/web/a.test.js; ls outside | wc -l"
        done = room.run(["sh", "-c", script], timeout_seconds=10, stdin=b"")
        self.assertEqual(done.stdout.split(), [b"x", b"0"])


class ProjectRulesTest(unittest.TestCase):
    def test_javascript_ids_name_their_file(self) -> None:
        self.assertEqual(module_of("apps/web/a.test.ts::menu shows help"), "apps/web/a.test.ts")
        self.assertEqual(module_of("module:apps/web/a.test.ts"), "apps/web/a.test.ts")
        self.assertEqual(module_of("pkg.test_mod.Class.test_x"), "pkg.test_mod")

    def test_javascript_test_files_are_tests(self) -> None:
        paths = ["apps/web/src/__tests__/menu.test.tsx", "apps/api/src/a.service.spec.ts", "apps/web/src/menu.tsx"]
        self.assertEqual(test_paths(paths, "test*.py"), paths[:2])

    def test_only_the_projects_own_changed_files_start_related_tests(self) -> None:
        web = project(dir="apps/web", node="26")
        paths = ["apps/web/src/a.tsx", "apps/web/src/a.css", "apps/api/src/b.ts", "apps/web-old/c.ts"]
        self.assertEqual(web.files(paths), ["src/a.tsx", "src/a.css"])  # a test may import any file
        (entry,) = jsprojects.spec([web], paths, "/opt/ap2/node")
        self.assertEqual((entry["files"], entry["path"]), (["src/a.tsx", "src/a.css"], "/opt/ap2/node/26/bin"))
        self.assertEqual(jsprojects.spec([web], ["apps/api/src/b.ts"], "/n"), [])

    def test_a_declaration_is_checked_strictly(self) -> None:
        ok = {"dir": "apps/web", "tool": "vitest", "command": "node_modules/.bin/vitest", "node": "26"}
        python, (web,) = jsprojects.parse({"python": False, "projects": [ok]}, "t")
        self.assertEqual((python, web.dir, web.tool), (False, "apps/web", "vitest"))
        bad_ones = [{**ok, "dir": "../x"}, {**ok, "dir": "./x"}, {**ok, "dir": "apps/./web"}, {**ok, "tool": "mocha"},
                    {**ok, "node": "latest"}, {**ok, "extra": 1}, {**ok, "install": "npm ci"}, {**ok, "command": " "}]
        for bad in bad_ones:
            with self.subTest(bad=bad), self.assertRaises(ProjectError):
                jsprojects.parse({"projects": [bad]}, "t")
        with self.assertRaises(ProjectError):
            jsprojects.parse({"projects": [ok, ok]}, "t")
        _, (root,) = jsprojects.parse({"python": False, "projects": [{**ok, "dir": "."}]}, "t")
        self.assertTrue(root.owns("src/a.ts"))
        with self.assertRaises(ProjectError):  # the root project owns every path: it is the only one
            jsprojects.parse({"projects": [ok, {**ok, "dir": "."}]}, "t")
        with self.assertRaises(ProjectError):
            jsprojects.parse({"projects": 1}, "t")


if __name__ == "__main__":
    unittest.main()
