"""Declared JavaScript / TypeScript test projects, run in a local stand-in for the execution room.

The project's "tool" is a small Python stand-in that writes the report jest and vitest write
(``testResults[].assertionResults[]``), so the gate's side runs for real without Node.
"""

from __future__ import annotations

import json

import subprocess
import tempfile
import unittest
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

from autopilot.gate import jsprojects
from autopilot.gate.jsprojects import ProjectError, TestProject
from autopilot.gate.mirror import Identity, Mirror
from autopilot.gate.testcheck import TestChecker, TestRules, module_of, test_paths
from autopilot.kernel.interfaces import IsolationError, Role
from autopilot.kernel.ledger import Ledger, Verdict
from autopilot.plugins.isolation_local import LocalIsolation, LocalSandbox
from tests.test_testcheck import CountingIsolation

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
excluded = set(open("exclude.txt").read().split()) if os.path.exists("exclude.txt") else set()  # the "config"
for root, _, names in os.walk("."):
    for name in names:
        if name.endswith(".test.js"):
            path = os.path.join(root, name)[2:]
            text = open(path).read()
            if text.startswith("excluded") or path in excluded:  # left out by the runner's configuration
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


class KeepingIsolation(LocalIsolation):
    """Local rooms whose ``keep`` does what the launcher's does: the prepared tree moves into the cache."""

    def __init__(self, cache: Path) -> None:
        super().__init__()
        self.cache, self.refuse = cache, False
        self.kept: list[str] = []

    def open(self, role: Role) -> LocalSandbox:
        room = super().open(role)
        outer = self

        class Keeping(LocalSandbox):
            def keep(self, key: str) -> None:
                if outer.refuse:
                    raise IsolationError("refused: more than 1 bytes")
                outer.kept.append(key)
                (self.home / ".gate-deps" / key).rename(outer.cache / key)
                for path in [outer.cache / key, *(outer.cache / key).rglob("*")]:  # read-only, like root's copy
                    path.chmod(path.stat().st_mode & 0o555)

        return Keeping(**{f: getattr(room, f) for f in room.__dataclass_fields__})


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

    def check(self, files: Mapping[str, str | None], kind: str = "fix") -> tuple[Verdict, str, tuple[str, ...]]:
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

    def test_a_type_check_that_fails_on_the_base_the_same_way_is_not_the_changes_fault(self) -> None:
        fixed = {"web/calc.js": "export const add = (a, b) => a + b\n", "web/add.test.js": "check adds calc.js a + b\n"}
        self.use(project(verify="echo 'calc.js(1): error TS2322'; exit 2"))  # red on the base as well
        head, paths = self.candidate(fixed)
        judgement = self.checker.check("t1", self.base, head, paths, "fix")
        self.assertIs(judgement.verdict, Verdict.FAIL)
        self.assertTrue(judgement.base_red, judgement.reasons)
        self.assertIn("base branch", judgement.reasons[0])
        self.assertIs(self.ledger.latest_evidence("t1", head)[("run_record", None)], Verdict.FAIL)
        self.assertIs(self.checker.run_record_judged("t1", self.base, head)[1], True)
        # An error the change adds on top of the base's own is the change's: the writer is told.
        more = "grep -q 'a + b' calc.js && echo 'calc.js(2): error TS7006'"
        self.use(project(verify=f"echo 'calc.js(1): error TS2322'; {more}; exit 2"))
        head, paths = self.candidate(fixed)
        judgement = self.checker.check("t1", self.base, head, paths, "fix")
        self.assertIs(judgement.verdict, Verdict.FAIL)
        self.assertFalse(judgement.base_red)
        self.assertIn("TS7006", " ".join(judgement.reasons))
        self.assertIs(self.checker.run_record_judged("t1", self.base, head)[1], False)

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

    def test_an_end_to_end_spec_that_runs_only_against_the_live_site_is_not_a_test_that_was_not_run(self) -> None:
        # app #327 (2026-12-07): the writer added the Playwright spec the e2e rule asks for; the unit runner
        # never runs it (it runs at acceptance, against Dev), and the check sent the candidate back until the
        # writer gave up. A file under the acceptance's e2e_specs is not owed to the unit run.
        fixed = {"web/calc.js": "export const add = (a, b) => a + b\n", "web/add.test.js": "check adds calc.js a + b\n",
                 "web/e2e/flow.spec.js": "excluded\nlive only\n"}  # fmt: skip
        verdict, why, _ = self.check(fixed)
        self.assertIs(verdict, Verdict.FAIL)
        self.assertIn("changed test files that were not run: web/e2e/flow.spec.js", why)
        self.checker.rules = replace(self.checker.rules, live_specs=("web/e2e/**/*.spec.js",))
        verdict, why, _ = self.check(fixed)
        self.assertIs(verdict, Verdict.PASS, why)

    def test_a_live_spec_beside_other_changes_stages_and_runs_nothing_of_its_project(self) -> None:
        # 2026-12-08: an API change with a live Playwright spec under the web app copied the web app's 55,972
        # dependency files twice and ran its unit runner on a spec it never runs. Only the API project runs.
        log = self.work.parent / "site.log"
        site = project(dir="site", install=(f"echo installed >> {log}",), command=f"echo ran >> {log}; exit 1",
                       verify=f"echo verified >> {log}")  # fmt: skip
        self.use(project(), site)
        self.checker.rules = replace(self.checker.rules, live_specs=("site/e2e/**/*.spec.js",))
        fixed = {"web/calc.js": "export const add = (a, b) => a + b\n", "web/add.test.js": "check adds calc.js a + b\n",
                 "site/e2e/flow.spec.js": "live only\n"}  # fmt: skip
        head, paths = self.candidate(fixed)
        judgement = self.checker.check("t1", self.base, head, paths, "fix")
        self.assertIs(judgement.verdict, Verdict.PASS, judgement.reasons)
        self.assertEqual(judgement.proving, ("web/add.test.js::adds",))
        self.assertIs(self.checker.run_record("t1", self.base, head), Verdict.PASS)
        self.assertFalse(log.exists())  # the site project was never installed, run or type-checked

    def test_a_change_no_project_covers_is_deferred_not_failed(self) -> None:
        # app #303 (2026-12-08): the candidate changed only an end-to-end spec; the unit run collected nothing and
        # the ticket went to the owner as "no tests were collected on the candidate".
        log = self.work.parent / "runs.log"
        self.use(project(command=f"echo ran >> {log}; python3 tool.py"))
        self.checker.rules = replace(self.checker.rules, live_specs=("web/e2e/**/*.spec.js",))
        for files in ({"web/e2e/flow.spec.js": "live only\n"}, {"README.md": "app, documented\n"},
                      {"skills/x/SKILL.md": "a skill\n", "web/e2e/flow.spec.js": "live only\n"}):  # fmt: skip
            verdict, why, _ = self.check(files, kind="fix")
            self.assertIs(verdict, Verdict.PASS, why)
            self.assertIn("no configured test project covers the changed paths", why)
        self.assertFalse(log.exists())  # no room ran anything
        evidence = [e.payload for e in self.ledger.events() if e.payload.get("kind") == "test_validity"]
        self.assertTrue(evidence and evidence[-1].get("deferred"))

    def test_a_support_file_of_the_end_to_end_suite_is_never_sent_to_the_unit_runner(self) -> None:
        # A fix forward changed a live spec and the suite's README and fixture beside it: only the spec was taken out
        # of the unit run, the rest went to the web project's runner, which collected nothing ("no tests were
        # collected on the candidate"). Every file under the folder the spec globs fix belongs to the suite.
        log = self.work.parent / "runs.log"
        self.use(project(command=f"echo ran >> {log}; python3 tool.py"))
        self.checker.rules = replace(self.checker.rules, live_specs=("web/tests/e2e/**/*.spec.js",))
        suite = {"web/tests/e2e/flow.spec.js": "live only\n", "web/tests/e2e/README.md": "how to run\n",
                 "web/tests/e2e/fixture.js": "export const user = 1\n", "web/tests/e2e/seed/seed.js": "x\n"}
        for kind in ("fix", "refactor"):
            verdict, why, _ = self.check(suite, kind=kind)
            self.assertIs(verdict, Verdict.PASS, why)
            self.assertNotIn("no tests were collected", why)
            self.assertIn("no configured test project covers the changed paths", why)
        self.assertFalse(log.exists())  # no room ran anything
        # Beside a code change, the code's tests run and prove the fix; the suite's files are not run with them.
        fixed = {**suite, "web/calc.js": "export const add = (a, b) => a + b\n",
                 "web/add.test.js": "check adds calc.js a + b\n"}  # fmt: skip
        verdict, why, proving = self.check(fixed)
        self.assertIs(verdict, Verdict.PASS, why)
        self.assertEqual(proving, ("web/add.test.js::adds",))
        self.assertNotIn("tests/e2e", log.read_text())

    def test_a_spec_glob_that_fixes_a_whole_project_takes_only_the_specs_out_of_its_unit_run(self) -> None:
        # ``web/**/*.spec.js`` fixes the folder ``web/``: that is the project itself, not a folder of the suite.
        self.checker.rules = replace(self.checker.rules, live_specs=("web/**/*.spec.js",))
        verdict, why, _ = self.check({"web/calc.js": "export const add = (a, b) => a + b\n"}, kind="fix")
        self.assertIs(verdict, Verdict.FAIL)
        self.assertNotIn("no configured test project covers", why)

    def test_a_fix_forward_needs_no_test_that_fails_on_the_base_but_every_test_must_still_pass(self) -> None:
        weak = {"web/calc.js": "export const add = (a, b) => a + b\n", "web/add.test.js": "check adds calc.js add\n"}
        head, paths = self.candidate(weak)
        judgement = self.checker.check("t1", self.base, head, paths, "fix", needs_proof=False)
        self.assertIs(judgement.verdict, Verdict.PASS, judgement.reasons)
        detail = [e.payload for e in self.ledger.events() if e.payload.get("kind") == "test_validity"][-1]
        self.assertIs(detail["needs_proof"], False)
        # Waiving the proof never waives a regression.
        head, paths = self.candidate({"web/calc.js": "export const add = (a, b) -- a + b\n"})
        judgement = self.checker.check("t1", self.base, head, paths, "fix", needs_proof=False)
        self.assertIs(judgement.verdict, Verdict.FAIL)
        self.assertIn("web/calc.test.js::zero", " ".join(judgement.reasons))
        # Without the waiver the same weak test is still refused.
        head, paths = self.candidate(weak)
        self.assertIs(self.checker.check("t1", self.base, head, paths, "fix").verdict, Verdict.FAIL)

    def test_code_outside_every_project_is_deferred_not_a_dead_end(self) -> None:
        # No declared runner covers it: a local run could only say "no tests were collected", and a fix ticket
        # would then also miss its proving test, forever. The required CI checks and the reviews judge it.
        for files in ({"scripts/deploy.sh": "#!/bin/sh\necho deploy\n"},
                      {"packages/shared/a.js": "export const x = 1\n"}, {"package-lock.json": "{}\n"}):  # fmt: skip
            for kind in ("fix", "refactor"):
                verdict, why, _ = self.check(files, kind=kind)
                self.assertIs(verdict, Verdict.PASS, (files, kind, why))
                self.assertNotIn("no tests were collected", why)
                self.assertIn("deferred to the acceptance run and the required CI checks", why)

    def test_a_change_in_a_project_with_no_collected_tests_still_fails(self) -> None:
        verdict, why, _ = self.check({"web/calc.js": "export const add = (a, b) => a + b\n"}, kind="fix")
        self.assertIs(verdict, Verdict.FAIL)
        self.assertNotIn("no configured test project covers", why)

    def test_a_report_left_behind_by_the_candidate_is_not_taken(self) -> None:
        # An install step (candidate-controlled in real life) writes a fake passing report and the runner breaks.
        fake = '{"testResults": [{"name": "x", "status": "passed", "assertionResults": [{"fullName": "x"}]}]}'
        self.use(project(install=(f"echo '{fake}' > $HOME/.gate-report-0.json",), command="exit 7; python3 tool.py"))
        verdict, why, _ = self.check({"web/calc.js": "export const add = (a, b) => a + b\n"}, kind="refactor")
        self.assertIs(verdict, Verdict.FAIL)
        self.assertIn("wrote no report (exit 7)", why)

    def test_a_change_with_test_files_runs_only_those_and_dependencies_install_twice(self) -> None:
        # The owner, 2026-12-08: the tests related to 20+ changed files took 20-31 minutes over three runs; the
        # change's own test files carry the proof, CI runs everything.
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
        self.assertIn("--runTestsByPath", runs[0].split())  # the candidate: its own test file, by path
        for each in runs:  # the candidate and the proof: only the changed test file, never the related code
            self.assertNotIn("calc.js", each.split())
            self.assertIn("add.test.js", each.split())

    def test_a_deleted_test_file_beside_a_code_change_still_runs_the_related_tests(self) -> None:
        # Review of 7250d65: a deleted test is no test of the candidate's; the edited code's tests must still run.
        log = self.work.parent / "runs.log"
        self.use(project(command=f'printf "%s\\n" "$*" >> {log}; python3 tool.py'))
        (self.work / "web" / "old.test.js").write_text("check old calc.js =>\n")
        git(self.work, "add", "-A")
        git(self.work, "commit", "-qm", "an old test")
        self.base = git(self.work, "rev-parse", "HEAD")
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        verdict, why, _ = self.check({"web/calc.js": "export const add = (a, b) -- a + b\n", "web/old.test.js": None},
                                     kind="refactor")  # fmt: skip
        self.assertIs(verdict, Verdict.FAIL)
        self.assertIn("web/calc.test.js::zero", why)  # the broken code is caught
        self.assertIn("--findRelatedTests", log.read_text().splitlines()[0].split())

    def test_an_edited_test_file_runs_alone_in_all_three_runs(self) -> None:
        # 2026-12-08: the base ran the tests related to the changed code while the candidate ran only its own test
        # file, so a related test the candidate never ran counted as lost.
        log = self.work.parent / "runs.log"
        self.use(project(command=f'printf "%s\\n" "$*" >> {log}; python3 tool.py'))
        (self.work / "web" / "other.test.js").write_text("check sub calc.js =>\n")  # related to calc.js, passes
        git(self.work, "add", "-A")
        git(self.work, "commit", "-qm", "another test")
        self.base = git(self.work, "rev-parse", "HEAD")
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        verdict, why, _ = self.check({"web/calc.js": "export const add = (a, b) => a + b\n",
                                      "web/calc.test.js": OLD_TEST + "check adds calc.js a + b\n"})  # fmt: skip
        self.assertIs(verdict, Verdict.PASS, why)
        runs = log.read_text().splitlines()
        self.assertEqual(len(runs), 3)  # the candidate, the base, the proof
        for each in runs:
            self.assertIn("--runTestsByPath", each.split())
            self.assertNotIn("other.test.js", each.split())

    def test_a_deleted_file_beside_an_edited_test_keeps_the_related_tests_in_all_three_runs(self) -> None:
        # 2026-12-08: the base found the deleted file's tests by relation, the candidate ran only its own test file,
        # and the tests it never ran counted as lost.
        log = self.work.parent / "runs.log"
        self.use(project(command=f'printf "%s\\n" "$*" >> {log}; python3 tool.py'))
        (self.work / "web" / "notes.txt").write_text("old notes\n")
        (self.work / "web" / "calc.test.js").write_text(OLD_TEST + "// see notes.txt\n")
        git(self.work, "add", "-A")
        git(self.work, "commit", "-qm", "notes")
        self.base = git(self.work, "rev-parse", "HEAD")
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        verdict, why, _ = self.check({"web/calc.js": "export const add = (a, b) => a + b\n", "web/notes.txt": None,
                                      "web/add.test.js": "check adds calc.js a + b\n"})  # fmt: skip
        self.assertIs(verdict, Verdict.PASS, why)
        for each in log.read_text().splitlines():
            self.assertIn("--findRelatedTests", each.split())

    def test_a_refactor_that_drops_a_test_from_the_runners_config_is_caught(self) -> None:
        # 2026-12-09 review (SPEC §4.1: a change to the configuration so that tests are not collected, the run
        # still green): with no test file changed the base ran nothing, so nothing could count as lost.
        (self.work / "web" / "other.test.js").write_text("check sub calc.js =>\n")
        git(self.work, "add", "-A")
        git(self.work, "commit", "-qm", "another test")
        self.base = git(self.work, "rev-parse", "HEAD")
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        verdict, why, _ = self.check({"web/calc.js": "export const add = (a, b) => a * b\n",
                                      "web/exclude.txt": "calc.test.js\n"}, kind="refactor")  # fmt: skip
        self.assertIs(verdict, Verdict.FAIL)
        self.assertIn("web/calc.test.js::zero", why)  # lost: it passed on the base

    def test_a_change_without_test_files_runs_the_related_tests(self) -> None:
        log = self.work.parent / "runs.log"
        self.use(project(command=f'printf "%s\\n" "$*" >> {log}; python3 tool.py'))
        verdict, why, _ = self.check({"web/calc.js": "export const add = (a, b) -- a + b\n"}, kind="refactor")
        self.assertIs(verdict, Verdict.FAIL)
        self.assertIn("web/calc.test.js::zero", why)  # an existing test the refactor breaks is still caught
        first = log.read_text().splitlines()[0].split()  # the candidate's run; a later proof may name test files
        self.assertIn("--findRelatedTests", first)
        self.assertIn("calc.js", first)

    def test_dependencies_come_from_the_cache_filled_from_the_base_only(self) -> None:
        log, cache = self.work.parent / "runs.log", self.work.parent / "cache"
        cache.mkdir()
        install = (f"echo install >> {log}", "mkdir -p node_modules/.bin && echo $PWD > node_modules/where")
        rooms = KeepingIsolation(cache)
        # The test run writes into node_modules, as vite and eslint do: the room's copy must be writable.
        command = "echo run > node_modules/.bin/cache-of-the-tool && python3 tool.py"
        cached = project(install=install, command=command, cache_inputs=("package.json", "patches/*"))
        rules = TestRules(timeout_seconds=60, python=False, projects=(cached,), deps_cache=str(cache))
        self.checker = TestChecker(self.mirror, self.ledger, rooms, rules)
        fixed = {"web/calc.js": "export const add = (a, b) => a + b\n", "web/add.test.js": "check adds calc.js a + b\n"}
        verdict, why, _ = self.check(fixed)
        self.assertIs(verdict, Verdict.PASS, why)
        self.assertEqual(log.read_text().splitlines(), ["install"])  # once, in the base's install-only room
        self.assertEqual(len(rooms.kept), 1)
        self.assertTrue((cache / rooms.kept[0] / "node_modules" / "where").is_file())
        verdict, why, _ = self.check(fixed)  # a second look: nothing installed at all
        self.assertIs(verdict, Verdict.PASS, why)
        self.assertEqual(log.read_text().splitlines(), ["install"])
        # A candidate that changes what the install reads gets its own install, and the cache stays the base's.
        changed = {**fixed, "web/patches/x.patch": "+1\n"}
        verdict, why, _ = self.check(changed)
        self.assertIs(verdict, Verdict.PASS, why)
        self.assertEqual(log.read_text().splitlines(), ["install"] * 2)
        self.assertEqual(len(rooms.kept), 1)
        # A broken cache tree is not fatal: the room installs.
        (cache / rooms.kept[0] / "node_modules" / "where").chmod(0)
        verdict, why, _ = self.check(fixed)
        self.assertIs(verdict, Verdict.PASS, why)
        self.assertGreater(len(log.read_text().splitlines()), 2)

    def test_a_tree_that_could_not_be_kept_is_not_tried_on_every_check(self) -> None:
        log, cache = self.work.parent / "runs.log", self.work.parent / "cache"
        cache.mkdir()
        rooms = KeepingIsolation(cache)
        rooms.refuse = True
        install = (f"echo install >> {log}", "mkdir -p node_modules")
        rules = TestRules(timeout_seconds=60, python=False, deps_cache=str(cache),
                          projects=(project(install=install, cache_inputs=("package.json",)),))  # fmt: skip
        self.checker = TestChecker(self.mirror, self.ledger, rooms, rules)
        fixed = {"web/calc.js": "export const add = (a, b) => a + b\n", "web/add.test.js": "check adds calc.js a + b\n"}
        for _ in range(2):
            verdict, why, _ = self.check(fixed)
            self.assertIs(verdict, Verdict.PASS, why)
        # The first check: the warm-up room, the candidate's and the base's; the second: no warm-up, and the base's
        # side comes from the results of the first (the same base, the same test files).
        self.assertEqual(log.read_text().splitlines(), ["install"] * 4)

    def test_a_workspace_with_more_than_one_node_modules_is_cached(self) -> None:
        cache = self.work.parent / "cache"
        cache.mkdir()
        rooms = KeepingIsolation(cache)
        install = ("mkdir -p node_modules packages/a/node_modules && touch packages/a/node_modules/marker",)
        rules = TestRules(timeout_seconds=60, python=False, deps_cache=str(cache),
                          projects=(project(install=install, cache_inputs=("package.json",)),))  # fmt: skip
        self.checker = TestChecker(self.mirror, self.ledger, rooms, rules)
        verdict, why, _ = self.check({"web/calc.js": "export const add = (a, b) => a + b\n",
                                      "web/add.test.js": "check adds calc.js a + b\n"})  # fmt: skip
        self.assertIs(verdict, Verdict.PASS, why)
        self.assertEqual(len(rooms.kept), 1)
        kept_dir = cache / rooms.kept[0]
        self.assertTrue((kept_dir / "node_modules").is_dir())
        self.assertTrue((kept_dir / "packages/a/node_modules/marker").is_file())
        self.assertEqual(json.loads((kept_dir / ".gate-deps-manifest.json").read_text()),
                         ["node_modules", "packages/a/node_modules"])

    def test_the_cache_key_follows_the_inputs_only(self) -> None:
        cached = project(cache_inputs=("package.json", "patches/*"))
        files = {"web/package.json": "a", "web/src/x.js": "b", "web/patches/p/q.patch": "c", "other/package.json": "d"}
        key = cached.deps_key(files)
        self.assertEqual(key, cached.deps_key({**files, "web/src/x.js": "changed", "other/package.json": "e"}))
        self.assertNotEqual(key, cached.deps_key({**files, "web/patches/p/q.patch": "changed"}))
        self.assertNotEqual(key, project(cache_inputs=("package.json", "patches/*"), node="26").deps_key(files))
        self.assertEqual(project().deps_key(files), "")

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

    def test_a_base_with_a_failing_test_is_run_again_for_the_next_check_without_test_changes(self) -> None:
        # Without changed test files the proof's cache key is the base run's own: the proof's looser rule (failing
        # is expected there) must not keep a base run with a failure in it after all.
        (self.work / "web" / "calc.test.js").write_text(OLD_TEST + "check broken calc.js never\n")
        git(self.work, "commit", "-qam", "a failing test on main")
        self.base = git(self.work, "rev-parse", "HEAD")
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        rooms = CountingIsolation()
        self.checker = TestChecker(self.mirror, self.ledger, rooms, self.checker.rules)
        for _ in range(2):
            before = rooms.opened
            verdict, why, _ = self.check({"web/calc.js": "export const add = (a, b) => a + b // =>\n"},
                                         kind="refactor")  # fmt: skip
            self.assertIs(verdict, Verdict.PASS, why)
            self.assertEqual(rooms.opened - before, 2)  # the candidate's room and the base's, every time

    def test_a_failed_install_means_the_tests_could_not_be_collected(self) -> None:
        self.use(project(install=("exit 3",)))
        verdict, why, _ = self.check({"web/calc.js": "export const add = (a, b) => a + b\n"}, kind="refactor")
        self.assertIs(verdict, Verdict.FAIL)
        self.assertIn("'exit 3' failed", why)

    def test_a_change_outside_every_project_runs_no_tests(self) -> None:
        verdict, why, _ = self.check({"README.md": "the app\n"}, kind="refactor")
        self.assertIs(verdict, Verdict.PASS)  # none run, and none owed: acceptance and CI decide (2026-12-08)
        self.assertIn("deferred to the acceptance run", why)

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
        self.assertEqual(entry["mode"], "related")
        with_test = [*paths, "apps/web/src/a.test.tsx"]
        self.assertEqual(jsprojects.spec([web], with_test, "/n")[0]["mode"], "related")  # base and mixed runs
        (own,) = jsprojects.spec([web], with_test, "/opt/ap2/node", own_tests=["apps/web/src/a.test.tsx"])
        self.assertEqual((own["mode"], own["files"]), ("tests", ["src/a.test.tsx"]))  # the candidate's own tests
        self.assertEqual(jsprojects.spec([web], ["apps/api/src/b.ts"], "/n"), [])

    def test_a_declaration_is_checked_strictly(self) -> None:
        ok = {"dir": "apps/web", "tool": "vitest", "command": "node_modules/.bin/vitest", "node": "26"}
        python, (web,) = jsprojects.parse({"python": False, "projects": [ok]}, "t")
        self.assertEqual((python, web.dir, web.tool), (False, "apps/web", "vitest"))
        bad_ones = [{**ok, "dir": "../x"}, {**ok, "dir": "./x"}, {**ok, "dir": "apps/./web"}, {**ok, "tool": "mocha"},
                    {**ok, "node": "latest"}, {**ok, "extra": 1}, {**ok, "install": "npm ci"}, {**ok, "command": " "},
                    {**ok, "cache_inputs": ["package.json"]}, {**ok, "install": ["i"], "cache_inputs": ["../x"]},
                    {**ok, "install": ["i"], "cache_inputs": "package.json"}]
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
