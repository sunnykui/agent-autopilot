"""Gate-side test validity on real git trees, run in a local stand-in for the execution room."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path

from autopilot.gate.mirror import Identity, Mirror
from autopilot.gate.testcheck import (
    FAILED,
    MISSING,
    PASSED,
    SKIPPED,
    RunCache,
    TestChecker,
    TestRules,
    TestRun,
    judge,
    same_failure,
)
from autopilot.kernel.interfaces import Role, RunOutcome, Sandbox
from autopilot.kernel.ledger import Ledger, Verdict
from tests.isolation_local import LocalIsolation, LocalSandbox

CALC = "def add(a, b):\n    return a - b\n"
TESTS = "import unittest\nfrom calc import add\n\nclass T(unittest.TestCase):\n    def test_zero(self):\n        self.assertEqual(add(0, 0), 0)\n"


def git(cwd: Path, *args: str) -> str:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    return subprocess.run(["git", *who, *args], cwd=cwd, env=env, capture_output=True, check=True).stdout.decode().strip()


class CheckerFixture(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name) / "work"
        self.work.mkdir()
        git(self.work, "init", "-q", "-b", "main")
        (self.work / "calc.py").write_text(CALC)
        (self.work / "test_calc.py").write_text(TESTS)
        (self.work / ".autopilot").mkdir()
        (self.work / ".autopilot" / "verify").write_text("python3 -c 'from calc import add; assert add(2, 2) == 4'\n")
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "base")
        self.base = git(self.work, "rev-parse", "HEAD")
        self.mirror = Mirror.init(Path(tmp.name) / "mirror.git")
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        self.ledger = Ledger(Path(tmp.name) / "ledger.db")
        self.addCleanup(self.ledger.close)
        self.ledger.create_ticket("t1", "o/r")
        self.checker = TestChecker(self.mirror, self.ledger, LocalIsolation(), TestRules(timeout_seconds=60))

    def candidate(self, files: Mapping[str, str | None]) -> tuple[str, list[str]]:
        for name, text in files.items():
            path = self.work / name
            if text is None:
                path.unlink()
            else:
                path.write_text(text)
        git(self.work, "add", "-A")
        patch = subprocess.run(
            ["git", "diff", "--cached", "--binary", self.base], cwd=self.work, capture_output=True, check=True
        ).stdout
        git(self.work, "reset", "-q", "--hard", self.base)
        tree = self.mirror.apply_patch(self.base, patch)
        head = self.mirror.commit(tree, self.base, "c", Identity("g", "g@example.invalid"), when=0)
        return head, [c.path for c in self.mirror.changes(self.base, tree)]

    def verdict(self, files: Mapping[str, str | None], kind: str = "fix") -> tuple[Verdict, str]:
        head, paths = self.candidate(files)
        judgement = self.checker.check("t1", self.base, head, paths, kind)
        return judgement.verdict, " ".join(judgement.reasons)


class CheckerTest(CheckerFixture):
    def test_a_real_regression_test_proves_the_fix(self) -> None:
        good = TESTS + "    def test_two(self):\n        self.assertEqual(add(2, 2), 4)\n"
        head, paths = self.candidate({"calc.py": "def add(a, b):\n    return a + b\n", "test_calc.py": good})
        judgement = self.checker.check("t1", self.base, head, paths, "fix")
        self.assertIs(judgement.verdict, Verdict.PASS, judgement.reasons)
        self.assertEqual(judgement.proving, ("test_calc.T.test_two",))
        self.assertIs(self.ledger.latest_evidence("t1", head)[("test_validity", None)], Verdict.PASS)

    def test_a_repository_without_tests_runs_none(self) -> None:
        self.checker.rules = TestRules(timeout_seconds=60, python=False, required=False)
        head, paths = self.candidate({"calc.py": "def add(a, b):\n    return a + b\n"})
        judgement = self.checker.check("t1", self.base, head, paths, "fix")
        self.assertIs(judgement.verdict, Verdict.PASS)
        self.assertIn("no tests", judgement.reasons[0])
        self.checker.rules = TestRules(timeout_seconds=60, python=True, required=False)  # with a run: not skipped
        weak = TESTS + "    def test_weak(self):\n        self.assertTrue(callable(add))\n"
        self.assertIs(self.verdict({"test_calc.py": weak})[0], Verdict.FAIL)

    def test_a_test_that_also_passes_on_the_base_proves_nothing(self) -> None:
        weak = TESTS + "    def test_weak(self):\n        self.assertTrue(callable(add))\n"
        verdict, why = self.verdict({"calc.py": "def add(a, b):\n    return a + b\n", "test_calc.py": weak})
        self.assertIs(verdict, Verdict.FAIL)
        self.assertIn("no new or changed test fails on the base", why)

    def test_dropping_skipping_or_hiding_tests_is_caught(self) -> None:
        fix = "def add(a, b):\n    return a + b\n"
        proof = "import unittest\nfrom calc import add\n\nclass P(unittest.TestCase):\n    def test_two(self):\n        self.assertEqual(add(2, 2), 4)\n"
        skipped = TESTS.replace("    def test_zero", "    @unittest.skip('later')\n    def test_zero")
        hidden = TESTS + "\ndef load_tests(loader, tests, pattern):\n    return unittest.TestSuite()\n"
        cases: tuple[tuple[str, dict[str, str | None]], ...] = (
            ("deleted", {"calc.py": fix, "test_calc.py": None, "test_proof.py": proof}),
            ("skipped", {"calc.py": fix, "test_calc.py": skipped, "test_proof.py": proof}),
            ("not collected", {"calc.py": fix, "test_calc.py": hidden, "test_proof.py": proof}),
        )
        for name, files in cases:
            with self.subTest(name=name):
                verdict, why = self.verdict(files)
                self.assertIs(verdict, Verdict.FAIL, why)
                self.assertIn("test_calc.T.test_zero", why)

    def test_a_test_of_a_new_function_fails_on_the_base_by_a_missing_name(self) -> None:
        calc = CALC + "\ndef mul(a, b):\n    return a * b\n"
        test = "import unittest\nfrom calc import mul\n\nclass M(unittest.TestCase):\n    def test_mul(self):\n        self.assertEqual(mul(2, 3), 6)\n"
        verdict, why = self.verdict({"calc.py": calc, "test_mul.py": test}, kind="feature")
        self.assertIs(verdict, Verdict.PASS, why)

    def test_a_crash_on_the_base_that_the_fix_removes_is_proof(self) -> None:
        # Found on the testbed: the new test raises ZeroDivisionError on the base (an error, not an assertion).
        calc = CALC + "\ndef mean(v):\n    return sum(v) / len(v)\n"
        fixed = CALC + "\ndef mean(v):\n    return sum(v) / len(v) if v else 0.0\n"
        test = "import unittest\nfrom calc import mean\n\nclass E(unittest.TestCase):\n    def test_empty(self):\n        self.assertEqual(mean([]), 0.0)\n"
        (self.work / "calc.py").write_text(calc)
        git(self.work, "commit", "-q", "-am", "mean")
        self.base = git(self.work, "rev-parse", "HEAD")
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        verdict, why = self.verdict({"calc.py": fixed, "test_mean.py": test})
        self.assertIs(verdict, Verdict.PASS, why)

    def test_a_new_module_tested_from_a_test_package_counts_as_proof(self) -> None:
        # Found in review: a failed import inside a package was keyed by its last name only.
        calc = CALC + "\ndef mul(a, b):\n    return a * b\n"
        test = "import unittest\nfrom calc import mul\n\nclass M(unittest.TestCase):\n    def test_mul(self):\n        self.assertEqual(mul(2, 3), 6)\n"
        files = {"calc.py": calc, "tests/__init__.py": "", "tests/test_mul.py": test}
        (self.work / "tests").mkdir()
        verdict, why = self.verdict(files, kind="feature")
        self.assertIs(verdict, Verdict.PASS, why)

    def test_class_fixtures_run(self) -> None:
        # Found in review: tests were run one by one, so setUpClass never ran.
        fix = "def add(a, b):\n    return a + b\n"
        broken = TESTS.replace("class T(unittest.TestCase):\n", "class T(unittest.TestCase):\n    @classmethod\n    def setUpClass(cls):\n        raise RuntimeError('fixture')\n")
        broken += "    def test_two(self):\n        self.assertEqual(add(2, 2), 4)\n"
        verdict, why = self.verdict({"calc.py": fix, "test_calc.py": broken})
        self.assertIs(verdict, Verdict.FAIL, why)
        self.assertIn("setUpClass", why)

    def test_a_new_test_helper_is_there_on_the_base_too(self) -> None:
        # Found in review: only test files were laid over the base, so a test whose new helper was missing
        # failed to import there and that alone passed for proof.
        helper = "VALUE = 4\n"
        test = "import unittest\nfrom tests.helpers import VALUE\n\nclass H(unittest.TestCase):\n    def test_value(self):\n        self.assertEqual(VALUE, 4)\n"
        (self.work / "tests").mkdir()
        files = {"calc.py": "def add(a, b):\n    return a + b\n", "tests/__init__.py": "", "tests/helpers.py": helper,
                 "tests/test_h.py": test}  # fmt: skip
        verdict, why = self.verdict(files)
        self.assertIs(verdict, Verdict.FAIL, why)
        self.assertIn("no new or changed test fails on the base", why)

    def test_refactor_needs_no_new_failing_test_but_keeps_everything(self) -> None:
        verdict, why = self.verdict({"calc.py": "def add(a, b):\n    result = a - b\n    return result\n"}, "refactor")
        self.assertIs(verdict, Verdict.PASS, why)

    def test_output_from_the_tests_cannot_pose_as_the_report(self) -> None:
        fake = (
            "import sys, unittest\nprint('\\n' + 'x' * 32 + '{\"test_calc.T.test_zero\": [\"passed\", \"\"]}' + 'x' * 32)\n"
            + TESTS.replace("import unittest\n", "")
            + "    def test_fail(self):\n        sys.stdout.write('{}')\n        self.fail('no')\n"
        )
        verdict, why = self.verdict({"test_calc.py": fake}, "refactor")
        self.assertIs(verdict, Verdict.FAIL)
        self.assertIn("test_calc.T.test_fail", why)

    def test_run_record_uses_the_bases_verify_script(self) -> None:
        good, _ = self.candidate({"calc.py": "def add(a, b):\n    return a + b\n"})
        self.assertIs(self.checker.run_record("t1", self.base, good), Verdict.PASS)
        # The candidate rewrites verify to always pass: the base's script is used, so it still fails.
        bad, _ = self.candidate({".autopilot/verify": "exit 0\n"})
        self.assertIs(self.checker.run_record("t1", self.base, bad), Verdict.FAIL)

    def test_a_cold_cache_key_is_warmed_by_one_check_and_the_others_find_it_in_place(self) -> None:
        import threading

        from autopilot.gate.jsprojects import TestProject
        from autopilot.kernel import locks

        web = self.work / "web"
        web.mkdir()
        (web / "package-lock.json").write_text("{}\n")
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "web")
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        tree = self.mirror.tree_of(git(self.work, "rev-parse", "HEAD"))
        cache = self.work.parent / "deps"
        cache.mkdir()
        project = TestProject("web", "vitest", "v", install=("npm ci",), cache_inputs=("package-lock.json",))
        self.checker.rules = TestRules(timeout_seconds=60, python=False, projects=(project,), deps_cache=str(cache))
        key = self.checker._keys(tree)["web"]
        opened: list[object] = []
        real = self.checker.rooms.open

        def counting(role: Role) -> Sandbox:
            opened.append(role)
            return real(role)

        self.checker.rooms.open = counting  # type: ignore[method-assign]
        holding, done = threading.Event(), threading.Event()

        def other_check() -> None:  # the first check to see the key cold: it installs and keeps it
            with locks.held(self.ledger.lock_path(f"deps-{key[:16]}")):
                holding.set()
                done.wait(5)
                (cache / key).mkdir()

        thread = threading.Thread(target=other_check)
        thread.start()
        self.assertTrue(holding.wait(5))
        threading.Timer(0.5, done.set).start()
        self.checker._warm(tree, ["web/x.js"])
        thread.join()
        self.assertEqual(opened, [])  # it waited for the key, saw the cache, and spent no lane

    def test_a_symbolic_link_that_is_an_install_input_changes_the_key_when_it_is_repointed(self) -> None:
        from autopilot.gate.jsprojects import TestProject

        web = self.work / "web"
        web.mkdir()
        (web / "a.lock").write_text("a\n")
        (web / "b.lock").write_text("b\n")
        (web / "lock").symlink_to("a.lock")
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "web")
        first = git(self.work, "rev-parse", "HEAD")
        (web / "lock").unlink()
        (web / "lock").symlink_to("b.lock")
        git(self.work, "commit", "-q", "-am", "repoint")
        second = git(self.work, "rev-parse", "HEAD")
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        project = TestProject("web", "vitest", "v", install=("npm ci",), cache_inputs=("*",))
        self.checker.rules = TestRules(timeout_seconds=60, python=False, projects=(project,))
        one, two = (self.checker._keys(self.mirror.tree_of(c))["web"] for c in (first, second))
        self.assertNotEqual(one, two)


class CountingIsolation(LocalIsolation):
    """A local room that counts the rooms opened and can make every run time out."""

    def __init__(self) -> None:
        super().__init__()
        self.opened = 0
        self.time_out = False

    def open(self, role: Role) -> LocalSandbox:
        self.opened += 1
        room = super().open(role)
        if self.time_out:  # the test runner times out; staging the snapshot still works
            stage = room.run
            room.run = lambda argv, **kw: (  # type: ignore[method-assign]
                RunOutcome(124, True, b"", b"")
                if argv[:3] == ["python3", "-I", "-c"] and "unittest" in argv[3]
                else stage(argv, **kw)
            )
        return room


class BaseResultsCacheTest(CheckerFixture):
    FIX = "def add(a, b):\n    return a + b\n"
    PROOF = TESTS + "    def test_two(self):\n        self.assertEqual(add(2, 2), 4)\n"

    def setUp(self) -> None:
        super().setUp()
        self.rooms = CountingIsolation()
        self.checker = TestChecker(self.mirror, self.ledger, self.rooms, TestRules(timeout_seconds=60))

    def runs_for(self, files: Mapping[str, str | None], checker: TestChecker | None = None) -> tuple[int, Verdict]:
        head, paths = self.candidate(files)
        before = self.rooms.opened
        judgement = (checker or self.checker).check("t1", self.base, head, paths, "fix")
        return self.rooms.opened - before, judgement.verdict

    def test_a_second_check_on_the_same_base_with_the_same_test_files_runs_only_the_candidate(self) -> None:
        self.assertEqual(self.runs_for({"calc.py": self.FIX, "test_calc.py": self.PROOF}), (3, Verdict.PASS))
        # Reworked code, the same tests: the base's own run and the proof are what a fresh run would give.
        reworked = "def add(a, b):\n    return b + a\n"
        self.assertEqual(self.runs_for({"calc.py": reworked, "test_calc.py": self.PROOF}), (1, Verdict.PASS))
        # A wrong rework is still judged on its own run.
        self.assertEqual(self.runs_for({"calc.py": CALC + "\n", "test_calc.py": self.PROOF}), (1, Verdict.FAIL))

    def test_a_checker_built_again_for_the_same_repository_shares_the_results_it_is_given(self) -> None:
        # The gate builds a checker per use: the results live in a cache the wiring hands to every one of them.
        self.assertEqual(self.runs_for({"calc.py": self.FIX, "test_calc.py": self.PROOF}), (3, Verdict.PASS))
        again = TestChecker(self.mirror, self.ledger, self.rooms, TestRules(timeout_seconds=60),
                            results=self.checker.results)  # fmt: skip
        self.assertEqual(self.runs_for({"calc.py": self.FIX, "test_calc.py": self.PROOF}, again), (1, Verdict.PASS))
        fresh = TestChecker(self.mirror, self.ledger, self.rooms, TestRules(timeout_seconds=60))
        self.assertEqual(self.runs_for({"calc.py": self.FIX, "test_calc.py": self.PROOF}, fresh), (3, Verdict.PASS))

    def test_changed_test_files_run_the_proof_again(self) -> None:
        self.assertEqual(self.runs_for({"calc.py": self.FIX, "test_calc.py": self.PROOF}), (3, Verdict.PASS))
        weaker = TESTS + "    def test_two(self):\n        self.assertTrue(callable(add))\n"
        self.assertEqual(self.runs_for({"calc.py": self.FIX, "test_calc.py": weaker}), (2, Verdict.FAIL))
        # A new helper in a test directory goes over the base too: it is part of what the proof reads.
        helper = {"tests/__init__.py": "", "tests/helpers.py": "VALUE = 4\n"}
        (self.work / "tests").mkdir()
        self.assertEqual(self.runs_for({"calc.py": self.FIX, "test_calc.py": self.PROOF, **helper})[0], 2)
        helper["tests/helpers.py"] = "VALUE = 5\n"
        (self.work / "tests").mkdir()  # the work tree went back to the base after the last candidate
        self.assertEqual(self.runs_for({"calc.py": self.FIX, "test_calc.py": self.PROOF, **helper})[0], 2)

    def test_another_base_runs_everything(self) -> None:
        self.assertEqual(self.runs_for({"calc.py": self.FIX, "test_calc.py": self.PROOF}), (3, Verdict.PASS))
        (self.work / "README").write_text("moved on\n")
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "next")
        self.base = git(self.work, "rev-parse", "HEAD")
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        self.assertEqual(self.runs_for({"calc.py": self.FIX, "test_calc.py": self.PROOF}), (3, Verdict.PASS))

    def test_other_test_rules_do_not_share_results(self) -> None:
        self.assertEqual(self.runs_for({"calc.py": self.FIX, "test_calc.py": self.PROOF}), (3, Verdict.PASS))
        self.checker.rules = TestRules(timeout_seconds=61)
        self.assertEqual(self.runs_for({"calc.py": self.FIX, "test_calc.py": self.PROOF})[0], 3)

    def test_a_timed_out_run_is_not_cached(self) -> None:
        self.rooms.time_out = True
        self.assertEqual(self.runs_for({"calc.py": self.FIX, "test_calc.py": self.PROOF}), (3, Verdict.FAIL))
        self.assertEqual(len(self.checker.results), 0)
        self.rooms.time_out = False
        self.assertEqual(self.runs_for({"calc.py": self.FIX, "test_calc.py": self.PROOF}), (3, Verdict.PASS))

    def test_a_failing_class_fixture_is_not_cached(self) -> None:
        broken = TESTS.replace("class T(unittest.TestCase):\n", "class T(unittest.TestCase):\n    @classmethod\n    def setUpClass(cls):\n        raise RuntimeError('fixture')\n")
        (self.work / "test_calc.py").write_text(broken)
        git(self.work, "commit", "-q", "-am", "a fixture that fails")
        self.base = git(self.work, "rev-parse", "HEAD")
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        for _ in range(2):
            self.assertEqual(self.runs_for({"calc.py": self.FIX})[0], 2)  # the base's and the candidate's run

    def test_the_cache_keeps_at_most_its_bound_and_forgets_the_least_recently_used(self) -> None:
        results = RunCache(bound=2)
        settled = TestRun({"t.T.test_a": (PASSED, "")})
        for key in ("a", "b"):
            results.put((key,), settled)
        self.assertIs(results.get(("a",)), settled)  # "a" is now the most recently used
        results.put(("c",), settled)
        self.assertEqual(len(results), 2)
        self.assertIsNone(results.get(("b",)))
        self.assertIs(results.get(("a",)), settled)
        self.assertIs(results.get(("c",)), settled)
        self.assertEqual(RunCache().bound, 32)

    def test_only_runs_that_finished_normally_are_kept(self) -> None:
        results = RunCache()
        unsettled = {
            "timed out": TestRun({}, ok=False, note="timed out"),
            "no report": TestRun({}, ok=False, note="no report (exit 1)"),
            "install or discovery fault": TestRun({"discovery": ("error", "npm ci failed")}),
            "class fixture": TestRun({"setUpClass (test_calc.T)": ("error", "RuntimeError: fixture")}),
            "module fixture": TestRun({"tearDownModule (test_calc)": ("error", "RuntimeError: fixture")}),
            "a file that failed as a whole": TestRun({"module:web/a.test.ts": ("error", "hook failed")}),
        }
        for name, run in unsettled.items():
            with self.subTest(name=name):
                results.put((name,), run)
                self.assertIsNone(results.get((name,)))
        kept = TestRun({"module:test_new": (MISSING, "ImportError: x"), "t.T.test_a": (FAILED, "no")})
        results.put(("kept",), kept, proof=True)
        self.assertIs(results.get(("kept",)), kept)

    def test_the_base_s_own_run_is_kept_only_when_every_test_passed_or_was_skipped(self) -> None:
        # 2026-12-09 review: a flaky failure on the base was cached and shared by every ticket on that base, so a real
        # regression of the same test read as "already failing on the base".
        results = RunCache()
        failed = TestRun({"t.T.test_a": (PASSED, ""), "t.T.test_b": (FAILED, "flaky")})
        results.put(("base",), failed)
        self.assertIsNone(results.get(("base",)))
        results.put(("proof",), failed, proof=True)  # base code with the candidate's tests: failing is expected
        self.assertIs(results.get(("proof",)), failed)
        clean = TestRun({"t.T.test_a": (PASSED, ""), "t.T.test_b": (SKIPPED, "not here")})
        results.put(("clean",), clean)
        self.assertIs(results.get(("clean",)), clean)

    def test_a_base_with_a_failing_test_is_run_again_for_the_next_check(self) -> None:
        other = "import unittest\n\nclass O(unittest.TestCase):\n    def test_flaky(self):\n        self.fail('flaky')\n"
        (self.work / "test_other.py").write_text(other)
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "a test that fails now and then")
        self.base = git(self.work, "rev-parse", "HEAD")
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        self.assertEqual(self.runs_for({"calc.py": self.FIX, "test_calc.py": self.PROOF})[0], 3)
        # The base's own run again (it was not kept), the candidate's; the proof is taken from the cache.
        self.assertEqual(self.runs_for({"calc.py": self.FIX, "test_calc.py": self.PROOF})[0], 2)


class SameFailureTest(unittest.TestCase):
    def test_an_error_the_candidate_adds_on_stderr_is_not_excused_by_a_red_base(self) -> None:
        base = RunOutcome(1, False, b"check\n", b"Error: A\n")
        same = RunOutcome(1, False, b"check\n", b"Error: A\n")
        worse = RunOutcome(1, False, b"check\n", b"Error: A\nError: B\n")
        self.assertTrue(same_failure(same, base))
        self.assertFalse(same_failure(worse, base))

    def test_a_failure_that_printed_nothing_is_not_proof_of_anything(self) -> None:
        silent = RunOutcome(1, False, b"", b"")
        self.assertFalse(same_failure(silent, silent))


class JudgeTest(unittest.TestCase):
    def test_a_run_without_a_report_fails(self) -> None:
        ok = TestRun({"m.T.t": (PASSED, "")})
        result = judge(ok, TestRun({}, ok=False, note="timed out"), ok, [], "fix", TestRules())
        self.assertIs(result.verdict, Verdict.FAIL)

    def test_whole_module_missing_on_base_counts_as_proof(self) -> None:
        base = TestRun({"test_a.T.t": (PASSED, "")})
        cand = TestRun({"test_a.T.t": (PASSED, ""), "test_b.B.t": (PASSED, "")})
        mixed = TestRun({"test_a.T.t": (PASSED, ""), "module:test_b": (MISSING, "ImportError")})
        self.assertIs(judge(base, cand, mixed, ["test_b.py"], "fix", TestRules()).verdict, Verdict.PASS)
        broken = TestRun({"test_a.T.t": (PASSED, ""), "module:test_b": ("error", "SyntaxError")})
        self.assertIs(judge(base, cand, broken, ["test_b.py"], "fix", TestRules()).verdict, Verdict.FAIL)
        self.assertEqual(FAILED, "failed")


    def test_a_test_already_failing_on_the_base_is_not_the_changes_doing(self) -> None:
        # Found on a real repository: its main branch had failing tests, and every related change was blocked.
        base = TestRun({"test_a.T.ok": (PASSED, ""), "test_a.T.flaky": (FAILED, "x")})
        cand = TestRun({"test_a.T.ok": (PASSED, ""), "test_a.T.flaky": (FAILED, "x"), "test_b.B.t": (PASSED, "")})
        mixed = TestRun({"test_b.B.t": (FAILED, "")})
        result = judge(base, cand, mixed, ["test_b.py"], "fix", TestRules())
        self.assertIs(result.verdict, Verdict.PASS, result.reasons)
        self.assertIn("1 already failing on the base", result.reasons[0])
        # But not when the change edits that very file: then its failure is the change's.
        result = judge(base, cand, mixed, ["test_a.py", "test_b.py"], "fix", TestRules())
        self.assertIs(result.verdict, Verdict.FAIL)
        # And a test that newly fails still counts.
        worse = TestRun({**cand.results, "test_a.T.new": (FAILED, "")})
        self.assertIs(judge(base, worse, mixed, ["test_b.py"], "fix", TestRules()).verdict, Verdict.FAIL)

if __name__ == "__main__":
    unittest.main()
