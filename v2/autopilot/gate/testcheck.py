"""Test validity and the run record, decided on the gate's side (SPEC §4.1, §5.1 conditions 3 and 4).

Which tests must run is decided here, not by the candidate: the tests the base
already has plus the ones the candidate adds or changes. They run in the
execution room three times — base code with base tests, candidate code with
candidate tests, base code with the candidate's tests — with a runner the gate
sends in on stdin (not one from the repository), and every expected test is
checked one by one. "The process exited 0" is never evidence.

What this does not claim: code under test runs in the same process as the
runner, so a hostile candidate could fake results. That is the reviewers' job
(they check the assertions); this catches tests that do not test, tests that
were dropped, and configuration that stops tests from being collected.
"""

from __future__ import annotations

import contextlib
import fnmatch
import json
import logging
import os
import posixpath
import re
import secrets
import threading
import time
from collections import Counter, OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from autopilot.gate import e2e, jsprojects
from autopilot.gate.jsprojects import TestProject
from autopilot.gate.mirror import Mirror
from autopilot.gate.review import parse_delta
from autopilot.gate.rooms import REPO_DIR, overlay_files, stage_snapshot
from autopilot.kernel import locks
from autopilot.kernel.interfaces import IsolationBackend, IsolationError, Role, RunOutcome, Sandbox, SandboxBusy
from autopilot.kernel.ledger import EventKind, Ledger, Verdict
from autopilot.kernel.redact import redact

WORK_DEPS_SECONDS = 300  # copying the cached dependencies into a writer's room
WRITER_FORMAT_SECONDS = 120  # one project's format command in the writer's room, before the exit gate
WRITER_VERIFY_SECONDS = 120  # one project's verify command in the writer's room (the writer stage's exit gate)
# Runs a project's verify command in the writer's room: argv = project directory, toolchain bin ("" for none), command.
_ROOM_VERIFY = 'cd "$1" && export CI=1 PATH="${2:+$2:}$PATH" && exec sh -c "$3" 2>&1'
# The same, with the changed files after the command: ``format`` sees them as "$@".
_ROOM_FORMAT = 'cd "$1" && export CI=1 PATH="${2:+$2:}$PATH" && c="$3" && shift 3 && exec sh -c "$c" sh "$@" 2>&1'
# Puts the writer's room back on the tree the writer started from (after its patch was collected): the edits, new
# files and commits go; ignored files (the staged node_modules, the ticket's files) stay.
_ROOM_RESET = f'cd {REPO_DIR} && git reset -q --hard "$1" && git clean -fdq'
log = logging.getLogger(__name__)

TEST_VALIDITY, RUN_RECORD = "test_validity", "run_record"
LIVE_DEPS_CACHE = "/var/cache/ap2-deps"  # where the launcher keeps it on a host (SPEC §4.1)
DEPS_FAILED, DEPS_RETRY_SECONDS = "deps_cache_failed", 6 * 3600
VERIFY_PATH = ".autopilot/verify"

PASSED, FAILED, MISSING, ERROR, SKIPPED = "passed", "failed", "missing", "error", "skipped"

# Runs inside the execution room with ``python3 -I``. Reads a nonce on stdin and frames its report
# with it, so whatever the tests print cannot be taken for the report.
RUNNER = r"""
import io, json, os, sys, unittest
nonce = sys.stdin.readline().strip()
root, pattern = os.path.abspath(sys.argv[1]), sys.argv[2]
report_fd = os.dup(1)
null = os.open(os.devnull, os.O_WRONLY)
os.dup2(null, 1); os.dup2(null, 2)
sys.stdout = sys.stderr = io.StringIO()
os.chdir(root); sys.path.insert(0, root)
MISSING = (ImportError, AttributeError, NameError)
results = {}
def kind_of(err):
    return "missing" if issubclass(err[0], MISSING) else "error"
FAILED_IMPORT = "unittest.loader._FailedTest."
def key_of(test):
    name = test.id()
    # A module that could not be imported, keyed by its full dotted name.
    return "module:" + name.split(FAILED_IMPORT, 1)[1] if name.startswith(FAILED_IMPORT) else name
def record(test, value):
    key = key_of(test)
    if key.startswith("module:"):
        err = getattr(test, "_exception", None)
        value = ["missing" if isinstance(err, MISSING) else "error", f"{type(err).__name__}: {err}"[:300]]
    if results.get(key, ["passed"])[0] == "passed":  # a failure already recorded for the test is never undone
        results[key] = value
class Result(unittest.TestResult):
    def addSuccess(self, test): record(test, ["passed", ""])
    def addFailure(self, test, err): record(test, ["failed", str(err[1])[:300]])
    def addError(self, test, err): record(test, [kind_of(err), f"{err[0].__name__}: {err[1]}"[:300]])
    def addSkip(self, test, reason): record(test, ["skipped", str(reason)[:300]])
    def addExpectedFailure(self, test, err): record(test, ["skipped", "expected failure"])
    def addUnexpectedSuccess(self, test): record(test, ["failed", "unexpected success"])
    def addSubTest(self, test, sub, err):
        if err is not None:
            failed = issubclass(err[0], test.failureException)
            record(test, ["failed" if failed else kind_of(err), str(err[1])[:300]])
try:
    suite = unittest.TestLoader().discover(root, pattern=pattern, top_level_dir=root)
    # The suite runs as unittest runs it, so class and module fixtures run too; a fixture that fails is
    # reported under its own name ("setUpClass (module.Class)") and counts as a failing entry.
    suite.run(Result())
except BaseException as error:
    results["discovery"] = ["error", f"{type(error).__name__}: {error}"[:300]]
os.write(report_fd, ("\n" + nonce + json.dumps(results) + nonce + "\n").encode())
"""


@dataclass(frozen=True)
class TestRun:
    results: Mapping[str, tuple[str, str]]  # test id -> (outcome, message)
    ok: bool = True
    note: str = ""


RESULTS_KEPT = 32  # base-side runs remembered (RunCache)
# A class or module fixture that failed (unittest names it "setUpClass (module.Class)"): it may be the room's doing.
_FIXTURE = re.compile(r"(setUp|tearDown)(Class|Module) \(")


def settled(run: TestRun) -> bool:
    """The run finished normally: a report came back (no time-out), and nothing in it may be a fault of the room
    rather than of the code (an install or discovery fault, a failing fixture, a test file that failed as a whole)."""
    return run.ok and not any(
        key == "discovery" or _FIXTURE.match(key) or (key.startswith("module:") and outcome == ERROR)
        for key, (outcome, _) in run.results.items()
    )


class RunCache:
    """The results of base-side test runs (base code with base tests, base code with the candidate's tests), by
    everything that decides them, so a ticket reworked on the same base with the same test files runs only the
    candidate. Least recently used first out, at most ``bound`` entries; only settled runs are kept. In memory:
    shared by the checkers one gate builds, safe across its threads.

    The base's own run (base code, base tests) is shared by every ticket on that base, so it is kept only when every
    test in it passed or was skipped: a failure there may be a flaky test, and kept it would excuse a real regression
    of that test in every later ticket as "already failing on the base". The proof run (``proof``: base code with the
    candidate's tests) is expected to fail, so for it settled is enough."""

    def __init__(self, bound: int = RESULTS_KEPT) -> None:
        self.bound = bound
        self._runs: OrderedDict[tuple[object, ...], TestRun] = OrderedDict()
        self._lock = threading.Lock()

    def __len__(self) -> int:
        with self._lock:
            return len(self._runs)

    def get(self, key: tuple[object, ...]) -> TestRun | None:
        with self._lock:
            run = self._runs.get(key)
            if run is not None:
                self._runs.move_to_end(key)
            return run

    def put(self, key: tuple[object, ...], run: TestRun, *, proof: bool = False) -> None:
        if not settled(run):
            return
        if not proof and any(outcome not in (PASSED, SKIPPED) for outcome, _ in run.results.values()):
            return
        with self._lock:
            self._runs[key] = run
            self._runs.move_to_end(key)
            while len(self._runs) > self.bound:
                self._runs.popitem(last=False)


@dataclass(frozen=True)
class Judgement:
    verdict: Verdict
    reasons: tuple[str, ...]
    proving: tuple[str, ...] = ()  # new or changed tests that fail on the base and pass on the candidate
    base_red: bool = False  # the only thing failing is a check that fails on the base branch just the same


@dataclass(frozen=True)
class TestRules:
    pattern: str = "test*.py"
    timeout_seconds: int = 900
    # "fix" and "feature": at least one new or changed test must fail on the base and pass on the candidate.
    # "refactor": no such test is needed, but nothing the base passed may be lost.
    needs_proof: frozenset[str] = frozenset({"fix", "feature"})
    python: bool = True  # the Python unittest run (a repository of declared projects only may turn it off)
    projects: tuple[TestProject, ...] = ()  # JavaScript / TypeScript test projects (gate/jsprojects.py)
    node_root: str = "/opt/ap2/node"  # toolchains: <node_root>/<major>/bin
    # False (tests.required = false, with no Python run and no projects): a repository without tests, such as
    # scripts or configuration; no test runs, its required CI checks and the reviews decide.
    required: bool = True
    # The launcher's dependency cache (read-only to the gate and runs). "" = none: the host file's wiring names the
    # live one (LIVE_DEPS_CACHE), so a test that builds rules without saying never looks at the live host's cache.
    deps_cache: str = ""
    # Globs of the end-to-end specs that run only against the live site, at acceptance (the repository's
    # acceptance e2e_specs): the unit run never runs them, so they are not "changed test files that were not run".
    live_specs: tuple[str, ...] = ()


def same_failure(candidate: RunOutcome, base: RunOutcome) -> bool:
    """The base branch fails this check in the same way the candidate does: every line the candidate printed
    (numbers, such as positions and timings, ignored) the base printed as often. A candidate that adds an
    error of its own prints a line the base does not have, so it is not excused by a red base."""

    def lines(run: RunOutcome) -> Counter[str]:
        text = (run.stdout + b"\n" + run.stderr).decode("utf-8", "replace")  # a verify script may only use stderr
        return Counter(re.sub(r"\d+", "#", line.strip()) for line in text.splitlines() if line.strip())

    base_failed = base.exit_code != 0 or base.timed_out
    seen = lines(candidate)
    # A failure that said nothing cannot be shown to be the base's: the writer is told.
    said_something = bool(seen) or candidate.timed_out
    return base_failed and candidate.timed_out == base.timed_out and said_something and not seen - lines(base)


def module_of(test_id: str) -> str:
    """``pkg.test_mod.Class.test_x`` -> ``pkg.test_mod``; ``module:pkg.test_mod`` -> ``pkg.test_mod``;
    ``apps/web/a.test.ts::suite name`` -> ``apps/web/a.test.ts`` (a JavaScript test's module is its file)."""
    if test_id.startswith("module:"):
        return test_id.removeprefix("module:")
    if "::" in test_id:
        return test_id.split("::", 1)[0]
    return ".".join(test_id.split(".")[:-2])


def module_file(module: str) -> str:
    return module.replace(".", "/") + ".py"


def test_paths(paths: Sequence[str], pattern: str) -> list[str]:
    """Changed paths that are test files under the discovery pattern."""
    return [
        p for p in paths
        if (p.endswith(".py") and fnmatch.fnmatchcase(posixpath.basename(p), pattern)) or jsprojects.is_test_file(p)
    ]  # fmt: skip


TEST_DIRS = frozenset({"test", "tests", "testing", "__tests__", "__mocks__"})


def test_support_paths(paths: Sequence[str], pattern: str) -> list[str]:
    """What goes over the base for the mixed run: test files plus everything else in test directories
    (helpers, package markers, fixtures), so a test fails there only because of the code it tests.
    A new helper outside a test directory is not carried over; reviewers see it."""
    tests = set(test_paths(paths, pattern))
    return [p for p in paths if p in tests or any(part in TEST_DIRS for part in p.split("/")[:-1])
            or posixpath.basename(p) == "conftest.py"]  # fmt: skip


def judge(
    base: TestRun, candidate: TestRun, mixed: TestRun, changed_tests: Sequence[str], kind: str, rules: TestRules,
    *, needs_proof: bool = True,
) -> Judgement:
    """Pure decision from the three runs (base/base, candidate/candidate, base code with candidate tests).
    ``needs_proof`` False: no new or changed test has to fail on the base, whatever the kind (see
    ``TestChecker.check``); everything else is judged as always."""
    reasons: list[str] = []
    for label, run in (("base", base), ("candidate", candidate), ("base code with the new tests", mixed)):
        if not run.ok:
            reasons.append(f"the {label} run did not produce a report: {run.note}")
    if reasons:
        return Judgement(Verdict.FAIL, tuple(reasons))
    if "discovery" in candidate.results:
        return Judgement(Verdict.FAIL, (f"tests could not be collected: {candidate.results['discovery'][1]}",))

    before = {t for t, (outcome, _) in base.results.items() if outcome == PASSED and not t.startswith("module:")}
    after = candidate.results
    lost = sorted(t for t in before if after.get(t, (MISSING, ""))[0] != PASSED)
    if lost:
        reasons.append(f"{len(lost)} test(s) that pass on the base do not pass on the candidate: {', '.join(lost[:5])}")
    changed_modules = {m for m in (_module_for_path(p) for p in changed_tests) if m}
    # A test that already fails on the base, in a file the change leaves alone, is not the change's doing (a
    # repository whose main branch has failing tests would otherwise block every change related to them).
    inherited = {
        t for t, (outcome, _) in base.results.items()
        if outcome not in (PASSED, SKIPPED) and module_of(t) not in changed_modules
    }  # fmt: skip
    broken = sorted(t for t, (outcome, _) in after.items() if outcome not in (PASSED, SKIPPED) and t not in inherited)
    if broken:
        reasons.append(f"failing on the candidate: {', '.join(broken[:5])}")
    newly_skipped = sorted(t for t, (outcome, _) in after.items() if outcome == SKIPPED and t in before)
    if newly_skipped:
        reasons.append(f"skipped on the candidate but passing on the base: {', '.join(newly_skipped[:5])}")
    if not after:
        reasons.append("no tests were collected on the candidate")

    targets = sorted(
        t for t, (outcome, _) in after.items()
        if outcome == PASSED and (t not in base.results or module_of(t) in changed_modules)
    )  # fmt: skip
    proving = []
    for test in targets:
        own = mixed.results.get(test)
        whole_module = mixed.results.get(f"module:{module_of(test)}")
        # On the base the new test must fail: by assertion, by the crash the change removes, or because what it
        # tests does not exist yet. The same test code passes on the candidate, so the change is what made it pass.
        if (own is not None and own[0] in (FAILED, ERROR, MISSING)) or (
            own is None and whole_module is not None and whole_module[0] == MISSING
        ):
            proving.append(test)
    if needs_proof and kind in rules.needs_proof and not proving:
        reasons.append(
            "no new or changed test fails on the base and passes on the candidate"
            f" (candidates looked at: {', '.join(targets[:5]) or 'none'})"
        )
    verdict = Verdict.FAIL if reasons else Verdict.PASS
    passed = "all expected tests ran with the expected results"
    still = sorted(t for t in inherited if after.get(t, (PASSED, ""))[0] not in (PASSED, SKIPPED))
    if still:
        passed += f" ({len(still)} already failing on the base, not counted: {', '.join(still[:3])})"
    return Judgement(verdict, tuple(reasons) or (passed,), tuple(proving))


def _module_for_path(path: str) -> str | None:
    if jsprojects.is_test_file(path):
        return path
    if not path.endswith(".py"):
        return None
    return path[: -len(".py")].replace("/", ".")


@dataclass
class TestChecker:
    mirror: Mirror
    ledger: Ledger
    rooms: IsolationBackend
    rules: TestRules = field(default_factory=TestRules)
    snapshot_bytes: int = 200_000_000
    nonce: Callable[[], str] = lambda: secrets.token_hex(16)
    # Base-side results; the wiring hands one cache to every checker it builds, a bare checker keeps its own.
    results: RunCache = field(default_factory=RunCache)

    def _result_key(self, *what: object) -> tuple[object, ...]:
        """A cache key: this repository's mirror, the room backend, the test rules and snapshot limit, and
        ``what`` (the tree ids, which hash the trees' content, and the exact commands run on them)."""
        where = (str(self.mirror.git_dir), type(self.rooms).__qualname__, repr(self.rules), self.snapshot_bytes)
        return (*where, *what)

    def _run(
        self, tree: str, paths: Sequence[str] = (), verify: Sequence[Mapping[str, Any]] = (),
        verified: list[RunOutcome] | None = None, own_tests: Sequence[str] = (), keep: bool = False,
        proof: bool = False,
    ) -> TestRun:  # fmt: skip
        """One run in a fresh room: Python unittest (unless turned off) and the touched declared projects.
        With ``verify``: then those projects' verify commands in the same room, the outcome put in ``verified``.
        With ``keep`` (a base-side run, never the candidate's): the result is taken from, and kept in, the cache
        (``proof``: it is the proof run, base code with the candidate's tests; see ``RunCache``)."""
        runners: list[list[str]] = []
        if self.rules.python:
            runners.append(["python3", "-I", "-c", RUNNER, REPO_DIR, self.rules.pattern])
        cached = self._cached(tree)
        projects = jsprojects.spec(self.rules.projects, paths, self.rules.node_root, cached, own_tests)
        if projects:
            runners.append(["python3", "-I", "-c", jsprojects.RUNNER, REPO_DIR, json.dumps(projects)])
        verify = [{**v, "cache": cached.get(v["dir"], "")} for v in verify]
        key = self._result_key("run", tree, json.dumps(runners)) if keep and not verify else None
        hit = self.results.get(key) if key else None
        if hit is not None:
            return hit
        run = self._run_in_room(tree, runners, verify, verified)
        if key:
            self.results.put(key, run, proof=proof)
        return run

    def _run_in_room(
        self, tree: str, runners: Sequence[Sequence[str]], verify: Sequence[Mapping[str, Any]],
        verified: list[RunOutcome] | None,
    ) -> TestRun:  # fmt: skip
        runs: list[TestRun] = []
        room = self.rooms.open(Role.EXEC)
        try:
            stage_snapshot(room, self.mirror.snapshot(tree, max_bytes=self.snapshot_bytes))
            for argv in runners:
                nonce = self.nonce()
                outcome = room.run(argv, timeout_seconds=self.rules.timeout_seconds, stdin=f"{nonce}\n".encode())
                runs.append(self._report(outcome, nonce))
            if verify and verified is not None and all(run.ok for run in runs):
                argv = ["python3", "-I", "-c", jsprojects.VERIFY, REPO_DIR, json.dumps(list(verify))]
                verified.append(room.run(argv, timeout_seconds=self.rules.timeout_seconds))
        finally:
            room.close()
        merged: dict[str, tuple[str, str]] = {}
        for run in runs:
            if not run.ok:
                return run
            for key, value in run.results.items():
                if key == "discovery" and key in merged:
                    value = (ERROR, f"{merged[key][1]} | {value[1]}"[:600])
                merged[key] = value
        return TestRun(merged)

    def _declared_runs(
        self, base: str, head: str, paths: Sequence[str], changed: Sequence[str], support: Sequence[str]
    ) -> tuple[TestRun, TestRun, TestRun, RunOutcome | None]:
        """The three runs for declared projects, with the large part done once.

        Per project, the base runs what the candidate ran: a project with its own new or edited test files runs
        those (and the files of tests failing on the candidate: were they so already?); any other project runs the
        tests related to every changed or deleted file, so a test the candidate no longer collects counts as lost.
        The candidate's test files then go over the base in the same room, which installed once, and only those
        run (the proof).
        """
        # The candidate's main flow (condition 4) runs in the candidate's room right after its tests: the
        # install is done, a type error comes back with the test verdict, and the merge needs no room later.
        verify = [] if self._verify_script(base) is not None else jsprojects.verify_spec(
            self.rules.projects, paths, self.rules.node_root)
        verified: list[RunOutcome] = []
        self._warm(self.mirror.tree_of(base), paths)
        # A project with its own new or edited test files runs just those, in all three runs alike (they carry the
        # proof; CI runs everything, 2026-12-08): one run looking wider than another would count what only it saw
        # as lost. A project where the change deletes a file runs related tests in all three: only they find
        # the tests that used the deleted file. A project without test files of its own runs related tests too.
        deleted = [q for q in paths if self.mirror.file_blob(head, q) is None]
        gone = [project for project in self.rules.projects if any(project.owns(d) for d in deleted)]

        def fast(path: str) -> bool:
            return jsprojects.is_test_file(path) and not any(project.owns(path) for project in gone)

        own = [p for p in changed if fast(p) and self.mirror.file_blob(head, p) is not None]
        candidate_run = self._run(self.mirror.tree_of(head), paths, verify, verified, own)
        early = verified[0] if verified else None
        if not candidate_run.ok:
            return candidate_run, candidate_run, candidate_run, early
        # Files with a test that fails, or is skipped, on the candidate: the base says whether it was so before
        # (a passing test the change turns into a skipped one is caught as newly skipped).
        failing = {
            module_of(t) for t, (outcome, _) in candidate_run.results.items()
            if t != "discovery" and outcome != PASSED
        }  # fmt: skip
        # A file the change deletes relates to nothing on the candidate: the tests that used it are found
        # on the base, where they still pass, and then count as lost when the candidate does not pass them.
        cached = self._cached(self.mirror.tree_of(base))
        # Same mode as the candidate's run, project by project: its own test files (and those failing on the
        # candidate: were they so before?); one not on the base is simply not run there.
        base_own = sorted({p for p in set(own) | failing if fast(p)})
        # Both base-side runs share one room (the proof runs after the base's own run, on its install), so they
        # are taken from the cache together or run together: keyed by the base tree and the exact project specs,
        # the proof also by the tree of the base with the candidate's test files laid over it.
        nodes = self.rules.node_root
        base_spec = json.dumps(jsprojects.spec(self.rules.projects, sorted(set(paths) | failing), nodes, cached,
                                               base_own))  # fmt: skip
        base_key = self._result_key("declared", self.mirror.tree_of(base), base_spec)
        mixed_key = base_key + (
            self.mirror.overlay(base, head, support),
            json.dumps(jsprojects.spec(self.rules.projects, changed, nodes, cached, own)),
        ) if changed else base_key  # fmt: skip
        base_hit, mixed_hit = self.results.get(base_key), self.results.get(mixed_key)
        if base_hit is not None and mixed_hit is not None:
            return base_hit, candidate_run, mixed_hit, early
        room = self.rooms.open(Role.EXEC)
        try:
            stage_snapshot(room, self.mirror.snapshot(self.mirror.tree_of(base), max_bytes=self.snapshot_bytes))
            # A project in "related" mode runs the tests related to every changed file on the base too: a candidate
            # that drops a test from collection (a changed vitest or jest config) has it count as lost
            # (2026-12-09 review; SPEC §4.1). A project in "tests" mode runs its own test files, as on the candidate.
            base_run = mixed_run = self._declared_in(room, sorted(set(paths) | failing), cached, base_own)
            if changed:
                present = {p: self.mirror.file_blob(head, p) for p in support}
                files = {p: self.mirror.blob(b, max_bytes=self.snapshot_bytes) for p, b in present.items() if b}
                overlay_files(room, files, [p for p, b in present.items() if b is None])
                mixed_run = self._declared_in(room, changed, cached, own)
        finally:
            room.close()
        self.results.put(base_key, base_run)
        # The proof ran on what the base's run left in the room. Without changed test files there is no proof: its
        # key is the base run's own, which the proof's looser rule must not overwrite.
        if changed and settled(base_run):
            self.results.put(mixed_key, mixed_run, proof=True)
        return base_run, candidate_run, mixed_run, early

    def _keys(self, tree: str) -> dict[str, str]:
        """Project dir -> the cache key of its dependencies in ``tree``, for projects that keep a cache."""
        out = {}
        for project in self.rules.projects:
            if project.cache_inputs:
                # A symbolic link is an input too (the install may read a lock file through it): the link and its
                # target text count, so pointing it elsewhere is a different key.
                links = {p: f"link:{b}" for p, b in self.mirror.symlinks_under(tree, project.dir).items()}
                out[project.dir] = project.deps_key({**self.mirror.files_under(tree, project.dir), **links})
        return out

    def _cached(self, tree: str) -> dict[str, str]:
        """Project dir -> the cache tree to copy in place of installing, for those already in the cache."""
        out: dict[str, str] = {}
        if not self.rules.deps_cache:
            return out
        for directory, key in self._keys(tree).items():
            path = os.path.join(self.rules.deps_cache, key)
            if os.path.isdir(path):
                out[directory] = path
        return out

    def stage_writer_deps(
        self, room: Sandbox, tree: str, scope: Sequence[str] = (), ready: list[str] | None = None
    ) -> str:
        """Copy the cached dependencies of ``tree`` (what the writer starts from) into the writer's room, and say
        what the writer may run with them ("" when there is nothing to copy or the copy failed). Never raises
        for the copy itself: without it the writer works as before and the gate's own runs decide. ``scope``: see
        ``jsprojects.writer_spec``. ``ready``: the directories of the projects whose copy is in place are put in it
        (what ``writer_verify`` may check)."""
        if not self.rules.projects or not self.rules.deps_cache:
            return ""
        with contextlib.suppress(SandboxBusy, IsolationError):
            self._warm(tree, scope or [p.dir for p in self.rules.projects])
        wanted = jsprojects.writer_spec(self.rules.projects, self.rules.node_root, self._cached(tree), scope)
        if not wanted:
            return ""
        argv = ["python3", "-I", "-c", jsprojects.WORK_DEPS, REPO_DIR, json.dumps(wanted)]
        try:
            outcome = room.run(argv, timeout_seconds=WORK_DEPS_SECONDS)
        except IsolationError as error:
            log.warning("writer dependencies: %s", error)
            return ""
        done = {line.removeprefix("ready ") for line in outcome.stdout.decode("utf-8", "replace").splitlines()
                if line.startswith("ready ")}  # fmt: skip
        if ready is not None:
            ready.extend(p["dir"] for p in wanted if p["dir"] in done)
        return jsprojects.writer_note([p for p in wanted if p["dir"] in done])

    last_writer_verified_clean: bool = False

    def writer_format(self, room: Sandbox, ready: Sequence[str], patch: bytes) -> bool:
        """The ``format`` command of each project in ``ready`` that ``patch`` touches, run by the gate in the writer's
        room on the files it changed, before the patch is collected again and checked (2026-12-20: writer rounds
        were spent on formatter ``--check`` refusals the formatter fixes by itself). Returns whether any command ran;
        a failing or slow formatter changes nothing here: the verify command still decides."""
        paths = list(parse_delta(patch.decode("utf-8", "replace")).lines)
        ran = False
        for project in self.rules.projects:
            files = project.files(paths)
            if not project.format or project.dir not in ready or not files:
                continue
            where = posixpath.join(REPO_DIR, project.dir)
            node = posixpath.join(self.rules.node_root, project.node, "bin") if project.node else ""
            try:
                outcome = room.run(["sh", "-c", _ROOM_FORMAT, "sh", where, node, project.format, *files],
                                   timeout_seconds=WRITER_FORMAT_SECONDS)  # fmt: skip
            except IsolationError as error:
                log.warning("format in the writer's room: %s", error)
                return ran
            ran = True
            if outcome.timed_out or outcome.exit_code != 0:
                log.info("format in the writer's room: %s exit %s", project.dir, outcome.exit_code)
        return ran

    def writer_verify(self, room: Sandbox, ready: Sequence[str], patch: bytes, baseline: str) -> str:
        """The writer stage's exit gate, run by the gate in the writer's own room after its patch was collected and
        before the three test runs: the verify command (a type check) of each project in ``ready`` (its dependencies
        staged by ``stage_writer_deps``) that ``patch`` touches, once each, within ``WRITER_VERIFY_SECONDS``. Returns
        what goes back to the writer, or "" to go on to the test runs as before.

        A failure is the writer's only when it is not the start tree's: the room is put back on ``baseline`` (the tree
        the writer started from, in the same room with the same dependencies, so no install and no other room) and
        the command run again there; failing the same way there (``same_failure``) it is not the writer's to fix.
        That second run is paid only when the first one failed. A run out of time, a start tree that cannot be
        checked, or a room that fails leaves the decision to the test runs. A project whose dependency files
        (``cache_inputs``) the patch changes is not checked: the staged dependencies are the base's. Unlike the
        unit runs, the files of the end-to-end suite (``_unit_paths``) count here too."""
        # Every changed path, the end-to-end suite's too: its specs and fixtures run only at acceptance, but they
        # must compile, and the staged dependencies make that check cheap here.
        self.last_writer_verified_clean = False
        paths = list(parse_delta(patch.decode("utf-8", "replace")).lines)
        wanted = [p for p in self.rules.projects if p.verify and any(p.owns(q) for q in paths)]
        projects = [
            p for p in wanted
            if p.dir in ready
            and not any(fnmatch.fnmatchcase(f, pattern) for f in p.files(paths) for pattern in p.cache_inputs)
        ]  # fmt: skip
        try:
            failed = []
            timed_out = False
            for project in projects:
                outcome = room.run(self._room_verify(project), timeout_seconds=WRITER_VERIFY_SECONDS)
                if outcome.timed_out:
                    timed_out = True
                elif outcome.exit_code != 0:
                    failed.append((project, outcome))
            if not failed:
                if projects and len(projects) == len(wanted) and not timed_out and not self.rules.python:
                    self.last_writer_verified_clean = True
                return ""
            if room.run(["sh", "-c", _ROOM_RESET, "sh", baseline],
                        timeout_seconds=WORK_DEPS_SECONDS).exit_code != 0:  # fmt: skip
                return ""
            told = []
            for project, outcome in failed:
                before = room.run(self._room_verify(project), timeout_seconds=WRITER_VERIFY_SECONDS)
                if before.timed_out or same_failure(outcome, before):
                    continue
                # Masked here, where it is made: it goes into the ledger and the next writer's prompt.
                tail = redact((outcome.stdout + b"\n" + outcome.stderr).decode("utf-8", "replace")).strip()[-1500:]
                told.append(f"{project.dir}: `{project.verify}` failed on your change (exit {outcome.exit_code}); "
                            f"the end of its output:\n{tail}")  # fmt: skip
        except IsolationError as error:
            log.warning("verify in the writer's room: %s", error)
            return ""
        return "\n".join(told)

    def _room_verify(self, project: TestProject) -> list[str]:
        where = posixpath.join(REPO_DIR, project.dir)
        path = posixpath.join(self.rules.node_root, project.node, "bin") if project.node else ""
        return ["sh", "-c", _ROOM_VERIFY, "sh", where, path, project.verify]

    def _missing(self, keys: Mapping[str, str], touched: set[str], now: float) -> dict[str, str]:
        return {
            d: k for d, k in keys.items()
            if d in touched and not os.path.isdir(os.path.join(self.rules.deps_cache, k))
            # A key that could not be kept lately is not tried on every check (each try is a whole install).
            and now - float(str(self.ledger.facts(f"{DEPS_FAILED}:{k}").get(DEPS_FAILED) or 0)) > DEPS_RETRY_SECONDS
        }  # fmt: skip

    def _warm(self, base_tree: str, paths: Sequence[str]) -> None:
        """Fill the dependency cache for the touched projects from the base's tree, in a room where only their
        install runs (a candidate's tree never goes into the cache). A failure only costs the speed-up.

        One check at a time warms a key (a lock beside the ledger): the others wait for it, then find the cache
        in place, instead of each spending a lane on the same install."""
        if not self.rules.deps_cache:
            return
        keys = self._keys(base_tree)
        touched = {p.dir for p in self.rules.projects if any(p.owns(q) for q in paths)}
        if not self._missing(keys, touched, time.time()):
            return
        wait = 2.0 * self.rules.timeout_seconds
        try:
            with contextlib.ExitStack() as stack:
                for key in sorted({k for d, k in keys.items() if d in touched}):
                    stack.enter_context(locks.held(self.ledger.lock_path(f"deps-{key[:16]}"), wait=wait))
                self._warm_locked(base_tree, self._missing(keys, touched, time.time()))  # looked at again, locked
        except locks.Busy:
            log.warning("dependency cache: another check is still installing the same dependencies")

    def _warm_locked(self, base_tree: str, missing: Mapping[str, str]) -> None:
        now = time.time()
        if not missing:
            return
        argv = ["python3", "-I", "-c", jsprojects.PREPARE, REPO_DIR,
                json.dumps(jsprojects.prepare_spec(self.rules.projects, missing, self.rules.node_root))]  # fmt: skip
        try:
            room = self.rooms.open(Role.EXEC)
            try:
                keep = getattr(room, "keep", None)
                if keep is None:
                    return
                stage_snapshot(room, self.mirror.snapshot(base_tree, max_bytes=self.snapshot_bytes))
                outcome = room.run(argv, timeout_seconds=self.rules.timeout_seconds)
                lines = outcome.stdout.decode("utf-8", "replace").splitlines()
                for key in missing.values():
                    try:
                        if f"kept {key}" not in lines:
                            raise IsolationError(f"not kept ({' | '.join(lines)[-300:]})")
                        keep(key)
                    except IsolationError as error:
                        log.warning("dependency cache: %s", error)
                        self.ledger.record(EventKind.FACT, f"{DEPS_FAILED}:{key}", {DEPS_FAILED: now})
            finally:
                room.close()
        except SandboxBusy:
            raise
        except IsolationError as error:
            log.warning("dependency cache: %s", error)

    def _declared_in(
        self, room: Sandbox, paths: Sequence[str], cached: Mapping[str, str], own_tests: Sequence[str] = ()
    ) -> TestRun:
        projects = jsprojects.spec(self.rules.projects, paths, self.rules.node_root, cached, own_tests)
        if not projects:
            return TestRun({})
        nonce = self.nonce()
        argv = ["python3", "-I", "-c", jsprojects.RUNNER, REPO_DIR, json.dumps(projects)]
        outcome = room.run(argv, timeout_seconds=self.rules.timeout_seconds, stdin=f"{nonce}\n".encode())
        return self._report(outcome, nonce)

    def _report(self, outcome: RunOutcome, nonce: str) -> TestRun:
        if outcome.timed_out:
            return TestRun({}, ok=False, note="timed out")
        text = outcome.stdout.decode("utf-8", "replace")
        start, end = text.rfind(f"\n{nonce}"), text.rfind(f"{nonce}\n")
        if start == -1 or end <= start:
            return TestRun({}, ok=False, note=f"no report (exit {outcome.exit_code})")
        try:
            raw = json.loads(text[start + 1 + len(nonce) : end])
        except json.JSONDecodeError:
            return TestRun({}, ok=False, note="unreadable report")
        if not isinstance(raw, dict):
            return TestRun({}, ok=False, note="unreadable report")
        results = {
            str(k): (str(v[0]), str(v[1])) for k, v in raw.items() if isinstance(v, list) and len(v) == 2
        }
        return TestRun(results)

    def check(
        self, ticket_id: str, base: str, head: str, paths: Sequence[str], kind: str, *, needs_proof: bool = True
    ) -> Judgement:
        """Run the three test runs and record ``test_validity`` evidence on ``head``. ``needs_proof`` False (a fix
        forward: the base already holds the ticket's merged change, and the next live acceptance run is the proof):
        no new or changed test has to fail on the base, but every test must still pass; recorded on the evidence."""
        changed = test_paths(paths, self.rules.pattern)
        if not self.rules.required and not self.rules.python and not any(p.tool != "none" for p in self.rules.projects):
            why = "this repository has no tests (tests.required = false): its CI checks and the reviews decide"
            self.ledger.record_evidence(ticket_id, TEST_VALIDITY, head, Verdict.PASS,
                                        detail={"reasons": [why], "proving": [], "ticket_kind": kind})  # fmt: skip
            return Judgement(Verdict.PASS, (why,))
        uncovered = self._nothing_to_run(paths)
        if uncovered:
            self.ledger.record_evidence(ticket_id, TEST_VALIDITY, head, Verdict.PASS,
                                        detail={"reasons": [uncovered], "proving": [], "ticket_kind": kind,
                                                "deferred": True})  # fmt: skip
            return Judgement(Verdict.PASS, (uncovered,))
        # The end-to-end specs run only at acceptance: a project is staged and unit-tested for what else changed in
        # it (2026-12-08: one live spec beside an API change installed and ran the whole web project, twice).
        paths = self._unit_paths(paths)
        changed = [p for p in changed if p in set(paths)]
        try:
            support = test_support_paths(paths, self.rules.pattern)
            early: RunOutcome | None = None
            if self.rules.projects and not self.rules.python:
                base_run, candidate_run, mixed_run, early = self._declared_runs(base, head, paths, changed, support)
            else:
                # The base side comes from the cache when the same base and the same test files (the overlay's
                # tree id hashes them) were run already: a rework that keeps its tests runs only the candidate.
                base_run = self._run(self.mirror.tree_of(base), paths, keep=True)
                candidate_run = self._run(self.mirror.tree_of(head), paths)
                mixed_run = (
                    self._run(self.mirror.overlay(base, head, support), paths, keep=True, proof=True)
                    if changed else base_run
                )  # fmt: skip
        except SandboxBusy:
            raise  # a busy room means "wait", not "broken"
        except IsolationError as error:
            raise IsolationError(f"test runs could not be done: {error}") from error
        judgement = judge(base_run, candidate_run, mixed_run, changed, kind, self.rules, needs_proof=needs_proof)
        red_on_base = ""
        if early is not None:
            ok = early.exit_code == 0 and not early.timed_out
            tail = early.stdout.decode("utf-8", "replace")[-1500:]
            inherited = not ok and self._red_on_base(base, paths, early)
            self.ledger.record_evidence(ticket_id, RUN_RECORD, head, Verdict.PASS if ok else Verdict.FAIL,
                                        detail={"exit": early.exit_code, "timed_out": early.timed_out,
                                                "output_tail": tail, "with": "the candidate's tests",
                                                **({"inherited": True} if inherited else {})})  # fmt: skip
            if inherited:
                # The base branch fails the same check: not this change's doing, and nothing the writer can fix.
                red_on_base = (
                    f"the project's verify command (type check) fails on the base branch the same way: {tail[-300:]}"
                )
            elif not ok:
                why = f"the project's verify command (type check) failed on the candidate: {tail[-600:]}"
                judgement = Judgement(Verdict.FAIL, (*judgement.reasons, why) if judgement.verdict is Verdict.FAIL
                                      else (why,), judgement.proving)  # fmt: skip
        uncollected = self._uncollected(head, changed, candidate_run)
        if uncollected:
            # A test file the change adds or edits that its project's runner never ran is not evidence of anything
            # (excluded by configuration, or not related to anything): the candidate does not pass.
            why = f"changed test files that were not run: {', '.join(uncollected[:5])}"
            kept = judgement.reasons if judgement.verdict is Verdict.FAIL else ()
            judgement = Judgement(Verdict.FAIL, (*kept, why), judgement.proving)
        if red_on_base and judgement.verdict is Verdict.PASS:
            judgement = Judgement(Verdict.FAIL, (red_on_base,), judgement.proving, base_red=True)
        self.ledger.record_evidence(
            ticket_id,
            TEST_VALIDITY,
            head,
            judgement.verdict,
            detail={"reasons": list(judgement.reasons), "proving": list(judgement.proving), "ticket_kind": kind,
                    **({} if needs_proof else {"needs_proof": False})},
        )
        return judgement

    def _nothing_to_run(self, paths: Sequence[str]) -> str:
        """Why no unit run applies, or "": a repository of declared projects only (no Python run), where no
        changed path is in any project, leaving out the end-to-end specs that run only at acceptance. Running the
        projects then collects nothing, which is no defect of the change (2026-12-08: a ticket that changed one
        end-to-end spec went to the owner as "no tests were collected"); its acceptance and CI checks decide.
        Code outside every project too (scripts, shared packages, root configuration): no declared runner covers
        it, so a local run could only ever report "no tests were collected" (the owner's decision, 2026-12-08:
        the required CI checks and the reviews judge it)."""
        if self.rules.python or not self.rules.projects:
            return ""
        live = self._suite(paths)
        if any(project.owns(p) for p in paths if p not in live for project in self.rules.projects):
            return ""
        what = "only files of the end-to-end suite that runs at acceptance" if live else "only paths outside them"
        return (f"no configured test project covers the changed paths ({what}): deferred to the acceptance run "
                "and the required CI checks")

    def _unit_paths(self, paths: Sequence[str]) -> list[str]:
        """``paths`` without the files of the end-to-end suite that runs only at acceptance (``_suite``): what the
        unit runs and the projects' verify commands are chosen by. Python runs are not affected (their pattern
        decides)."""
        if not self.rules.live_specs or self.rules.python:
            return list(paths)
        live = self._suite(paths)
        return [p for p in paths if p not in live]

    def _suite(self, paths: Sequence[str]) -> set[str]:
        """The changed files of the end-to-end suite: the specs (tests.live_specs) and every other file under the
        folders their globs fix (fixtures, seed scripts, a README), which no unit runner collects (``e2e.suite_files``;
        a folder that is a whole project's is not one)."""
        roots = [project.dir for project in self.rules.projects]
        return set(e2e.suite_files(paths, self.rules.live_specs, roots))

    def _uncollected(self, head: str, changed: Sequence[str], run: TestRun) -> list[str]:
        """Changed JavaScript test files of a declared project, present on the candidate, with no result."""
        ran = {module_of(test) for test in run.results}
        live = self._suite(changed)
        return [
            p for p in changed
            if jsprojects.is_test_file(p) and any(project.owns(p) for project in self.rules.projects)
            and p not in ran and p not in live and self.mirror.file_blob(head, p) is not None
        ]  # fmt: skip

    def run_record(self, ticket_id: str, base: str, head: str) -> Verdict:
        """Condition 4: run ``.autopilot/verify`` — taken from the base — against the candidate."""
        return self.run_record_judged(ticket_id, base, head)[0]

    def run_record_judged(self, ticket_id: str, base: str, head: str) -> tuple[Verdict, bool]:
        """As :meth:`run_record`, and whether a failure is the base branch's own: the same check, run on the
        base, fails in the same way (then the change is not what broke it). Recorded on the evidence."""
        script = self._verify_script(base)
        declared: list[dict[str, Any]] = []
        paths: list[str] = []
        if script is None and self.rules.projects:
            paths = self._unit_paths([c.path for c in self.mirror.changes(base, self.mirror.tree_of(head))])
            with contextlib.suppress(SandboxBusy, IsolationError):
                self._warm(self.mirror.tree_of(base), paths)
            declared = jsprojects.verify_spec(self.rules.projects, paths, self.rules.node_root,
                                              self._cached(self.mirror.tree_of(head)))
        inherited = False
        if script is None and (not declared if self.rules.projects else not self.rules.required):
            # Either no projects were declared and the host opted out of local verify (tests.required = false; CI
            # decides), or projects were declared and the change touches none with a verify command. When a touched
            # project explicitly declares a verify command, run it even if tests.required is false.
            verdict = Verdict.PASS
            detail: dict[str, object] = {
                "reason": (
                    "no declared project with a verify command is touched"
                    if self.rules.projects
                    else "tests.required is false; remote CI checks decide"
                )
            }
        elif script is None and not declared:
            verdict = Verdict.FAIL
            detail = {"reason": f"the base has no {VERIFY_PATH}"}
        else:
            outcome = self._execute(self.mirror.tree_of(head), script, declared)
            verdict = Verdict.PASS if outcome.exit_code == 0 and not outcome.timed_out else Verdict.FAIL
            detail = {
                "exit": outcome.exit_code,
                "timed_out": outcome.timed_out,
                "output_tail": (outcome.stdout + b"\n" + outcome.stderr).decode("utf-8", "replace")[-1500:],
            }
            if verdict is Verdict.FAIL:
                inherited = self._red_on_base(base, paths, outcome, script=script, declared=declared)
                if inherited:
                    detail["inherited"] = True
        self.ledger.record_evidence(ticket_id, RUN_RECORD, head, verdict, detail=detail)
        return verdict, inherited

    def _execute(self, tree: str, script: bytes | None, declared: Sequence[Mapping[str, Any]]) -> RunOutcome:
        """The main-flow command (the base's verify script, or the declared projects' commands) against ``tree``."""
        argv = (
            ["sh", "-c", f"cd {REPO_DIR} && exec sh -s"]
            if script is not None
            else ["python3", "-I", "-c", jsprojects.VERIFY, REPO_DIR, json.dumps(list(declared))]
        )
        room = self.rooms.open(Role.EXEC)
        try:
            stage_snapshot(room, self.mirror.snapshot(tree, max_bytes=self.snapshot_bytes))
            return room.run(argv, timeout_seconds=self.rules.timeout_seconds, stdin=script or b"")
        finally:
            room.close()

    def _red_on_base(
        self, base: str, paths: Sequence[str], failed: RunOutcome, *, script: bytes | None = None,
        declared: Sequence[Mapping[str, Any]] | None = None,
    ) -> bool:  # fmt: skip
        """Run the same check on the base branch itself: ``True`` when it fails there in the same way. Not
        being able to tell counts as "not the base's" (the writer is told, as before)."""
        try:
            tree = self.mirror.tree_of(base)
            if script is None:
                if declared is not None and not declared:
                    return False
                spec = jsprojects.verify_spec(self.rules.projects, paths, self.rules.node_root, self._cached(tree))
                if not spec:
                    return False
            else:
                spec = []
            return same_failure(failed, self._execute(tree, script, spec))
        except SandboxBusy:
            raise
        except IsolationError as error:
            log.warning("the check on the base branch could not be run: %s", error)
            return False

    def _verify_script(self, base: str) -> bytes | None:
        blob = self.mirror.file_blob(base, VERIFY_PATH)
        return None if blob is None else self.mirror.blob(blob, max_bytes=100_000)
