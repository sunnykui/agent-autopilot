"""JavaScript and TypeScript test projects (vitest, jest), declared by the owner in the host file.

A repository that is not plain Python names its test projects under ``[repos."o/r".tests]``::

    python = false            # skip the Python unittest run (default true)
    [[repos."o/r".tests.projects]]
    dir = "apps/web"
    node = "26"               # toolchain under the host's node root: <root>/26/bin
    install = ["npm ci --ignore-scripts"]
    tool = "vitest"           # or "jest": decides the flags the gate appends
    command = "node_modules/.bin/vitest"
    verify = "npm run typecheck"   # optional: condition 4 when the base has no .autopilot/verify
    hint = "vitest, a file named *.test.ts or *.test.tsx under src/__tests__"

Only tests related to the change run (``vitest related`` / ``jest --findRelatedTests``): a full suite can
take many minutes and the three runs of SPEC §4.1 would take three times that; CI still runs everything.
The runner below goes into the execution room as text; its report is the tools' own JSON (both write
the same shape), turned into the per-test results the judgement reads.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

TOOLS = ("vitest", "jest")
_TEST_FILE = re.compile(r"(^|/)(__tests__/.*\.|[^/]*\.(test|spec)\.)(ts|tsx|mts|cts|js|jsx|mjs|cjs)$")
_DIR = re.compile(r"^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$")


class ProjectError(ValueError):
    pass


@dataclass(frozen=True)
class TestProject:
    dir: str
    tool: str
    command: str
    install: tuple[str, ...] = ()
    node: str = ""
    verify: str = ""
    hint: str = ""

    def owns(self, path: str) -> bool:
        return self.dir == "." or path.startswith(self.dir.rstrip("/") + "/")  # ".": the repository root

    def files(self, paths: Sequence[str]) -> list[str]:
        """The changed files of this project, relative to its directory (what related tests start from). Any
        file, not only code: a changed JSON or text file that a test imports has related tests too."""
        return [posixpath.relpath(p, self.dir) for p in paths if self.owns(p)]


def is_test_file(path: str) -> bool:
    return bool(_TEST_FILE.search(path))


def parse(raw: Mapping[str, Any], where: str) -> tuple[bool, tuple[TestProject, ...]]:
    """``(python, projects)`` from a repository's ``tests`` table."""
    known = {"python", "projects"}
    if set(raw) - known:
        raise ProjectError(f"{where}: unknown keys {sorted(set(raw) - known)}")
    python = raw.get("python", True)
    if not isinstance(python, bool):
        raise ProjectError(f"{where}.python: true or false")
    projects = []
    declared = raw.get("projects", [])
    if not isinstance(declared, list):
        raise ProjectError(f"{where}.projects: a list of tables")
    for index, item in enumerate(declared):
        at = f"{where}.projects[{index}]"
        fields = {"dir", "tool", "command", "install", "node", "verify", "hint"}
        if not isinstance(item, dict) or set(item) - fields:
            raise ProjectError(f"{at}: a table with {sorted(fields)}")
        directory, tool, command = item.get("dir"), item.get("tool"), item.get("command")
        root = directory == "."
        nested = isinstance(directory, str) and _DIR.match(directory) and not {".", ".."} & set(directory.split("/"))
        if not isinstance(directory, str) or not (root or nested):
            raise ProjectError(f"{at}.dir: a relative directory such as apps/web, or . for the repository root")
        if tool not in TOOLS:
            raise ProjectError(f"{at}.tool: one of {TOOLS}")
        if not isinstance(command, str) or not command.strip():
            raise ProjectError(f"{at}.command: the test runner, such as node_modules/.bin/{tool}")
        install = item.get("install", [])
        if not isinstance(install, list) or not all(isinstance(c, str) and c.strip() for c in install):
            raise ProjectError(f"{at}.install: a list of shell commands")
        node = item.get("node", "")
        if not isinstance(node, str) or (node and not re.fullmatch(r"[0-9]+", node)):
            raise ProjectError(f"{at}.node: a major version such as \"26\"")
        for key in ("verify", "hint"):
            if not isinstance(item.get(key, ""), str):
                raise ProjectError(f"{at}.{key}: text")
        projects.append(
            TestProject(
                directory, str(tool), command, tuple(install), node,
                str(item.get("verify", "")), str(item.get("hint", "")),
            )
        )
    if len({p.dir for p in projects}) != len(projects):
        raise ProjectError(f"{where}.projects: one entry per directory")
    if len(projects) > 1 and any(p.dir == "." for p in projects):
        raise ProjectError(f"{where}.projects: a project at the repository root is the only one")
    return python, tuple(projects)


def spec(projects: Sequence[TestProject], paths: Sequence[str], node_root: str) -> list[dict[str, Any]]:
    """What the room runner gets: the touched projects with the files their related tests start from."""
    out = []
    for project in projects:
        files = project.files(paths)
        if files:
            out.append({
                "dir": project.dir, "tool": project.tool, "command": project.command, "install": list(project.install),
                "path": posixpath.join(node_root, project.node, "bin") if project.node else "", "files": files,
            })  # fmt: skip
    return out


def verify_spec(projects: Sequence[TestProject], paths: Sequence[str], node_root: str) -> list[dict[str, Any]]:
    """The touched projects that declare a verify command."""
    return [
        {"dir": p.dir, "install": list(p.install), "verify": p.verify,
         "path": posixpath.join(node_root, p.node, "bin") if p.node else ""}  # fmt: skip
        for p in projects
        if p.verify and any(p.owns(path) for path in paths)
    ]


# Runs inside the execution room with ``python3 -I``: argv = repo dir, JSON spec; stdin = a nonce that frames
# the report. Everything the tools print is captured, so it cannot be taken for the report.
RUNNER = r"""
import hashlib, json, os, re, subprocess, sys
nonce = sys.stdin.readline().strip()
root, projects = os.path.abspath(sys.argv[1]), json.loads(sys.argv[2])
results, notes = {}, []
MISSING = re.compile(r"Cannot find module|Failed to resolve import|Failed to load url|does not provide an export"
                     r"|is not exported|Cannot resolve")
def tail(data):
    return data.decode("utf-8", "replace")[-300:]
def run(argv, cwd, env):
    return subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT)
RANK = {"passed": 0, "skipped": 1, "failed": 2, "missing": 2, "error": 2}
def record(key, value):
    # The same name twice: the worse outcome stands (a skipped twin never hides a failing one).
    if key not in results or RANK[value[0]] > RANK[results[key][0]]:
        results[key] = value
for number, project in enumerate(projects):
    where = os.path.join(root, project["dir"])
    if not os.path.isfile(os.path.join(where, "package.json")):
        continue  # not in this tree (a project the change adds): nothing to run here
    files = [f for f in project["files"] if os.path.isfile(os.path.join(where, f))]
    if not files:
        continue
    env = dict(os.environ, CI="1")
    if project["path"]:
        env["PATH"] = project["path"] + os.pathsep + env.get("PATH", "")
    # Installed once per room: a later run in the same room (the candidate's tests over the base, after the
    # base's own run) reuses it. The marker is outside the repository, where no staged file can put one.
    marker = os.path.join(os.environ.get("HOME", root),
                          ".gate-installed-" + hashlib.sha256(project["dir"].encode()).hexdigest()[:16])
    failed = None
    for command in [] if os.path.exists(marker) else project["install"]:
        done = run(["sh", "-c", command], where, env)
        if done.returncode != 0:
            failed = f"{project['dir']}: {command!r} failed (exit {done.returncode}): {tail(done.stdout)}"
            break
    if not failed:
        open(marker, "w").close()
    if failed:
        notes.append(failed)
        continue
    # A fresh, unguessable name outside the repository, removed first: a report left by the candidate's
    # own code (an install hook) cannot be taken for the runner's.
    report = os.path.join(os.environ.get("HOME", root), f".gate-report-{number}-{os.urandom(8).hex()}.json")
    if os.path.exists(report):
        os.remove(report)
    if project["tool"] == "vitest":
        extra = ["related", "--run", *files, "--reporter=json", "--outputFile=" + report, "--passWithNoTests"]
    else:
        extra = ["--findRelatedTests", *files, "--json", "--outputFile=" + report, "--passWithNoTests"]
    done = run(["sh", "-c", project["command"] + ' "$@"', "sh", *extra], where, env)
    try:
        if done.returncode not in (0, 1):  # 1: some tests failed; anything else: the runner itself broke
            raise ValueError
        with open(report, encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, dict) or not isinstance(data.get("testResults"), list):
            raise ValueError
    except (OSError, ValueError):
        notes.append(f"{project['dir']}: the test runner wrote no report (exit {done.returncode}): {tail(done.stdout)}")
        continue
    for suite in data.get("testResults") or []:
        name = os.path.relpath(str(suite.get("name", "")), root).replace(os.sep, "/")
        cases = suite.get("assertionResults") or []
        failed_case = any(case.get("status") == "failed" for case in cases)
        if suite.get("status") == "failed" and not failed_case:
            # The file failed as a whole (it did not load, or a hook failed), whatever its cases say.
            message = str(suite.get("message") or "")
            kind = "missing" if MISSING.search(message) and not cases else "error"
            record("module:" + name, [kind, message.strip()[:300]])
        for case in cases:
            status = case.get("status")
            outcome = {"passed": "passed", "failed": "failed"}.get(status, "skipped")
            message = " ".join(str(m) for m in case.get("failureMessages") or [])[:300]
            record(name + "::" + str(case.get("fullName") or case.get("title")), [outcome, message])
if notes:
    results["discovery"] = ["error", " | ".join(notes)[:600]]
os.write(1, ("\n" + nonce + json.dumps(results) + nonce + "\n").encode())
"""

# Condition 4 for declared projects: install and run each touched project's verify command.
VERIFY = r"""
import hashlib, json, os, subprocess, sys
root, projects = os.path.abspath(sys.argv[1]), json.loads(sys.argv[2])
code = 0
for project in projects:
    where = os.path.join(root, project["dir"])
    env = dict(os.environ, CI="1")
    if project["path"]:
        env["PATH"] = project["path"] + os.pathsep + env.get("PATH", "")
    # Right after the test run in the same room, the install is done already (the test runner's marker).
    marker = os.path.join(os.environ.get("HOME", root),
                          ".gate-installed-" + hashlib.sha256(project["dir"].encode()).hexdigest()[:16])
    install = [] if os.path.exists(marker) else project["install"]
    for command in [*install, project["verify"]]:
        print(f"== {project['dir']}: {command}", flush=True)
        done = subprocess.run(["sh", "-c", command], cwd=where, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        sys.stdout.write(done.stdout.decode("utf-8", "replace")[-3000:])
        if done.returncode != 0:
            print(f"verify: {project['dir']} failed (exit {done.returncode})", flush=True)
            code = 1
            break
if code == 0:
    print("verify: ok", flush=True)
sys.exit(code)
"""
