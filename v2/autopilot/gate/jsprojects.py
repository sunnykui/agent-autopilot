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
    cache_inputs = ["package.json", "package-lock.json", "patches/*"]   # optional, see below

``cache_inputs`` (patterns relative to ``dir``; ``*`` also crosses ``/``) names every file the install reads.
With it, the installed ``node_modules`` is kept in the host's dependency cache under a hash of those files,
the install commands and the toolchain, and a later room with the same hash copies it instead of installing
(seconds instead of minutes). The cache is filled only from the base's tree, in a room where nothing but the
install ran, and handed to root (the launcher's ``keep``): a candidate can never put anything into it. A file
the install reads but the list leaves out makes a candidate with a changed copy of it run against the base's
dependencies, so list generously.

Only the change's own tests run. When the change adds or edits test files of a project, just those files run
(``vitest run FILES`` / ``jest --runTestsByPath FILES``): they carry the red-to-green proof, and the related tests
of 20+ changed files took 20-31 minutes over the three runs of SPEC §4.1 while CI runs everything in ~3 minutes
(the owner, 2026-12-08). The base and mixed runs do the same per project. Only a change with no test file in the
project (a refactor), or one that deletes a file of the project, runs the tests related to its files
(``vitest related`` / ``jest --findRelatedTests``).
The runner below goes into the execution room as text; its report is the tools' own JSON (both write
the same shape), turned into the per-test results the judgement reads.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import posixpath
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

TOOLS = ("vitest", "jest", "none")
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
    cache_inputs: tuple[str, ...] = ()
    # Run by the gate in the writer's room on the files the writer changed (passed as arguments, relative to
    # ``dir``), before the patch is checked: formatting is the formatter's job, not a writer round's.
    format: str = ""

    def owns(self, path: str) -> bool:
        return self.dir == "." or path.startswith(self.dir.rstrip("/") + "/")  # ".": the repository root

    def files(self, paths: Sequence[str]) -> list[str]:
        """The changed files of this project, relative to its directory (what related tests start from). Any
        file, not only code: a changed JSON or text file that a test imports has related tests too."""
        return [posixpath.relpath(p, self.dir) for p in paths if self.owns(p)]

    def deps_key(self, files: Mapping[str, str]) -> str:
        """The cache key of this project's installed dependencies; ``files``: the tree's files under ``dir``
        (path from the repository root -> blob id). Empty when the project keeps no cache."""
        if not self.cache_inputs:
            return ""
        inputs = sorted(
            (rel, blob) for path, blob in files.items() if self.owns(path)
            for rel in [posixpath.relpath(path, self.dir)]
            if any(fnmatch.fnmatchcase(rel, pattern) for pattern in self.cache_inputs)
        )  # fmt: skip
        what = {"dir": self.dir, "node": self.node, "install": list(self.install), "inputs": inputs, "v": 1}
        return hashlib.sha256(json.dumps(what, sort_keys=True).encode()).hexdigest()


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
        fields = {"dir", "tool", "command", "install", "node", "verify", "hint", "cache_inputs", "format"}
        if not isinstance(item, dict) or set(item) - fields:
            raise ProjectError(f"{at}: a table with {sorted(fields)}")
        directory, tool, command = item.get("dir"), item.get("tool"), item.get("command")
        root = directory == "."
        nested = isinstance(directory, str) and _DIR.match(directory) and not {".", ".."} & set(directory.split("/"))
        if not isinstance(directory, str) or not (root or nested):
            raise ProjectError(f"{at}.dir: a relative directory such as apps/web, or . for the repository root")
        if tool not in TOOLS:
            raise ProjectError(f"{at}.tool: one of {TOOLS}")
        if tool == "none":
            command = "" if command is None else command
            if not isinstance(command, str):
                raise ProjectError(f"{at}.command: text")
        elif not isinstance(command, str) or not command.strip():
            raise ProjectError(f"{at}.command: the test runner, such as node_modules/.bin/{tool}")
        install = item.get("install", [])
        if not isinstance(install, list) or not all(isinstance(c, str) and c.strip() for c in install):
            raise ProjectError(f"{at}.install: a list of shell commands")
        node = item.get("node", "")
        if not isinstance(node, str) or (node and not re.fullmatch(r"[0-9]+", node)):
            raise ProjectError(f"{at}.node: a major version such as \"26\"")
        for key in ("verify", "hint", "format"):
            if not isinstance(item.get(key, ""), str):
                raise ProjectError(f"{at}.{key}: text")
        if tool == "none" and not str(item.get("verify", "")).strip():
            raise ProjectError(f"{at}.verify: required when tool is none")
        inputs = item.get("cache_inputs", [])
        if not isinstance(inputs, list) or not all(
            isinstance(i, str) and i.strip() and not i.startswith("/") and ".." not in i.split("/") for i in inputs
        ):
            raise ProjectError(f"{at}.cache_inputs: patterns relative to dir, such as package-lock.json")
        if inputs and not install:
            raise ProjectError(f"{at}.cache_inputs: only with install commands")
        projects.append(
            TestProject(
                directory, str(tool), command, tuple(install), node,
                str(item.get("verify", "")), str(item.get("hint", "")), tuple(inputs),
                format=str(item.get("format", "")),
            )
        )
    if len({p.dir for p in projects}) != len(projects):
        raise ProjectError(f"{where}.projects: one entry per directory")
    if len(projects) > 1 and any(p.dir == "." for p in projects):
        raise ProjectError(f"{where}.projects: a project at the repository root is the only one")
    return python, tuple(projects)


def spec(
    projects: Sequence[TestProject], paths: Sequence[str], node_root: str, cached: Mapping[str, str] | None = None,
    own_tests: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """What the room runner gets: the touched projects with the files their related tests start from ("related").
    ``own_tests``: test files the change adds or edits; a project with any of them runs just those ("tests"),
    in the base, candidate and mixed runs alike. The caller leaves out a project where the change deletes a file:
    only related tests find the tests that used it. A listed file missing from a tree is not run there.
    ``cached``: project dir -> a cache tree to copy instead of installing."""
    out = []
    for project in projects:
        if project.tool == "none":
            continue
        files = project.files(paths)
        tests = project.files([t for t in own_tests if is_test_file(t)])
        if files:
            out.append({
                "mode": "tests" if tests else "related",
                "dir": project.dir, "tool": project.tool, "command": project.command, "install": list(project.install),
                "path": posixpath.join(node_root, project.node, "bin") if project.node else "", "files": tests or files,
                "cache": (cached or {}).get(project.dir, ""),
            })  # fmt: skip
    return out


def verify_spec(
    projects: Sequence[TestProject], paths: Sequence[str], node_root: str, cached: Mapping[str, str] | None = None
) -> list[dict[str, Any]]:
    """The touched projects that declare a verify command."""
    return [
        {"dir": p.dir, "install": list(p.install), "verify": p.verify,
         "path": posixpath.join(node_root, p.node, "bin") if p.node else "", "cache": (cached or {}).get(p.dir, ""),
         "files": p.files(paths)}
        for p in projects
        if p.verify and any(p.owns(path) for path in paths)
    ]  # fmt: skip


def prepare_spec(projects: Sequence[TestProject], keys: Mapping[str, str], node_root: str) -> list[dict[str, Any]]:
    """For PREPARE: the projects to install and leave in ``$HOME/.gate-deps/<key>`` (dir -> key)."""
    return [
        {"dir": p.dir, "install": list(p.install), "keep": keys[p.dir],
         "path": posixpath.join(node_root, p.node, "bin") if p.node else ""}  # fmt: skip
        for p in projects
        if p.dir in keys
    ]


# Shared dependency-cache staging for execution and writer rooms. Rather than physically copying
# tens of thousands of package files on every round, each node_modules root, @scope folder, .bin shim
# folder, writable tool scratch folder (.cache, .vite, .tmp, .turbo) and .pnpm/node_modules hoist folder
# is materialized as a writable directory in the room, relative workspace symlinks are recreated verbatim
# so cross-package edits resolve against the room's live working tree, and third-party package subtrees
# point into the read-only cache via directory symlinks.
_STAGE_HELPERS = r"""
import hashlib, json, os, shutil, subprocess
_WRITABLE_DIRS = {".cache", ".vite", ".tmp", ".turbo", ".parcel-cache", ".eslintcache"}
def cached_node_modules(cache_dir):
    if not cache_dir:
        return []
    manifest = os.path.join(cache_dir, ".gate-deps-manifest.json")
    if os.path.isfile(manifest):
        try:
            with open(manifest, encoding="utf-8") as handle:
                entries = json.load(handle)
            if isinstance(entries, list) and entries and all(
                isinstance(e, str) and not os.path.isabs(e) and ".." not in e.split("/")
                and (e == "node_modules" or e.endswith("/node_modules"))
                for e in entries
            ):
                return entries
        except Exception:
            return []
        return []
    return ["node_modules"] if os.path.isdir(os.path.join(cache_dir, "node_modules")) else []
def clear_trees(paths):
    for p in paths:
        if os.path.islink(p):
            try:
                os.unlink(p)
            except OSError:
                pass
        elif os.path.exists(p):
            for top, dirs, _ in os.walk(p, followlinks=False):
                try:
                    os.chmod(top, 0o700)
                except OSError:
                    pass
                dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(top, d))]
            shutil.rmtree(p, ignore_errors=True)
def stage_tree(src, dst):
    os.makedirs(dst, mode=0o755, exist_ok=True)
    with os.scandir(src) as it:
        for entry in it:
            name, s, d = entry.name, entry.path, os.path.join(dst, entry.name)
            if entry.is_symlink():
                os.symlink(os.readlink(s), d)
            elif entry.is_dir(follow_symlinks=False):
                if name in _WRITABLE_DIRS:
                    os.makedirs(d, mode=0o755, exist_ok=True)
                elif name == ".bin":
                    os.makedirs(d, mode=0o755, exist_ok=True)
                    with os.scandir(s) as bit:
                        for b in bit:
                            bd = os.path.join(d, b.name)
                            if b.is_symlink():
                                os.symlink(os.readlink(b.path), bd)
                            elif b.is_file(follow_symlinks=False):
                                shutil.copyfile(b.path, bd)
                                os.chmod(bd, 0o755)
                            else:
                                os.listdir(b.path)
                                os.symlink(b.path, bd)
                elif name.startswith("@"):
                    stage_tree(s, d)
                elif name == ".pnpm":
                    os.makedirs(d, mode=0o755, exist_ok=True)
                    with os.scandir(s) as pit:
                        for p in pit:
                            pd = os.path.join(d, p.name)
                            if p.is_symlink():
                                os.symlink(os.readlink(p.path), pd)
                            elif p.name == "node_modules" and p.is_dir(follow_symlinks=False):
                                stage_tree(p.path, pd)
                            elif p.is_file(follow_symlinks=False):
                                shutil.copyfile(p.path, pd)
                                os.chmod(pd, 0o644)
                            else:
                                os.listdir(p.path)
                                os.symlink(p.path, pd)
                else:
                    os.listdir(s)
                    os.symlink(s, d)
            else:
                shutil.copyfile(s, d)
                os.chmod(d, 0o644)
"""

# The install, shared by the scripts below. Once per room: a later run in the same room (the candidate's tests
# over the base, after the base's own run) reuses it. The marker is outside the repository, where no staged
# file can put one. A project with a cache tree links/stages that instead; if staging fails, it installs.
INSTALL = _STAGE_HELPERS + r"""
def install(project, where, env, run):
    marker = os.path.join(os.environ["HOME"],
                          ".gate-installed-" + hashlib.sha256(project["dir"].encode()).hexdigest()[:16])
    if os.path.exists(marker):
        return None
    cache_dir = project.get("cache") or ""
    rels = cached_node_modules(cache_dir)
    if rels:
        staged = []
        ok = True
        for rel in rels:
            src = os.path.join(cache_dir, rel)
            dst = os.path.join(where, rel)
            if not os.path.isdir(src) or not os.path.isdir(os.path.dirname(dst)):
                continue
            clear_trees([dst])
            staged.append(dst)
            try:
                stage_tree(src, dst)
            except OSError:
                ok = False
                break
        if ok and staged:
            open(marker, "w").close()
            return None
        clear_trees(staged)
    for command in project["install"]:
        done = run(["sh", "-c", command], where, env)
        if done.returncode != 0:
            out = done.stdout.decode("utf-8", "replace")[-1500:]
            return f"{project['dir']}: {command!r} failed (exit {done.returncode}): " + out
    open(marker, "w").close()
    return None
"""

# Runs inside the execution room with ``python3 -I``: argv = repo dir, JSON spec; stdin = a nonce that frames
# the report. Everything the tools print is captured, so it cannot be taken for the report.
RUNNER = INSTALL + r"""
import json, re, sys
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
    failed = install(project, where, env, run)
    if failed:
        notes.append(failed)
        continue
    # A fresh, unguessable name outside the repository, removed first: a report left by the candidate's
    # own code (an install hook) cannot be taken for the runner's.
    report = os.path.join(os.environ.get("HOME", root), f".gate-report-{number}-{os.urandom(8).hex()}.json")
    if os.path.exists(report):
        os.remove(report)
    own = project.get("mode") == "tests"  # just the change's own test files; else the tests related to its files
    if project["tool"] == "vitest":
        extra = ["run" if own else "related", *([] if own else ["--run"]), *files, "--reporter=json",
                 "--outputFile=" + report, "--passWithNoTests"]
    else:
        extra = ["--runTestsByPath" if own else "--findRelatedTests", *files, "--json", "--outputFile=" + report,
                 "--passWithNoTests"]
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
VERIFY = INSTALL + r"""
import json, sys
root, projects = os.path.abspath(sys.argv[1]), json.loads(sys.argv[2])
def run(argv, cwd, env):
    return subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT)
code = 0
for project in projects:
    where = os.path.join(root, project["dir"])
    env = dict(os.environ, CI="1", AUTOPILOT_CHANGED_FILES="\n".join(project.get("files") or ()))
    if project["path"]:
        env["PATH"] = project["path"] + os.pathsep + env.get("PATH", "")
    # Right after the test run in the same room, the install is done already (the test runner's marker).
    print(f"== {project['dir']}: install", flush=True)
    failed = install(project, where, env, run)
    if failed:
        print(f"verify: {failed}", flush=True)
        code = 1
        continue
    print(f"== {project['dir']}: {project['verify']}", flush=True)
    done = run(["sh", "-c", project["verify"]], where, env)
    sys.stdout.write(done.stdout.decode("utf-8", "replace")[-3000:])
    if done.returncode != 0:
        print(f"verify: {project['dir']} failed (exit {done.returncode})", flush=True)
        code = 1
if code == 0:
    print("verify: ok", flush=True)
sys.exit(code)
"""


# Install only, for the dependency cache: argv = repo dir, JSON prepare_spec. Prints one line per project kept.
PREPARE = INSTALL + r"""
import sys
root, projects = os.path.abspath(sys.argv[1]), json.loads(sys.argv[2])
def run(argv, cwd, env):
    return subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT)
for project in projects:
    where = os.path.join(root, project["dir"])
    if not os.path.isfile(os.path.join(where, "package.json")):
        continue
    env = dict(os.environ, CI="1")
    if project["path"]:
        env["PATH"] = project["path"] + os.pathsep + env.get("PATH", "")
    failed = install(project, where, env, run)
    found = []
    if not failed:
        for top, dirs, _ in os.walk(where):
            if "node_modules" in dirs:
                rel = os.path.relpath(os.path.join(top, "node_modules"), where).replace(os.sep, "/")
                found.append(rel)
                dirs.remove("node_modules")
            dirs[:] = [d for d in dirs if d != ".git"]
        found.sort()
    if not failed and not found:
        failed = "no node_modules after the install"
    if not failed:
        keep = os.path.join(os.environ["HOME"], ".gate-deps", project["keep"])
        os.makedirs(keep, exist_ok=True)
        for rel in found:
            src = os.path.join(where, rel)
            dst = os.path.join(keep, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if run(["cp", "-R", "--preserve=mode,timestamps,links", src, dst], where, env).returncode != 0:
                failed = f"could not copy {rel} for the cache"
                break
        if not failed:
            with open(os.path.join(keep, ".gate-deps-manifest.json"), "w", encoding="utf-8") as handle:
                json.dump(found, handle)
    print(f"failed {failed[-300:]}" if failed else f"kept {project['keep']}", flush=True)
"""

# Runs in the writer's room with ``python3 -I``: argv = repo dir, JSON spec (writer_spec). Stages each project's
# cached dependencies (the base's, from the read-only cache) so the writer can type-check and run related tests
# before it hands its patch back. Nothing is installed here: a project without a cache tree is left as it is, and
# one whose node_modules the snapshot already has is not touched. Each ready project's node_modules is added to
# .git/info/exclude, so the staged tree is never part of the writer's patch. Prints "ready DIR" per project.
WORK_DEPS = _STAGE_HELPERS + r"""
import sys
root, projects = os.path.abspath(sys.argv[1]), json.loads(sys.argv[2])
exclude = os.path.join(root, ".git", "info", "exclude")
for project in projects:
    where = os.path.join(root, project["dir"])
    if not os.path.isfile(os.path.join(where, "package.json")):
        continue
    rels = [
        rel for rel in cached_node_modules(project["cache"])
        if os.path.isdir(os.path.join(project["cache"], rel))
        and os.path.isdir(os.path.dirname(os.path.join(where, rel)))
    ]
    if not rels:
        continue
    if any(os.path.lexists(os.path.join(where, rel)) for rel in rels):
        continue  # the repository has one of its own: never overwritten
    # Excluded before anything is staged: a stage cut short (a time-out) must not reach the patch either.
    os.makedirs(os.path.dirname(exclude), exist_ok=True)
    prefix = project["dir"].strip("/") + "/" if project["dir"] != "." else ""
    with open(exclude, "a", encoding="utf-8") as handle:
        for rel in rels:
            handle.write("/" + prefix + rel + "/\n")
    staged, ok = [], True
    for rel in rels:
        cached = os.path.join(project["cache"], rel)
        target = os.path.join(where, rel)
        staged.append(target)
        try:
            stage_tree(cached, target)
        except OSError:
            ok = False
            break
    if not ok:
        clear_trees(staged)
        continue
    print("ready " + project["dir"], flush=True)
"""


def writer_spec(
    projects: Sequence[TestProject], node_root: str, cached: Mapping[str, str], scope: Sequence[str] = ()
) -> list[dict[str, Any]]:
    """For WORK_DEPS: every project that has a cache tree for the tree the writer starts from. ``scope``: the files
    the work is known to be about (what the candidate already changes, what the analysis names): only the projects
    owning one of them are copied (each copy is hundreds of megabytes); none known, or none of them in a project
    with a cache, and every project is. The gate's own test runs still cover every project the change touches."""
    have = [p for p in projects if cached.get(p.dir)]
    mine = [p for p in have if any(p.owns(f) for f in scope)]
    return [
        {"dir": p.dir, "cache": cached[p.dir], "path": posixpath.join(node_root, p.node, "bin") if p.node else "",
         "verify": p.verify, "command": p.command, "tool": p.tool}  # fmt: skip
        for p in (mine or have)
    ]


def writer_note(ready: Sequence[Mapping[str, Any]]) -> str:
    """What the writer is told about the dependencies in its room ("" when none are)."""
    if not ready:
        return ""
    lines = []
    for p in ready:
        path = f"PATH={p['path']}:$PATH " if p["path"] else ""
        checks = [f"`cd {p['dir']} && {path}{p['verify']}`"] if p["verify"] else []
        if p["tool"] != "none":
            related = "vitest related --run FILES" if p["tool"] == "vitest" else "jest --findRelatedTests FILES"
            cmd = f"cd {p['dir']} && {path}node_modules/.bin/{related}"
            checks.append(f"the unit tests related to your files (`{cmd}`)")
        lines.append(f"- {p['dir']}: " + "; ".join(checks))
    return (
        "\n\nThis room has the dependencies installed (copied from the base branch, no network needed) for:\n"
        + "\n".join(lines)
        + "\nBefore you finish, run these for each project you changed and fix what they report. The node_modules "
        "folders are not part of your change; do not edit them."
    )
