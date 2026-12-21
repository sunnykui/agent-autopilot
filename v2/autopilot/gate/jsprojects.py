"""JavaScript and TypeScript test projects (vitest, jest), declared by the owner in the host file."""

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
    format: str = ""

    def owns(self, path: str) -> bool:
        return self.dir == "." or path.startswith(self.dir.rstrip("/") + "/")  # ".": the repository root

    def files(self, paths: Sequence[str]) -> list[str]:
        """The changed files of this project, relative to its directory (what related tests start from)."""
        return [posixpath.relpath(p, self.dir) for p in paths if self.owns(p)]

    def deps_key(self, files: Mapping[str, str]) -> str:
        """The cache key of this project's installed dependencies; ``files``: the tree's files under ``dir`..."""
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
    """What the room runner gets: the touched projects with the files their related tests start from (\"..."""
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
    """For WORK_DEPS: every project that has a cache tree for the tree the writer starts from."""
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
