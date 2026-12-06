"""The builder and the GitOps driver against real git repositories and a real HTTP endpoint."""

from __future__ import annotations

import json
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from autopilot.kernel.interfaces import PreconditionFailed, TargetVersion
from autopilot.plugins.build_archive import GitArchiveBuilder
from autopilot.plugins.deliver_gitops import GitOpsFileDriver


def git(cwd: Path, *args: str) -> str:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    return subprocess.run(["git", *who, *args], cwd=cwd, env=env, capture_output=True, check=True).stdout.decode().strip()


class Answers(BaseHTTPRequestHandler):
    replies: dict[str, object] = {}

    def do_GET(self) -> None:  # noqa: N802
        body = json.dumps(self.replies.get(self.path, {})).encode()
        self.send_response(200 if self.path in self.replies else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


class PluginTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Answers)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.deploy = self.root / "deploy.git"
        git(self.root, "init", "-q", "--bare", "-b", "main", str(self.deploy))
        self.driver = GitOpsFileDriver(self.deploy, {"dev": {"file": "dev.json", "instances": [self.url],
                                                             "migrations": f"{self.url}/migrations"}})

    def test_the_same_commit_builds_the_same_artifact(self) -> None:
        work = self.root / "src"
        work.mkdir()
        git(work, "init", "-q", "-b", "main")
        (work / "app.py").write_text("x = 1\n")
        git(work, "add", "-A")
        git(work, "commit", "-q", "-m", "one")
        sha = git(work, "rev-parse", "HEAD")
        store = self.root / "store"
        store.mkdir()
        builder = GitArchiveBuilder(store, mirrors=lambda repo: work / ".git")
        first = builder.build("o/r", sha)
        self.assertEqual(builder.build("o/r", sha), first)
        self.assertTrue((store / f"{first.removeprefix('sha256:')}.tar").is_file())

    def test_writes_are_conditional_and_survive_unrelated_commits(self) -> None:
        self.assertIsNone(self.driver.observe("dev").declared)
        one = TargetVersion("sha256:aa", 1)
        self.driver.write("dev", one, expected=None)
        self.assertEqual(self.driver.observe("dev").declared, one)
        with self.assertRaises(PreconditionFailed):
            self.driver.write("dev", TargetVersion("sha256:bb", 2), expected=None)
        # Someone commits an unrelated file: the gate's next write still goes through on top of it.
        clone = self.root / "clone"
        git(self.root, "clone", "-q", str(self.deploy), str(clone))
        (clone / "README").write_text("notes\n")
        git(clone, "add", "-A")
        git(clone, "commit", "-q", "-m", "notes")
        git(clone, "push", "-q", "origin", "main")
        two = TargetVersion("sha256:bb", 2)
        self.driver.write("dev", two, expected=one)
        self.assertEqual(self.driver.observe("dev").declared, two)
        git(clone, "pull", "-q")
        self.assertTrue((clone / "README").exists())

    def test_what_instances_serve_and_what_the_database_applied(self) -> None:
        self.driver.write("dev", TargetVersion("sha256:aa", 1), expected=None)
        Answers.replies = {"/version": {"digest": "sha256:aa"}, "/migrations": {"applied": ["0001.sql"]}}
        seen = self.driver.observe("dev")
        self.assertTrue(seen.converged)
        self.assertEqual(self.driver.applied_migrations("dev"), frozenset({"0001.sql"}))
        Answers.replies = {"/version": {"digest": "sha256:old"}}
        self.assertFalse(self.driver.observe("dev").converged)
        self.assertIsNone(self.driver.applied_migrations("dev"))  # unreadable is not "none applied"


if __name__ == "__main__":
    unittest.main()
