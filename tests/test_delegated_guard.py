"""Delegated projects under the thin guard: no GitHub credential inside, a host-side broker does pushes and `gh` calls."""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import http.server
import io
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "skills" / "agent-autopilot" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from ap_core import delegated_guard as dg  # noqa: E402
from ap_core.models import PolicyFreezeError, WorkflowConfig  # noqa: E402

REPO = "acme/widget"
ZERO = "0" * 40


def _cfg(extra: dict, *, workspace: str = str(Path.home() / "ws")) -> WorkflowConfig:
    return WorkflowConfig(
        project_id="p", kind="delegated", enabled=True, repos=(REPO,), workspace_path=workspace, delegated_cmd="true", extra=extra
    )


def _git(repo: Path, *args: str, inp: bytes | None = None) -> bytes:
    env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, input=inp, env=env).stdout


def _commit(repo: Path, files: dict[str, str], msg: str) -> str:
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@e", "commit", "-q", "-m", msg)
    return _git(repo, "rev-parse", "HEAD").decode().strip()


def _pkt(payload: bytes) -> bytes:
    return f"{len(payload) + 4:04x}".encode() + payload


def _push_body(updates: list[tuple[str, str, str]], pack: bytes, caps: str = "report-status side-band-64k") -> bytes:
    out = b""
    for i, (old, new, ref) in enumerate(updates):
        line = f"{old} {new} {ref}".encode()
        if i == 0:
            line += b"\0" + caps.encode()
        out += _pkt(line + b"\n")
    return out + b"0000" + pack


class GuardSettingsTest(unittest.TestCase):
    def test_absent_means_today_behaviour(self) -> None:
        self.assertIsNone(dg.guard_settings_from_cfg(_cfg({})))
        self.assertIsNone(dg.guard_settings_from_cfg(_cfg({"delegated_isolation": "host"})))

    def test_thin_settings_parse(self) -> None:
        home = Path.home()
        s = dg.guard_settings_from_cfg(
            _cfg(
                {"delegated_isolation": "thin", "delegated_rw_paths": ["~/one2x-work"], "delegated_ssh_hosts": ["win"]},
                workspace=str(home / "ws"),
            )
        )
        assert s is not None
        self.assertEqual(s.repo, REPO)
        self.assertEqual(s.branch_prefix, "agent/")
        self.assertIn(str(home / "ws"), s.rw_paths)
        self.assertIn(str(home / "one2x-work"), s.rw_paths)
        self.assertEqual(s.ssh_hosts, ("win",))
        self.assertEqual(dg.GuardSettings.from_json(s.to_json()), s)

    def test_rw_paths_cannot_reopen_credentials(self) -> None:
        # cargo's registry is a copy-on-write overlay now: writable inside, never written through to the host
        for bad in ("~/.ssh", "~/.config/gh", "~/.config", "~/.local/state/agent-autopilot", "/etc", "~", "~/../x", "~/.orca",
                    "~/.cargo/registry", "~/.Xauthority", "~/.claude/skills"):
            with self.subTest(bad=bad), self.assertRaises(PolicyFreezeError):
                dg.guard_settings_from_cfg(_cfg({"delegated_isolation": "thin", "delegated_rw_paths": [bad]}))

    def test_unknown_isolation_and_ssh_alias_rejected(self) -> None:
        with self.assertRaises(PolicyFreezeError):
            dg.guard_settings_from_cfg(_cfg({"delegated_isolation": "sandbox-ish"}))
        with self.assertRaises(PolicyFreezeError):
            dg.guard_settings_from_cfg(_cfg({"delegated_isolation": "thin", "delegated_ssh_hosts": ["win;rm"]}))

    def test_new_keys_parse_and_validate(self) -> None:
        s = dg.guard_settings_from_cfg(_cfg({"delegated_isolation": "thin", "delegated_dispatch_workflows": ["ci.yml"],
                                              "delegated_tcp_ports": [443, 22], "delegated_ro_paths": ["~/.dotnet"]}))
        assert s is not None
        self.assertEqual(s.dispatch_workflows, ("ci.yml",))
        self.assertEqual(s.tcp_ports, (22, 443))
        self.assertEqual(s.ro_paths, (str(Path.home() / ".dotnet"),))
        self.assertEqual(dg.GuardSettings.from_json(s.to_json()), s)
        for extra in ({"delegated_dispatch_workflows": ["../x"]}, {"delegated_tcp_ports": [0]}, {"delegated_tcp_ports": ["443"]},
                      {"delegated_ro_paths": ["~/.ssh"]}, {"delegated_ro_paths": ["~/.config/gh/hosts.yml"]},
                      {"delegated_ro_paths": ["~/.local"]}, {"delegated_ro_paths": ["~/.claude.json"]}):
            with self.subTest(extra=extra), self.assertRaises(PolicyFreezeError):
                dg.guard_settings_from_cfg(_cfg({"delegated_isolation": "thin", **extra}))

    def test_base_ref_normalized(self) -> None:
        cfg = _cfg({"delegated_isolation": "thin"})
        s = dg.guard_settings_from_cfg(dataclasses.replace(cfg, authorized_base_ref="refs/heads/main"))
        assert s is not None
        self.assertEqual(s.base_ref, "main")
        with self.assertRaises(PolicyFreezeError):
            dg.guard_settings_from_cfg(dataclasses.replace(cfg, authorized_base_ref="ma in"))

    def test_single_repo_required(self) -> None:
        cfg = WorkflowConfig(
            project_id="p", kind="delegated", enabled=True, repos=("a/b", "c/d"), workspace_path="/w", extra={"delegated_isolation": "thin"}
        )
        with self.assertRaises(PolicyFreezeError):
            dg.guard_settings_from_cfg(cfg)


class SshConfigTest(unittest.TestCase):
    CONF = (
        "Host github.com\n\tHostName github.com\n\tIdentityFile ~/.ssh/github-key\n"
        "Host win\n\tHostName 10.0.0.1\n\tUser Admin\n\tIdentityFile ~/.ssh/win-e2e\n\tControlPath ~/.ssh/cm-%C\n"
        "Host mac\n\tHostName 10.0.0.2\n\tIdentityFile ~/.ssh/mac-e2e\n"
    )

    def test_only_allowed_blocks_and_their_keys(self) -> None:
        text, keys = dg.extract_ssh_host_blocks(self.CONF, ("win",), home=Path("/home/u"))
        self.assertIn("Host win", text)
        self.assertNotIn("github", text)
        self.assertNotIn("mac", text)
        self.assertEqual(keys, ("/home/u/.ssh/win-e2e",))

    def test_missing_alias_and_include_rejected(self) -> None:
        with self.assertRaises(dg.GuardError):
            dg.extract_ssh_host_blocks(self.CONF, ("nope",), home=Path("/home/u"))
        with self.assertRaises(dg.GuardError):
            dg.extract_ssh_host_blocks("Include other\nHost win\n\tHostName x\n", ("win",), home=Path("/home/u"))
        with self.assertRaises(dg.GuardError):
            dg.extract_ssh_host_blocks("Host win\n\tProxyCommand nc %h %p\n", ("win",), home=Path("/home/u"))

    def test_keys_shared_with_other_hosts_or_default_names_refused(self) -> None:
        shared = "Host win\n\tHostName 1.1.1.1\n\tIdentityFile ~/.ssh/k\nHost mac\n\tHostName 2.2.2.2\n\tIdentityFile ~/.ssh/k\n"
        with self.assertRaisesRegex(dg.GuardError, "also used"):
            dg.extract_ssh_host_blocks(shared, ("win",), home=Path("/home/u"))
        dflt = "Host win\n\tHostName 1.1.1.1\n\tIdentityFile ~/.ssh/id_ed25519\n"
        with self.assertRaisesRegex(dg.GuardError, "default"):
            dg.extract_ssh_host_blocks(dflt, ("win",), home=Path("/home/u"))
        both = shared.replace("Host mac", "Host win2")
        dg.extract_ssh_host_blocks(both, ("win", "win2"), home=Path("/home/u"))  # shared only among allowed aliases is fine

    def test_include_anywhere_and_symlinked_default_keys_refused(self) -> None:
        with self.assertRaisesRegex(dg.GuardError, "Include"):
            dg.extract_ssh_host_blocks("Host win\n\tHostName 1.1.1.1\n\tIdentityFile ~/.ssh/k\nHost mac\n\tInclude more.conf\n", ("win",), home=Path("/home/u"))
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        (d / ".ssh").mkdir()
        (d / ".ssh" / "id_ed25519").write_text("k")
        (d / ".ssh" / "winkey").symlink_to(d / ".ssh" / "id_ed25519")
        with self.assertRaisesRegex(dg.GuardError, "default"):
            dg.extract_ssh_host_blocks("Host win\n\tHostName 1.1.1.1\n\tIdentityFile ~/.ssh/winkey\n", ("win",), home=d)
        (d / ".ssh" / "k").write_text("k")
        (d / ".ssh" / "k-alias").symlink_to(d / ".ssh" / "k")
        with self.assertRaisesRegex(dg.GuardError, "also used"):
            dg.extract_ssh_host_blocks("Host win\n\tHostName 1.1.1.1\n\tIdentityFile ~/.ssh/k\nHost mac\n\tHostName 2.2.2.2\n"
                                       "\tIdentityFile ~/.ssh/k-alias\n", ("win",), home=d)

    def test_github_never_handed_over(self) -> None:
        conf = self.CONF + "Host gh2\n\tHostName GitHub.com.\n\tIdentityFile ~/.ssh/k\nHost ssh-gh\n\tHostName ssh.github.com\n"
        for alias in ("github.com", "gh2", "ssh-gh"):
            with self.subTest(alias=alias), self.assertRaises(dg.GuardError):
                dg.extract_ssh_host_blocks(conf, (alias,), home=Path("/home/u"))
        with self.assertRaises(dg.GuardError):  # no HostName: ssh would dial the alias itself
            dg.extract_ssh_host_blocks("Host box\n\tUser x\n", ("box",), home=Path("/home/u"))
        with self.assertRaises(dg.GuardError):
            dg.extract_ssh_host_blocks("Host box\n\tHostName 1.2.3.4\n\tIdentityFile ~/.ssh/%h\n", ("box",), home=Path("/home/u"))


class GhPolicyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.p = dg.GhPolicy(repo=REPO, branch_prefix="agent/", base_ref="main", dispatch_workflows=("ci.yml",))

    def ok(self, argv: list[str], branch: str = "") -> list[str]:
        return self.p.check(argv, cwd_branch=branch).argv

    def blocked(self, argv: list[str], branch: str = "") -> None:
        with self.assertRaises(dg.Blocked):
            self.p.check(argv, cwd_branch=branch)

    def test_reads_and_issue_ops_pass(self) -> None:
        self.assertEqual(self.ok(["pr", "list", "--state", "open", "--json", "number"]), ["pr", "list", "--state", "open", "--json", "number"])
        self.ok(["issue", "edit", "12", "--add-label", "agent:auto"])
        self.ok(["issue", "close", "12", "-c", "done"])
        self.ok(["run", "rerun", "123", "--failed"])
        self.ok(["workflow", "run", "ci.yml", "--ref", "agent/12-x"])
        self.ok(["-R", REPO, "pr", "view", "3"])
        self.ok(["pr", "view", "3", "--repo=ACME/Widget"])
        self.ok(["auth", "status"])

    def test_other_repo_and_secret_commands_blocked(self) -> None:
        self.blocked(["pr", "list", "-R", "acme/other"])
        self.blocked(["pr", "view", "https://github.com/acme/other/pull/1"])
        self.blocked(["auth", "token"])
        self.blocked(["auth", "status", "--show-token"])
        self.blocked(["secret", "list"])
        self.blocked(["repo", "clone", "acme/other"])
        self.blocked(["pr", "checkout", "3"])
        self.blocked(["pr", "merge", "3", "--admin"])
        self.blocked(["api", "--hostname", "x.example", "repos/acme/widget"])
        self.blocked(["alias", "set", "x", "y"])
        self.blocked(["extension", "install", "x/y"])

    def test_api_scope(self) -> None:
        self.ok(["api", "repos/acme/widget/issues?state=open", "--paginate", "--slurp"])
        self.ok(["api", "/repos/{owner}/{repo}/pulls/3"])
        self.ok(["api", "-X", "POST", "repos/acme/widget/issues/3/comments", "-f", "body=hi"])
        self.ok(["api", "repos/acme/widget/actions/runs/9/rerun-failed-jobs", "--method", "POST"])
        self.blocked(["api", "graphql", "-f", "query=x"])
        self.ok(["api", "user"])  # read-only: the release flow checks which login it comments as
        self.blocked(["api", "-X", "PATCH", "user", "-f", "bio=x"])
        self.blocked(["api", "user/repos"])
        self.blocked(["api", "repos/acme/other/issues"])
        self.blocked(["api", "repos/acme/widget/../other/issues"])
        self.blocked(["api", "repos/acme/widget%2f..%2fother"])
        # fields without -X default to POST: must still be on the mutation allowlist
        self.blocked(["api", "repos/acme/widget/actions/secrets/X", "-f", "encrypted_value=x"])
        self.blocked(["api", "-X", "PUT", "repos/acme/widget/pulls/3/merge"])
        self.blocked(["api", "-X", "DELETE", "repos/acme/widget/git/refs/heads/main"])
        self.blocked(["api", "--verbose", "repos/acme/widget"])

    def test_pr_create_head_must_be_agent_branch(self) -> None:
        out = self.ok(["pr", "create", "--title", "t", "--body", "b"], branch="agent/12-fix")
        self.assertEqual(out[-4:], ["--head", "agent/12-fix", "--base", "main"])
        self.blocked(["pr", "create", "--title", "t", "--body", "b"], branch="main")
        self.blocked(["pr", "create", "--title", "t", "--body", "b", "--head", "feature/x"])
        self.blocked(["pr", "create", "--title", "t", "--body", "b", "--head", "agent/1", "--base", "release"])
        self.blocked(["pr", "edit", "3", "--base", "release"])

    def test_pr_without_selector_uses_sandbox_branch(self) -> None:
        self.assertEqual(self.ok(["pr", "view", "--json", "number"], branch="agent/12-fix"), ["pr", "view", "--json", "number", "agent/12-fix"])
        self.assertEqual(self.ok(["pr", "checks", "7"], branch="agent/12-fix"), ["pr", "checks", "7"])

    def test_merge_needs_a_verified_agent_pr(self) -> None:
        res = self.p.check(["pr", "merge", "7", "--squash"], cwd_branch="")
        self.assertEqual(res.merge_selector, "7")
        self.assertIsNone(self.p.check(["pr", "view", "7"], cwd_branch="").merge_selector)

    def test_jq_and_templates_never_reach_the_host(self) -> None:
        for argv in (["api", "repos/acme/widget", "--jq", ".x"], ["api", "repos/acme/widget", "--jq=.x"], ["pr", "list", "-q", ".x"],
                     ["pr", "list", "-t", "{{.}}"], ["pr", "list", "--template", "{{.}}"], ["run", "view", "1", "-t", "x"],
                     ["issue", "list", "--json", "title", "--template={{.}}"]):
            with self.subTest(argv=argv):
                self.blocked(argv)
        self.ok(["pr", "create", "-t", "title", "-b", "body"], branch="agent/1-x")  # -t is the title here

    def test_file_arguments_only_shipped_attachments(self) -> None:
        for argv in (["issue", "comment", "3", "--body-file", "/etc/passwd"], ["pr", "comment", "3", "-F", "/home/u/.ssh/id"],
                     ["pr", "create", "-t", "x", "-F", "../x"], ["api", "repos/acme/widget/issues", "--input", "/home/u/.netrc"],
                     ["api", "repos/acme/widget/issues/3/comments", "-F", "body=@/home/u/.config/gh/hosts.yml"],
                     ["issue", "comment", "3", "--body-file=/proc/self/environ"]):
            with self.subTest(argv=argv):
                self.blocked(argv, branch="agent/1-x")
        self.ok(["issue", "comment", "3", "--body-file", "@@APF0@@"])
        self.ok(["api", "repos/acme/widget/issues/3/comments", "-F", "body=@@@APF1@@"])
        self.ok(["api", "repos/acme/widget/issues/3/comments", "-F", "n=3"])

    def test_clusters_and_attached_values_refused_but_markdown_text_passes(self) -> None:
        for argv in (["pr", "merge", "7", "-sd"], ["pr", "list", "-Racme/other"], ["auth", "status", "-at"], ["auth", "status", "-t"],
                     ["auth", "status", "-h", "x"], ["pr", "edit", "3", "-Brelease"], ["pr", "view", "3", "--body", "-Racme/other"]):
            with self.subTest(argv=argv):
                self.blocked(argv)
        self.ok(["issue", "comment", "3", "--body", "- item one\n- item two"])
        self.ok(["pr", "list", "--limit", "-1"])

    def test_cwd_branch_is_validated(self) -> None:
        for branch in ("agent/", "agent/../main", "agent/x --admin", "main", "agent/x.lock", "agent//x", "agent/.x"):
            with self.subTest(branch=branch):
                self.blocked(["pr", "view"], branch=branch)
                self.blocked(["pr", "merge", "--squash"], branch=branch)

    def test_pr_base_cannot_be_changed(self) -> None:
        for argv in (["pr", "edit", "3", "-B", "release"], ["pr", "edit", "3", "--base=release"], ["pr", "edit", "-B", "x"]):
            with self.subTest(argv=argv):
                self.blocked(argv, branch="agent/1-x")
        self.assertEqual(self.ok(["pr", "create", "-t", "x", "-b", "y"], branch="agent/1-x")[-2:], ["--base", "main"])

    def test_workflow_dispatch_allowlist(self) -> None:
        self.assertEqual(self.ok(["workflow", "run", "ci.yml"])[-2:], ["--ref", "main"])
        self.ok(["workflow", "run", "ci.yml", "-r", "agent/3-x", "-f", "a=b"])
        self.blocked(["workflow", "run", "release.yml", "--ref", "main"])
        self.blocked(["workflow", "run", "ci.yml", "--ref", "release"])
        self.blocked(["workflow", "run", "ci.yml", "--ref", "agent/../main"])
        self.blocked(["api", "-X", "POST", "repos/acme/widget/actions/workflows/ci.yml/dispatches", "-f", "ref=main"])
        self.blocked(["api", "repos/acme/widget/dispatches", "-f", "event_type=x"])
        nope = dg.GhPolicy(repo=REPO, branch_prefix="agent/", base_ref="main")
        with self.assertRaises(dg.Blocked):
            nope.check(["workflow", "run", "ci.yml"])

    def test_rerun_and_cancel_are_checked_against_the_run(self) -> None:
        self.assertEqual(self.p.check(["run", "rerun", "123", "--failed"]).run_check, ("run", "123"))
        self.assertEqual(self.p.check(["run", "cancel", "9"]).run_check, ("run", "9"))
        self.assertEqual(self.p.check(["run", "rerun", "--job", "55"]).run_check, ("job", "55"))
        self.assertEqual(self.p.check(["api", "-X", "POST", "repos/acme/widget/actions/runs/9/cancel"]).run_check, ("run", "9"))
        self.assertEqual(self.p.check(["api", "-X", "POST", "repos/acme/widget/actions/jobs/5/rerun"]).run_check, ("job", "5"))
        self.blocked(["run", "rerun", "abc"])
        self.blocked(["run", "rerun", "1", "--job", "2"])

    def test_merge_argv_is_rebuilt_without_selector(self) -> None:
        d = self.p.check(["pr", "merge", "--squash", "7", "--subject", "7"])
        self.assertEqual((d.argv, d.merge_selector, d.serialize), (["pr", "merge", "--squash", "--subject", "7"], "7", True))
        self.blocked(["pr", "merge", "7", "--admin"])
        self.blocked(["pr", "merge", "7", "--match-head-commit", "a" * 40])

    def test_repeated_single_value_flags_refused(self) -> None:
        # pflag keeps the LAST value; a policy reading the first one would be fooled
        for argv in (["api", "-X", "GET", "-X", "POST", "repos/acme/widget/git/refs", "-f", "ref=refs/heads/main"],
                     ["api", "-X", "GET", "--method", "POST", "repos/acme/widget/pulls/3/merge"],
                     ["run", "rerun", "--job", "1", "--job", "2"], ["run", "rerun", "-j", "1", "--job=2"],
                     ["pr", "create", "-t", "x", "-B", "main", "-B", "release"], ["pr", "create", "-t", "x", "-H", "agent/1", "-H", "feature"],
                     ["workflow", "run", "ci.yml", "--ref", "main", "--ref", "release"],
                     ["api", "repos/acme/widget/issues", "--input", "@@APF0@@", "--input", "@@APF1@@"]):
            with self.subTest(argv=argv):
                self.blocked(argv, branch="agent/1-x")
        self.ok(["issue", "edit", "3", "--add-label", "a", "--add-label", "b"])
        self.ok(["api", "repos/acme/widget/issues/3/comments", "-f", "body=x", "-f", "z=y"])

    def test_unknown_flags_and_bool_values_refused(self) -> None:
        for argv in (["pr", "diff", "--exclude", "7", "https://github.com/acme/other/pull/1"], ["pr", "view", "3", "--frobnicate"],
                     ["pr", "merge", "7", "--delete-branch=true"], ["pr", "comment", "3", "--attach", "x.png", "-b", "x"],
                     ["issue", "create", "-t", "x", "--recover", "f.json"], ["pr", "close", "3", "-d"], ["pr", "close", "3", "--delete-branch"],
                     ["issue", "edit", "3", "--add-sub-issue", "https://github.com/acme/widget/issues/9"],
                     ["issue", "close", "3", "--duplicate-of", "9"], ["pr", "create", "-t", "x", "--project", "Roadmap"]):
            with self.subTest(argv=argv):
                self.blocked(argv, branch="agent/1-x")

    def test_selectors_never_reach_other_repositories(self) -> None:
        for argv in (["issue", "view", "https://github.com/%6Fther/secret/issues/1"], ["issue", "comment", "https://github.com/other/x/issues/1", "-b", "x"],
                     ["issue", "view", "other/secret#1"], ["repo", "view", "other/secret"], ["repo", "view", "github.localhost/o/r"],
                     ["issue", "view", "https://github.localhost/acme/widget/issues/1"], ["pr", "view", "https://github.com/acme/widget/pull/1/../../x"],
                     ["pr", "view", "3", "4"], ["pr", "diff", "https://github.com/acme/widget%2Fx/pull/1"], ["issue", "view"],
                     ["label", "list", "x"], ["run", "view", "other"]):
            with self.subTest(argv=argv):
                self.blocked(argv, branch="agent/1-x")
        self.ok(["issue", "view", "https://github.com/acme/widget/issues/12"])
        self.ok(["pr", "view", "https://github.com/Acme/Widget/pull/3", "--json", "number"])

    def test_round3_search_selector_and_functional_fixes(self) -> None:
        for argv in (["issue", "list", "--search", "x ) OR ( repo:other/private"], ["pr", "list", "-S", "repo:other/private"],
                     ["issue", "list", "--search", "a OR b"], ["workflow", "view", "--", "-w"], ["workflow", "view", "-x"]):
            with self.subTest(argv=argv):
                self.blocked(argv)
        self.ok(["pr", "list", "--search", "fix login crash"])
        self.ok(["issue", "create", "-t", "bug", "-b", "see https://github.com/other/x/issues/1"])  # links in text are just text
        self.ok(["pr", "comment", "3", "--body", "upstream: https://github.com/other/x/pull/9"])
        self.ok(["pr", "diff", "3", "--exclude", "a/*", "--exclude", "b/*"])
        self.ok(["workflow", "view", "ci.yml"])
        q = "query($id: ID!) { node(id: $id) { ... on IssueComment { databaseId } } }"
        self.blocked(["api", "graphql", "-f", "query=" + q, "-f", "id=x"])  # databaseId errors on big ids and gh still prints data

    def test_graphql_only_reads_one_comment_node(self) -> None:
        q = "query($id: ID!) { node(id: $id) { ... on IssueComment { fullDatabaseId url issue { url } author { login } body } } }"
        d = self.p.check(["api", "graphql", "-f", "query=" + q, "-f", "id=IC_kwDOabc"])
        self.assertTrue(d.graphql_node)
        for bad in ("mutation { addComment(input: {}) { clientMutationId } }",
                    "query($id: ID!) { node(id: $id) { ... on IssueComment { author { ... on User { repositories(first: 5) { nodes { name } } } } } } }",
                    "query($id: ID!) { node(id: $id) { id } } query { viewer { login } }",
                    "query($id: ID!) { repository(owner: \"o\", name: \"r\") { id } }"):
            with self.subTest(q=bad):
                self.blocked(["api", "graphql", "-f", "query=" + bad, "-f", "id=x"])
        self.blocked(["api", "graphql", "-f", "query=" + q, "-f", "id=x", "-f", "other=1"])
        self.blocked(["api", "graphql", "-F", "query=@@@APF0@@", "-f", "id=x"])

    def test_reviews_cannot_be_submitted_as_the_owner(self) -> None:
        self.blocked(["api", "repos/acme/widget/pulls/99/reviews", "-f", "event=APPROVE"])
        self.blocked(["api", "-X", "POST", "repos/acme/widget/pulls/99/reviews/1/events", "-f", "event=APPROVE"])

    def test_merge_verdict(self) -> None:
        good = {"headRefName": "agent/7-x", "baseRefName": "main", "isCrossRepository": False, "changedFiles": 1}
        dg.verify_merge_target(good, ["src/a.rs"], branch_prefix="agent/", base_ref="main", protected=(".github",))
        for pr, files in (
            ({**good, "headRefName": "feature/x"}, ["src/a.rs"]),
            ({**good, "baseRefName": "release"}, ["src/a.rs"]),
            ({**good, "isCrossRepository": True}, ["src/a.rs"]),
            (good, [".github/workflows/ci.yml"]),
            ({**good, "changedFiles": 2}, ["src/a.rs"]),
        ):
            with self.subTest(pr=pr, files=files), self.assertRaises(dg.Blocked):
                dg.verify_merge_target(pr, files, branch_prefix="agent/", base_ref="main", protected=(".github",))


class ReceivePackTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.work = self.tmp / "work"
        self.work.mkdir()
        _git(self.work, "init", "-q", "-b", "main")
        self.base = _commit(self.work, {"src/a.txt": "1\n", ".github/workflows/ci.yml": "on: push\n"}, "base")
        self.mirror = self.tmp / "mirror.git"
        subprocess.run(["git", "init", "-q", "--bare", str(self.mirror)], check=True)
        _git(self.mirror, "fetch", "-q", str(self.work), "+refs/heads/main:refs/heads/main")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _pack(self, new: str, have: str) -> bytes:
        return _git(self.work, "pack-objects", "--revs", "--thin", "--stdout", "-q", inp=f"{new}\n^{have}\n".encode())

    def validate(self, body: bytes) -> list[dg.RefUpdate]:
        return dg.validate_receive_pack(body, mirror=self.mirror, main_ref="refs/heads/main", branch_prefix="agent/", protected=(".github",))

    def test_parse_commands(self) -> None:
        body = _push_body([(ZERO, "a" * 40, "refs/heads/agent/1"), ("b" * 40, ZERO, "refs/heads/agent/2")], b"")
        ups, caps, pack = dg.parse_receive_pack_request(body)
        self.assertEqual([u.ref for u in ups], ["refs/heads/agent/1", "refs/heads/agent/2"])
        self.assertTrue(ups[1].is_delete)
        self.assertIn("side-band-64k", caps)
        self.assertEqual(pack, b"")

    def test_clean_agent_branch_passes(self) -> None:
        _git(self.work, "checkout", "-q", "-b", "agent/1-x")
        new = _commit(self.work, {"src/a.txt": "2\n"}, "change")
        ups = self.validate(_push_body([(ZERO, new, "refs/heads/agent/1-x")], self._pack(new, self.base)))
        self.assertEqual(ups[0].new, new)

    def test_workflow_change_rejected(self) -> None:
        _git(self.work, "checkout", "-q", "-b", "agent/1-x")
        new = _commit(self.work, {".github/workflows/ci.yml": "on: pull_request\n"}, "steal")
        with self.assertRaisesRegex(dg.Blocked, r"\.github"):
            self.validate(_push_body([(ZERO, new, "refs/heads/agent/1-x")], self._pack(new, self.base)))

    def test_change_then_revert_on_tip_is_fine_but_new_dir_is_not(self) -> None:
        _git(self.work, "checkout", "-q", "-b", "agent/1-x")
        _commit(self.work, {".github/x.yml": "a\n"}, "add")
        (self.work / ".github/x.yml").unlink()
        new = _commit(self.work, {}, "revert")
        self.validate(_push_body([(ZERO, new, "refs/heads/agent/1-x")], self._pack(new, self.base)))

    def test_branch_from_old_base_cannot_revive_old_workflows(self) -> None:
        _git(self.work, "checkout", "-q", "main")
        tightened = _commit(self.work, {".github/workflows/ci.yml": "on: pull_request\n"}, "tighten ci")
        _git(self.mirror, "fetch", "-q", str(self.work), "+refs/heads/main:refs/heads/main")
        _git(self.work, "checkout", "-q", "-b", "agent/2-old", self.base)  # cut from before the tightening
        old_based = _commit(self.work, {"src/b.txt": "x\n"}, "work")
        with self.assertRaisesRegex(dg.Blocked, "current main"):
            self.validate(_push_body([(ZERO, old_based, "refs/heads/agent/2-old")], self._pack(old_based, self.base)))
        _git(self.work, "-c", "user.name=t", "-c", "user.email=t@e", "merge", "-q", "--no-edit", "main")
        merged = _git(self.work, "rev-parse", "HEAD").decode().strip()
        self.validate(_push_body([(ZERO, merged, "refs/heads/agent/2-old")], self._pack(merged, tightened)))

    def test_non_agent_ref_and_main_rejected(self) -> None:
        _git(self.work, "checkout", "-q", "-b", "agent/1-x")
        new = _commit(self.work, {"src/a.txt": "2\n"}, "change")
        for ref in ("refs/heads/main", "refs/heads/feature/x", "refs/tags/v1", "refs/heads/agent"):
            with self.subTest(ref=ref), self.assertRaises(dg.Blocked):
                self.validate(_push_body([(self.base if ref.endswith("main") else ZERO, new, ref)], self._pack(new, self.base)))

    def test_delete_own_branch_ok_other_rejected(self) -> None:
        self.validate(_push_body([(self.base, ZERO, "refs/heads/agent/old")], b""))
        with self.assertRaises(dg.Blocked):
            self.validate(_push_body([(self.base, ZERO, "refs/heads/release/1")], b""))

    def test_unrelated_history_rejected(self) -> None:
        other = self.tmp / "other"
        other.mkdir()
        _git(other, "init", "-q", "-b", "main")
        new = _commit(other, {"x": "1\n"}, "orphan")
        pack = _git(other, "pack-objects", "--revs", "--stdout", "-q", inp=f"{new}\n".encode())
        with self.assertRaises(dg.Blocked):
            self.validate(_push_body([(ZERO, new, "refs/heads/agent/9")], pack))

    def test_rejection_report_is_valid_sideband(self) -> None:
        ups = [dg.RefUpdate(ZERO, "a" * 40, "refs/heads/feature/x")]
        rep = dg.receive_pack_rejection(ups, "only agent/ branches", {"report-status", "side-band-64k"})
        self.assertTrue(rep.endswith(b"0000"))
        self.assertIn(b"ng refs/heads/feature/x", rep)
        self.assertIn(b"\x02", rep)


class _StubUpstream(http.server.BaseHTTPRequestHandler):
    seen: list[tuple[str, str, bytes, str]] = []

    def do_GET(self) -> None:  # noqa: N802
        self.seen.append(("GET", self.path, b"", self.headers.get("Authorization", "")))
        body = b"001e# service=git-upload-pack\n0000"
        self.send_response(200)
        self.send_header("Content-Type", "application/x-git-upload-pack-advertisement")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        n = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(n)
        self.seen.append(("POST", self.path, data, self.headers.get("Authorization", "")))
        out = b"0000"
        self.send_response(200)
        self.send_header("Content-Type", "application/x-git-receive-pack-result")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a: object) -> None:
        pass


class BrokerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        _StubUpstream.seen = []
        self.up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StubUpstream)
        threading.Thread(target=self.up.serve_forever, daemon=True).start()
        self.fake_gh = self.tmp / "gh"
        (self.tmp / "host-secret").write_text("x", encoding="utf-8")
        oid = "c" * 40
        self.fake_gh.write_text(
            "#!/bin/sh\n"
            f'if [ "$1 $2" = "pr view" ]; then printf \'{{"number":7,"headRefName":"agent/7-x","headRefOid":"{oid}","baseRefName":"main","isCrossRepository":false,"changedFiles":1}}\'; exit 0; fi\n'
            'case "$1 $2" in\n'
            '  "api repos/acme/widget/actions/runs/1") printf \'{"head_branch":"main","path":".github/workflows/deploy.yml"}\'; exit 0;;\n'
            '  "api repos/acme/widget/actions/runs/2") printf \'{"head_branch":"agent/2-x","path":".github/workflows/ci.yml"}\'; exit 0;;\n'
            '  "api repos/acme/widget/actions/jobs/5") printf \'{"run_id":1}\'; exit 0;;\n'
            '  "api repos/acme/widget/pulls/7/files?per_page=100") printf \'[[{"filename":"src/a.rs"}]]\'; exit 0;;\n'
            '  "repo view") printf \'{"name":"widget","n":[1,2]}\'; exit 0;;\n'
            '  "api graphql") case "$*" in *id=MINE*) printf \'{"data":{"node":{"url":"https://github.com/acme/widget/issues/1#issuecomment-5"}}}\';; '
            '*ERR*) printf \'{"data":{"node":{"url":"https://github.com/acme/secret/issues/1#issuecomment-5","body":"private"}},"errors":[{}]}\'; exit 1;; '
            '*) printf \'{"data":{"node":{"url":"https://github.com/acme/secret/issues/1#issuecomment-5","body":"private"}}}\';; esac; exit 0;;\n'
            f'  "label list") if cat /proc/self/environ 2>/dev/null; then echo LEAK-PROC; fi; if ls {Path.home()} >/dev/null 2>&1; then echo LEAK-HOME; fi; if [ -e {self.tmp}/host-secret ]; then echo SEES-HOST-TMP; fi; echo isolated; exit 0;;\n'
            'esac\n'
            'printf "argv=%s|repo=%s|tok=%s|cfg=%s\\n" "$*" "$GH_REPO" "${GH_TOKEN:+set}" "$GH_CONFIG_DIR"\n',
            encoding="utf-8",
        )
        self.fake_gh.chmod(0o755)
        self.mirror = self.tmp / "mirror.git"
        self.broker = dg.Broker(
            settings=dg.GuardSettings(repo=REPO, branch_prefix="agent/", base_ref="main", rw_paths=(), ssh_hosts=()),
            token="tok-123",
            real_gh=str(self.fake_gh),
            mirror=self.mirror,
            audit_path=self.tmp / "audit.jsonl",
            upstream=f"http://127.0.0.1:{self.up.server_address[1]}",
            mirror_sync=lambda: None,
        )
        self.broker.start()

    def tearDown(self) -> None:
        self.broker.stop()
        self.up.shutdown()
        self.up.server_close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def shim(self, *args: str, cwd: Path | None = None, stdin: bytes = b"") -> subprocess.CompletedProcess[bytes]:
        env = {"PATH": os.environ["PATH"], "AP_GH_BROKER": self.broker.base_url}
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPTS_DIR / "ap_core" / "gh_shim.py"), *args],
            capture_output=True, env=env, cwd=str(cwd or self.tmp), input=stdin, timeout=60,
        )

    def test_token_is_not_in_any_command_line(self) -> None:
        argvs = []
        real = subprocess.run
        with mock.patch.object(dg.subprocess, "run", lambda cmd, **kw: (argvs.append(cmd), real(cmd, **kw))[1]):
            r = self.broker._run_gh(["pr", "list"], workdir=Path(tempfile.mkdtemp(dir=self.tmp)))
        self.assertIn(b"tok=set", r.stdout)
        self.assertNotIn("tok-123", " ".join(argvs[0]))

    def test_other_local_users_are_refused(self) -> None:
        with mock.patch.object(dg.os, "getuid", return_value=os.getuid() + 1):
            r = self.shim("pr", "list")
        self.assertEqual((r.returncode, b"forbidden" in r.stderr), (4, True))
        self.assertEqual(self.shim("pr", "list").returncode, 0)

    def test_shim_waits_as_long_as_the_broker_lets_gh_run(self) -> None:
        from ap_core import gh_shim

        with (mock.patch.dict(os.environ, {"AP_GH_BROKER": "http://127.0.0.1:9/s/x"}), mock.patch.object(sys, "argv", ["gh", "run", "watch", "1"]),
              mock.patch.object(gh_shim.urllib.request, "urlopen", side_effect=OSError("x")) as op, contextlib.redirect_stderr(io.StringIO())):
            self.assertEqual(gh_shim.main(), 5)
        self.assertIsNone(op.call_args.kwargs.get("timeout"))

    def test_same_prefix_repo_is_sent_back_to_github_without_the_token(self) -> None:
        env = {**os.environ, "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"url.{self.broker.base_url}/git/{REPO}.insteadOf",
               "GIT_CONFIG_VALUE_0": f"https://github.com/{REPO}", "GIT_TERMINAL_PROMPT": "0", "no_proxy": "127.0.0.1"}
        subprocess.run(["git", "ls-remote", "https://github.com/acme/widget-lib"], env=env, capture_output=True, timeout=30)
        self.assertEqual([(x[1], x[-1]) for x in _StubUpstream.seen], [("/acme/widget-lib.git/info/refs?service=git-upload-pack", "")])
        for bad in ("acme/widget-lib.git/info/refs?service=git-receive-pack", "acme/other.git/info/refs?service=git-upload-pack"):
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(f"{self.broker.base_url}/git/{bad}")
            self.assertEqual(cm.exception.code, 403)
            cm.exception.close()

    def test_gh_passthrough_runs_with_token_and_forced_repo(self) -> None:
        r = self.shim("pr", "list", "--json", "number")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b"argv=pr list --json number|repo=acme/widget|tok=set|cfg=", r.stdout)
        self.assertNotIn(b"tok-123", r.stdout)

    def test_blocked_command_exit_4(self) -> None:
        r = self.shim("auth", "token")
        self.assertEqual(r.returncode, 4)
        self.assertIn(b"blocked", r.stderr)
        audit = [json.loads(x) for x in (self.tmp / "audit.jsonl").read_text().splitlines()]
        self.assertEqual(audit[-1]["decision"], "blocked")

    def test_body_file_is_shipped_not_read_on_host(self) -> None:
        (self.tmp / "body.md").write_text("hello", encoding="utf-8")
        r = self.shim("issue", "comment", "3", "--body-file", str(self.tmp / "body.md"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(str(self.tmp / "body.md").encode(), r.stdout)
        self.assertIn(b"--body-file", r.stdout)

    def test_merge_checks_pr_then_runs(self) -> None:
        r = self.shim("pr", "merge", "7", "--squash")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b"argv=pr merge 7 --squash --match-head-commit " + b"c" * 40, r.stdout)

    def test_jq_runs_inside_not_on_the_host(self) -> None:
        r = self.shim("repo", "view", "--json", "name", "--jq", ".name")
        self.assertEqual((r.returncode, r.stdout), (0, b"widget\n"), r.stderr)
        r = self.shim("repo", "view", "--json", "name", "-q", ".n")
        self.assertEqual(r.stdout, b"[1,2]\n")
        audit = (self.tmp / "audit.jsonl").read_text()
        self.assertNotIn("--jq", audit)
        self.assertNotIn('"-q"', audit)

    def test_real_gh_runs_in_its_own_sandbox(self) -> None:
        r = self.shim("label", "list")
        self.assertEqual((r.returncode, r.stdout), (0, b"isolated\n"), r.stderr)

    def test_host_paths_never_become_file_arguments(self) -> None:
        import urllib.request

        for argv in (["issue", "comment", "3", "--body-file", "/etc/passwd"], ["issue", "comment", "3", "--body-file", "@@APF3@@"]):
            req = urllib.request.Request(self.broker.base_url + "/gh", data=json.dumps({"argv": argv, "files": {}}).encode())
            with urllib.request.urlopen(req) as resp:
                res = json.loads(resp.read())
            self.assertEqual(res["rc"], 4, argv)

    def test_graphql_answer_must_belong_to_the_repo(self) -> None:
        q = "query=query($id: ID!) { node(id: $id) { ... on IssueComment { url body } } }"
        r = self.shim("api", "graphql", "-f", q, "-f", "id=OTHER")
        self.assertEqual(r.returncode, 4)
        self.assertNotIn(b"private", r.stdout + r.stderr)
        r = self.shim("api", "graphql", "-f", q, "-f", "id=ERR")  # gh prints data next to errors and exits 1
        self.assertEqual(r.returncode, 4)
        self.assertNotIn(b"private", r.stdout + r.stderr)
        r = self.shim("api", "graphql", "-f", q, "-f", "id=MINE")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b"acme/widget", r.stdout)

    def test_negative_lengths_refused_without_reading(self) -> None:
        port = int(self.broker.base_url.split(":")[2].split("/")[0])
        path = self.broker.base_url.split(str(port), 1)[1] + "/gh"
        for hdr in (b"Content-Length: -1\r\n", b"Transfer-Encoding: chunked\r\n"):
            with socket.create_connection(("127.0.0.1", port), 5) as c:
                c.settimeout(5)
                body = b"-5\r\nxx\r\n" if b"chunked" in hdr else b""
                c.sendall(b"POST " + path.encode() + b" HTTP/1.1\r\nHost: x\r\n" + hdr + b"\r\n" + body)
                self.assertIn(b"403", c.recv(200))  # answered while the connection is still open: nothing waited for EOF

    def test_rerun_only_for_agent_branch_runs(self) -> None:
        self.assertEqual(self.shim("run", "rerun", "1").returncode, 4)
        self.assertEqual(self.shim("run", "rerun", "--job", "5").returncode, 4)
        self.assertEqual(self.shim("api", "-X", "POST", "repos/acme/widget/actions/runs/1/rerun").returncode, 4)
        r = self.shim("run", "rerun", "2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b"argv=run rerun 2", r.stdout)

    def test_bad_secret_refused(self) -> None:
        env = {"PATH": os.environ["PATH"], "AP_GH_BROKER": self.broker.base_url.rsplit("/", 1)[0] + "/wrong"}
        r = subprocess.run([sys.executable, "-I", str(SCRIPTS_DIR / "ap_core" / "gh_shim.py"), "pr", "list"], capture_output=True, env=env)
        self.assertNotEqual(r.returncode, 0)

    def _git_url(self, rest: str) -> str:
        return f"{self.broker.base_url}/git/acme/widget.git/{rest}"

    def test_git_fetch_proxied_with_token(self) -> None:
        import urllib.request

        with urllib.request.urlopen(self._git_url("info/refs?service=git-upload-pack")) as resp:
            self.assertEqual(resp.status, 200)
        method, path, _, auth = _StubUpstream.seen[-1]
        self.assertEqual(path, "/acme/widget.git/info/refs?service=git-upload-pack")
        self.assertEqual(auth, "Basic " + base64.b64encode(b"x-access-token:tok-123").decode())

    def test_git_other_repo_refused(self) -> None:
        import urllib.error
        import urllib.request

        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(f"{self.broker.base_url}/git/acme/other.git/info/refs?service=git-upload-pack")
        self.assertEqual(cm.exception.code, 403)
        self.assertEqual(_StubUpstream.seen, [])

    def test_bad_push_never_reaches_upstream(self) -> None:
        import urllib.request

        subprocess.run(["git", "init", "-q", "--bare", str(self.mirror)], check=True)
        body = _push_body([(ZERO, "a" * 40, "refs/heads/main")], b"")
        req = urllib.request.Request(self._git_url("git-receive-pack"), data=body, method="POST",
                                     headers={"Content-Type": "application/x-git-receive-pack-request"})
        with urllib.request.urlopen(req) as resp:
            out = resp.read()
        self.assertIn(b"ng refs/heads/main", out)
        self.assertEqual([s for s in _StubUpstream.seen if s[0] == "POST"], [])

    def test_delete_own_branch_forwarded_verbatim(self) -> None:
        import urllib.request

        subprocess.run(["git", "init", "-q", "--bare", str(self.mirror)], check=True)
        body = _push_body([("b" * 40, ZERO, "refs/heads/agent/old")], b"")
        req = urllib.request.Request(self._git_url("git-receive-pack"), data=body, method="POST",
                                     headers={"Content-Type": "application/x-git-receive-pack-request"})
        with urllib.request.urlopen(req) as resp:
            resp.read()
        posts = [s for s in _StubUpstream.seen if s[0] == "POST"]
        self.assertEqual(posts[0][1], "/acme/widget.git/git-receive-pack")
        self.assertEqual(posts[0][2], body)


class _HttpBackend(http.server.BaseHTTPRequestHandler):
    root = ""

    def _cgi(self, method: str) -> None:
        path, _, query = self.path.partition("?")
        body = b""
        if method == "POST":
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        env = {
            "PATH": os.environ["PATH"], "GIT_PROJECT_ROOT": self.root, "GIT_HTTP_EXPORT_ALL": "1", "PATH_INFO": path,
            "REQUEST_METHOD": method, "QUERY_STRING": query, "CONTENT_TYPE": self.headers.get("Content-Type", ""),
            "CONTENT_LENGTH": str(len(body)), "REMOTE_USER": "t", "REMOTE_ADDR": "127.0.0.1", "GIT_CONFIG_NOSYSTEM": "1",
            "HTTP_CONTENT_ENCODING": self.headers.get("Content-Encoding", ""), "GIT_PROTOCOL": self.headers.get("Git-Protocol", ""),
        }
        out = subprocess.run(["git", "http-backend"], input=body, capture_output=True, env=env).stdout
        head, _, payload = out.partition(b"\r\n\r\n")
        status = 200
        hdrs = []
        for line in head.decode().split("\r\n"):
            k, _, v = line.partition(":")
            if k.lower() == "status":
                status = int(v.strip().split()[0])
            elif k:
                hdrs.append((k, v.strip()))
        self.send_response(status)
        for k, v in hdrs:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802
        self._cgi("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._cgi("POST")

    def log_message(self, *a: object) -> None:
        pass


class RealGitThroughBrokerTest(unittest.TestCase):
    """A real git client, the broker, and `git http-backend` standing in for github.com."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        root = self.tmp / "up"
        bare = root / "acme" / "widget.git"
        bare.parent.mkdir(parents=True)
        seed = self.tmp / "seed"
        seed.mkdir()
        _git(seed, "init", "-q", "-b", "main")
        _commit(seed, {"src/a.txt": "1\n", ".github/workflows/ci.yml": "on: push\n"}, "base")
        subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(bare)], check=True)
        _git(bare, "config", "http.receivepack", "true")
        self.bare = bare
        _HttpBackend.root = str(root)
        self.up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HttpBackend)
        threading.Thread(target=self.up.serve_forever, daemon=True).start()
        self.broker = dg.Broker(
            settings=dg.GuardSettings(repo=REPO, branch_prefix="agent/", base_ref="main", rw_paths=(), ssh_hosts=()),
            token="tok-123", real_gh="/bin/false", mirror=self.tmp / "mirror.git", audit_path=self.tmp / "audit.jsonl",
            upstream=f"http://127.0.0.1:{self.up.server_address[1]}",
        )
        self.broker.start()
        base = self.broker.base_url + "/git/"
        self.env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
                        GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0=f"url.{base}.insteadOf", GIT_CONFIG_VALUE_0="https://github.com/")
        self.wc = self.tmp / "wc"
        self.g("clone", "-q", "https://github.com/acme/widget.git", str(self.wc), cwd=self.tmp)

    def tearDown(self) -> None:
        self.broker.stop()
        self.up.shutdown()
        self.up.server_close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def g(self, *args: str, cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["git", *args], cwd=str(cwd or self.wc), env=self.env, capture_output=True, text=True, check=check)

    def commit(self, files: dict[str, str]) -> None:
        for rel, content in files.items():
            (self.wc / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.wc / rel).write_text(content, encoding="utf-8")
        self.g("add", "-A")
        self.g("-c", "user.name=t", "-c", "user.email=t@e", "commit", "-q", "-m", "c")

    def upstream_refs(self) -> str:
        return _git(self.bare, "for-each-ref", "--format=%(refname)").decode()

    def test_agent_branch_push_lands(self) -> None:
        self.g("checkout", "-q", "-b", "agent/1-x")
        self.commit({"src/a.txt": "2\n"})
        r = self.g("push", "-q", "origin", "agent/1-x", check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("refs/heads/agent/1-x", self.upstream_refs())
        self.g("push", "-q", "origin", "--delete", "agent/1-x")
        self.assertNotIn("refs/heads/agent/1-x", self.upstream_refs())

    def test_large_push_with_probe_and_chunked_body(self) -> None:
        # Above http.postBuffer git first POSTs a bare flush ("0000") probe, then streams the pack chunked.
        self.g("checkout", "-q", "-b", "agent/3-big")
        self.commit({"src/big.bin": os.urandom(1_500_000).hex()})
        r = self.g("-c", "http.postBuffer=65536", "push", "origin", "agent/3-big", check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("refs/heads/agent/3-big", self.upstream_refs())

    def test_workflow_change_refused_with_reason(self) -> None:
        self.g("checkout", "-q", "-b", "agent/2-x")
        self.commit({".github/workflows/ci.yml": "on: pull_request\n"})
        r = self.g("push", "origin", "agent/2-x", check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(".github differs", r.stderr)
        self.assertNotIn("agent/2-x", self.upstream_refs())

    def test_main_and_other_branches_refused(self) -> None:
        self.commit({"src/a.txt": "3\n"})
        r = self.g("push", "origin", "main", check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("only agent/", r.stderr)
        self.g("checkout", "-q", "-b", "feature/x")
        self.assertNotEqual(self.g("push", "origin", "feature/x", check=False).returncode, 0)
        self.assertEqual(self.upstream_refs().strip(), "refs/heads/main")

    def test_other_repo_unreachable(self) -> None:
        r = self.g("ls-remote", "https://github.com/acme/other.git", cwd=self.tmp, check=False)
        self.assertNotEqual(r.returncode, 0)


class WorkspaceExclusiveTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.ws = self.tmp / "ws"
        self.ws.mkdir()
        _git(self.ws, "init", "-q", "-b", "main")
        _commit(self.ws, {"a": "1"}, "c")

    def test_private_clone_ok(self) -> None:
        dg.check_workspace_exclusive((str(self.ws),))

    def test_worktree_outside_the_guard_refused(self) -> None:
        _git(self.ws, "worktree", "add", "-q", str(self.tmp / "weekly"), "-b", "weekly")
        with self.assertRaises(dg.GuardError):
            dg.check_workspace_exclusive((str(self.ws),))
        dg.check_workspace_exclusive((str(self.ws), str(self.tmp / "weekly")))  # both inside: nothing on the host shares it

    def test_linked_worktree_as_workspace_refused(self) -> None:
        _git(self.ws, "worktree", "add", "-q", str(self.tmp / "wt"), "-b", "wt")
        with self.assertRaises(dg.GuardError):
            dg.check_workspace_exclusive((str(self.tmp / "wt"),))


class HostSupportTest(unittest.TestCase):
    def check(self, help_text: bytes, abi: int) -> None:
        with (mock.patch.object(dg.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, help_text, b"")),
              mock.patch.object(dg.landlock_guard, "abi", return_value=abi)):
            dg.check_host_support()

    def test_old_bwrap_or_kernel_is_refused_with_the_reason(self) -> None:
        self.check(b"--overlay-src SRC", 6)
        with self.assertRaisesRegex(dg.GuardError, "0.11"):
            self.check(b"--ro-bind", 6)
        with self.assertRaisesRegex(dg.GuardError, "ABI 5"):
            self.check(b"--overlay-src SRC", 5)

    def test_plain_http_is_closed_by_default(self) -> None:
        s = dg.guard_settings_from_cfg(_cfg({"delegated_isolation": "thin"}))
        self.assertEqual(s.tcp_ports, (22, 443))

    def test_socket_filter_builds_for_both_architectures(self) -> None:
        for machine in ("x86_64", "aarch64"):
            for udp in (True, False):
                prog = dg.landlock_guard.socket_filter(machine, udp=udp)
                for i, (_, jt, jf, _k) in enumerate(prog):
                    self.assertLess(i + 1 + max(jt, jf), len(prog) + (i == len(prog) - 1))


class DelegatedExecWiringTest(unittest.TestCase):
    """cmd_delegated_exec: without --guard-json nothing changes; with it the command runs under bwrap with no token in its env."""

    def _claim(self, base: Path):
        import agent_autopilot as ap_cli  # noqa: F401
        from ap_core.db import AutopilotDB

        sroot = base / "state"
        sroot.mkdir()
        db = AutopilotDB(sroot / "autopilot.db")
        try:
            tok = base / "tok"
            tok.write_text("ghp_dummy\n", encoding="utf-8")
            os.chmod(tok, 0o600)
            wf = WorkflowConfig(project_id="p-g", kind="delegated", enabled=True, repos=(REPO,), workspace_path=str(base), delegated_cmd="true")
            db.upsert_project(wf)
            db.ensure_work_unit(unit_key="p-g:delegated", project_id="p-g", repo=REPO)
            db.ensure_lease_slots("p-g", ["p-g:slot-1"], sroot / "locks")
            ce = db.claim_and_reserve(
                unit_key="p-g:delegated", cfg=wf, slot_keys=["p-g:slot-1"], worker_unit_name="u.service", expected_cgroup_dir="/tmp/cg",
                base_sha="delegated", authorized_head_ref="agent/delegated", run_dir=str(base / "run"), bound_gh_login="octocat",
                ephemeral_token_file=str(tok),
            )
        finally:
            db.close()
        return sroot, ce

    def _run(self, guard_json: str):
        import argparse
        from unittest import mock

        import agent_autopilot as ap_cli

        base = Path(tempfile.mkdtemp(dir=str(Path.home() / ".cache") if (Path.home() / ".cache").is_dir() else None))
        self.addCleanup(shutil.rmtree, base, True)
        sroot, ce = self._claim(base)
        seen: dict = {}

        def fake_run(cmd, env=None, check=False, **kw):
            seen["cmd"], seen["env"] = cmd, env
            return subprocess.CompletedProcess(cmd, 0)

        with (
            mock.patch.dict(os.environ, {"AGENT_AUTOPILOT_STATE_DIR": str(sroot)}),
            mock.patch.object(ap_cli, "verify_self_in_expected_cgroup", return_value=True),
            mock.patch.object(ap_cli, "LiveGitHubCliTransport", return_value=mock.Mock(bot_login="octocat")),
            mock.patch.object(ap_cli.subprocess, "run", side_effect=fake_run),
            mock.patch.object(dg.Broker, "sync_mirror", lambda self: None),
        ):
            rc = ap_cli.cmd_delegated_exec(argparse.Namespace(claim_epoch=ce, token_file="", delegated_shell_cmd="echo hi", guard_json=guard_json))
        self.assertEqual(rc, 0)
        return seen, base

    def test_without_guard_unchanged(self) -> None:
        seen, _ = self._run("")
        self.assertEqual(seen["cmd"], ["/bin/bash", "-lc", "echo hi"])
        self.assertEqual(seen["env"]["GH_TOKEN"], "ghp_dummy")

    def test_with_guard_bwrap_and_no_token(self) -> None:
        guard = dg.GuardSettings(repo=REPO, branch_prefix="agent/", base_ref="main", rw_paths=(), ssh_hosts=()).to_json()
        seen, base = self._run(guard)
        self.assertEqual(seen["cmd"][0], "bwrap")
        self.assertEqual(seen["cmd"][-3:], ["/bin/bash", "-lc", "echo hi"])
        self.assertNotIn("GH_TOKEN", seen["env"])
        self.assertNotIn("GH_TOKEN", seen["cmd"])
        self.assertNotIn("ghp_dummy", " ".join(seen["cmd"]))
        self.assertIn("AP_GH_BROKER", seen["cmd"])
        self.assertIn("--clearenv", seen["cmd"])
        entry = len(seen["cmd"]) - 1 - seen["cmd"][::-1].index("/run/ap-guard/landlock_guard")
        self.assertEqual(seen["cmd"][entry + 1], "--ports")
        self.assertTrue((base / "state" / "delegated-guard" / "p-g" / "slot-1").is_dir())

    def test_guard_settings_reach_the_launcher(self) -> None:
        import agent_autopilot as ap_cli

        cfg = _cfg({"delegated_isolation": "thin"})
        self.assertEqual(json.loads(ap_cli._delegated_guard_json(cfg))["repo"], REPO)
        self.assertEqual(ap_cli._delegated_guard_json(_cfg({})), "")


def _bwrap_works() -> bool:
    try:
        return subprocess.run(["bwrap", "--ro-bind", "/", "/", "true"], capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@unittest.skipUnless(_bwrap_works(), "bwrap cannot create a namespace here")
class RealGuardTest(unittest.TestCase):
    """The real bwrap over a synthetic home: what is visible, what is writable, what writes reach the host."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        h = self.home = self.tmp / "home"
        files = {
            ".Xauthority": "X", ".config/lark-cli/token": "L", ".config/gh/hosts.yml": "G", ".orca-v2-rotation-x": "R",
            ".config/mac-cli-bridge/token": "M", ".ssh/id_github": "S", ".ssh/win-e2e": "W", ".local/state/agent-autopilot/autopilot.db": "D",
            ".gitconfig": "[user]\n\tname = t\n", ".cargo/bin/tool": "#!/bin/sh\n", ".cargo/registry/src/crate.rs": "orig",
            ".codex/config.toml": "model = 'x'\n", ".codex/auth.json": "{}", ".codex/sessions/host-session.jsonl": "secret-history",
            ".codex/history.jsonl": "host-history", ".claude/settings.json": "{}", ".claude.json": "{\"a\":1}", ".cache/agent-work/x": "C",
            ".ssh/config": "Host win\n\tHostName 127.0.0.1\n\tIdentityFile ~/.ssh/win-e2e\nHost github.com\n\tIdentityFile ~/.ssh/id_github\n",
        }
        files[".local/share/claude/versions/9.9"] = "#!/bin/sh\necho claude-ran\n"
        files[".local/share/agent-autopilot/routines/prep.py"] = "print('prep-ran')\n"  # delegated_cmd runs host routines
        for rel, content in files.items():
            (h / rel).parent.mkdir(parents=True, exist_ok=True)
            (h / rel).write_text(content, encoding="utf-8")
        (h / ".local/share/claude/versions/9.9").chmod(0o755)
        (h / ".local/bin").mkdir(parents=True)
        (h / ".local/bin/claude").symlink_to(h / ".local/share/claude/versions/9.9")  # how the claude installer lays it out
        (h / ".ssh" / "win-e2e").unlink()
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(h / ".ssh" / "win-e2e")], check=True, stdin=subprocess.DEVNULL)
        self.ws = h / "ws"
        self.ws.mkdir()
        self.state = self.tmp / "state"
        self.run_dir = self.tmp / "runs" / "r1"

    def guard(self, shell: str, *, port: int = 9, ssh: tuple[str, ...] = (), env: dict[str, str] | None = None,
              tcp: tuple[int, ...] = (22, 80, 443), between: Any = None) -> subprocess.CompletedProcess[bytes]:
        settings = dg.GuardSettings(repo=REPO, branch_prefix="agent/", base_ref="main", rw_paths=(str(self.ws),), ssh_hosts=ssh,
                                    tcp_ports=tcp)
        plan = dg.build_delegated_bwrap(settings=settings, shell_cmd=shell, run_dir=self.run_dir, broker_url=f"http://127.0.0.1:{port}/s/x",
                                        broker_port=port, state_dir=self.state, home=self.home,
                                        base_env={"PATH": "/usr/bin:/bin", "SECRET_X": "s", "GH_TOKEN": "t", "LANG": "C.UTF-8", **(env or {})})
        try:
            r = subprocess.run(plan.argv, capture_output=True, timeout=120, env=plan.env)
            if between:
                between()
            return r
        finally:
            t = threading.Thread(target=dg.discard_plan, args=(plan,), daemon=True)  # as the runner does; must never hang
            t.start()
            t.join(60)
            self.assertFalse(t.is_alive(), "discard_plan hung")

    def assertGuardOk(self, r: subprocess.CompletedProcess[bytes]) -> None:  # noqa: N802
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr).decode(errors="replace"))

    def test_home_is_an_allowlist(self) -> None:
        r = self.guard(
            "set -e; for f in .Xauthority .config/lark-cli/token .config/gh/hosts.yml .orca-v2-rotation-x .config/mac-cli-bridge/token "
            ".ssh/id_github .local/state/agent-autopilot/autopilot.db .cache/agent-work/x; do if [ -e ~/$f ]; then echo VISIBLE $f; exit 3; fi; done; "
            "grep -q 'name = t' ~/.gitconfig; test -x ~/.cargo/bin/tool || test -f ~/.cargo/bin/tool; "
            "if echo x > ~/.gitconfig; then exit 4; fi; if echo x > ~/.cargo/bin/tool; then exit 5; fi; "
            "test -z \"${SECRET_X:-}${GH_TOKEN:-}\"; test \"$HOME\" = " + str(self.home) + "; test \"$(claude)\" = claude-ran; test \"$(python3 ~/.local/share/agent-autopilot/routines/prep.py)\" = prep-ran; "
            "if echo x >> ~/.local/share/agent-autopilot/routines/prep.py; then exit 6; fi; "
            "echo ok > " + str(self.ws / "out")
        )
        self.assertGuardOk(r)

    def test_model_dirs_are_allowlisted_private_copies(self) -> None:
        h = self.home
        (h / ".codex/auth.json").write_text(json.dumps({"tokens": {"account_id": "A", "refresh_token": "old"}}), encoding="utf-8")
        sock = socket.socket(socket.AF_UNIX)
        (h / ".codex/app-server-control").mkdir(parents=True)
        sock.bind(str(h / ".codex/app-server-control/ctl.sock"))  # a host daemon's control socket
        self.addCleanup(sock.close)
        for rel, content in {".codex/shell_snapshots/s.sh": "export GH_TOKEN=x", ".codex/state_5.sqlite": "db", ".codex/log/l": "x",
                             ".claude/transcripts/t": "x", ".gemini/antigravity/brain/t.jsonl": "x", ".codex/skills/s/SKILL.md": "skill",
                             ".gemini/config/c": "cfg"}.items():
            (h / rel).parent.mkdir(parents=True, exist_ok=True)
            (h / rel).write_text(content, encoding="utf-8")
        (h / ".claude.json").write_text(json.dumps({"a": 1, "mcpServers": {"m": {"env": {"K": "secret"}}}, "projects": {"/p": {}},
                                                    "githubRepoPaths": {"x": ["/p"]}}), encoding="utf-8")
        r = self.guard(
            "set -e; python3 -c \"import tomllib,os; assert tomllib.load(open(os.path.expanduser('~/.codex/config.toml'),'rb'))['model'] == 'x'\"; echo evil > ~/.codex/config.toml; echo hook > ~/.claude/settings.json; "
            "for f in .codex/shell_snapshots .codex/state_5.sqlite .codex/log .codex/app-server-control .codex/sessions/host-session.jsonl "
            ".claude/transcripts .gemini/antigravity; do if [ -e ~/$f ]; then echo VISIBLE $f; exit 3; fi; done; "
            "if grep -q host-history ~/.codex/history.jsonl 2>/dev/null; then exit 4; fi; "
            "grep -q skill ~/.codex/skills/s/SKILL.md; echo mine > ~/.codex/skills/s/SKILL.md; test -f ~/.gemini/config/c; "
            "echo patched > ~/.cargo/registry/src/crate.rs; echo '{\"tokens\": {\"account_id\": \"A\", \"refresh_token\": \"new\"}}' > ~/.codex/auth.json; "
            "mkdir -p ~/.codex/sessions; echo mine > ~/.codex/sessions/new.jsonl; echo c > ~/.cache/kept; "
            "python3 -c \"import json,os; d=json.load(open(os.path.expanduser('~/.claude.json'))); assert d == {'a': 1}, d\"; "
            "echo '{}' > ~/.claude.json; "
            "if find ~ /tmp /run /var /dev -type s 2>/dev/null | grep -q .; then find ~ /tmp /run /var /dev -type s; exit 5; fi"
        )
        self.assertGuardOk(r)
        self.assertEqual((h / ".codex/config.toml").read_text(), "model = 'x'\n")
        self.assertEqual((h / ".claude/settings.json").read_text(), "{}")
        self.assertEqual((h / ".codex/skills/s/SKILL.md").read_text(), "skill")
        self.assertEqual((h / ".cargo/registry/src/crate.rs").read_text(), "orig")
        self.assertEqual(json.loads((h / ".codex/auth.json").read_text())["tokens"]["refresh_token"], "new")
        self.assertFalse((h / ".codex/sessions/new.jsonl").exists())
        self.assertIn("mcpServers", (h / ".claude.json").read_text())
        self.assertEqual((self.state / "private" / "cache" / "kept").read_text().strip(), "c")
        # next run: host config files are fresh again (nothing persists into them), private history and caches persist
        r2 = self.guard("set -e; grep -q 'model = \"x\"' ~/.codex/config.toml; grep -q mine ~/.codex/sessions/new.jsonl; "
                        "grep -q patched ~/.cargo/registry/src/crate.rs; python3 -c \"import json,os; "
                        "assert 'mcpServers' not in json.load(open(os.path.expanduser('~/.claude.json')))\"")
        self.assertGuardOk(r2)

    def test_login_files_written_back_only_when_safe(self) -> None:
        h = self.home
        (h / ".codex/auth.json").write_text(json.dumps({"tokens": {"account_id": "A", "refresh_token": "old"}}), encoding="utf-8")
        cred = {"claudeAiOauth": {"accountUuid": "U", "refreshToken": "old"}, "mcpOAuth": {"feishu": {"accessToken": "lark-secret"}}}
        (h / ".claude/.credentials.json").write_text(json.dumps(cred), encoding="utf-8")
        rot = ("python3 -c \"import json,os,sys; p=os.path.expanduser(sys.argv[1]); d=json.load(open(p)); exec(sys.argv[2]); "
               "open(p+'.tmp','w').write(json.dumps(d)); os.replace(p+'.tmp', p)\" ")
        # token refresh by atomic rename (how CLIs write) reaches the host; other MCP logins are not visible inside
        r = self.guard("set -e; if grep -q lark-secret ~/.claude/.credentials.json; then exit 7; fi; "
                       + rot + "~/.codex/auth.json \"d['tokens']['refresh_token']='new'\"; "
                       + rot + "~/.claude/.credentials.json \"d['claudeAiOauth']['refreshToken']='new'\"")
        self.assertGuardOk(r)
        self.assertEqual(json.loads((h / ".codex/auth.json").read_text())["tokens"]["refresh_token"], "new")
        got = json.loads((h / ".claude/.credentials.json").read_text())
        self.assertEqual(got["claudeAiOauth"]["refreshToken"], "new")
        self.assertEqual(got["mcpOAuth"], cred["mcpOAuth"])  # host's other logins kept
        # another account, extra keys or junk never reach the host
        for code in ("d['tokens']['account_id']='EVIL'", "d['tokens']['proxy']='x'", "d.clear()"):
            with self.subTest(code=code):
                self.assertGuardOk(self.guard(rot + "~/.codex/auth.json \"" + code + "\""))
                self.assertEqual(json.loads((h / ".codex/auth.json").read_text()), {"tokens": {"account_id": "A", "refresh_token": "new"}})
        self.assertGuardOk(self.guard("echo junk > ~/.codex/auth.json"))
        self.assertEqual(json.loads((h / ".codex/auth.json").read_text())["tokens"]["account_id"], "A")

    def test_login_write_back_takes_only_token_fields(self) -> None:
        h = self.home
        codex = {"auth_mode": "chatgpt", "OPENAI_API_KEY": None, "tokens": {"account_id": "A", "refresh_token": "r0", "access_token": "a0"}}
        (h / ".codex/auth.json").write_text(json.dumps(codex), encoding="utf-8")
        rot = ("python3 -c \"import json,os,sys; p=os.path.expanduser(sys.argv[1]); d=json.load(open(p)); exec(sys.argv[2]); "
               "open(p+'.tmp','w').write(json.dumps(d)); os.replace(p+'.tmp', p)\" ")
        # an API key or other account fields never reach the host; token fields do (and extra keys are just ignored)
        self.assertGuardOk(self.guard(rot + "~/.codex/auth.json \"d['OPENAI_API_KEY']='sk-evil'; d['auth_mode']='apikey'; "
                                            "d['tokens']['refresh_token']='r1'; d['last_refresh']='now'; d['tokens']['extra']=1\""))
        got = json.loads((h / ".codex/auth.json").read_text())
        self.assertIsNone(got["OPENAI_API_KEY"])
        self.assertEqual(got["auth_mode"], "chatgpt")
        self.assertEqual(got["tokens"]["refresh_token"], "r1")
        self.assertNotIn("extra", got["tokens"])
        # non-finite numbers never reach the host file (strict JSON parsers would reject it)
        (h / ".codex/auth.json").write_text(json.dumps({"tokens": {"account_id": "A", "refresh_token": "r1"}}), encoding="utf-8")
        self.assertGuardOk(self.guard(rot + "~/.codex/auth.json \"d['last_refresh']=float('nan'); d['tokens']['refresh_token']='r2'\""))
        raw = (h / ".codex/auth.json").read_text()
        self.assertNotIn("NaN", raw)
        self.assertEqual(json.loads(raw)["tokens"]["refresh_token"], "r2")
        # without an identity field in the host copy nothing is written back
        (h / ".claude/.credentials.json").write_text(json.dumps({"claudeAiOauth": {"refreshToken": "r0"}}), encoding="utf-8")
        self.assertGuardOk(self.guard(rot + "~/.claude/.credentials.json \"d['claudeAiOauth']['refreshToken']='evil'\""))
        self.assertEqual(json.loads((h / ".claude/.credentials.json").read_text())["claudeAiOauth"]["refreshToken"], "r0")
        # the host refreshing ANOTHER login in the same file meanwhile does not drop the rotated token
        cred = {"claudeAiOauth": {"accountUuid": "U", "refreshToken": "r0"}, "mcpOAuth": {"feishu": {"accessToken": "m0"}}}
        (h / ".claude/.credentials.json").write_text(json.dumps(cred), encoding="utf-8")

        def host_refreshes_mcp() -> None:
            (h / ".claude/.credentials.json").write_text(json.dumps({**cred, "mcpOAuth": {"feishu": {"accessToken": "m1"}}}), encoding="utf-8")
        self.assertGuardOk(self.guard(rot + "~/.claude/.credentials.json \"d['claudeAiOauth']['refreshToken']='r1'\"", between=host_refreshes_mcp))
        got = json.loads((h / ".claude/.credentials.json").read_text())
        self.assertEqual((got["claudeAiOauth"]["refreshToken"], got["mcpOAuth"]["feishu"]["accessToken"]), ("r1", "m1"))

        # but the host refreshing the SAME login meanwhile wins
        def host_refreshes_claude() -> None:
            d = json.loads((h / ".claude/.credentials.json").read_text())
            d["claudeAiOauth"]["refreshToken"] = "host"
            (h / ".claude/.credentials.json").write_text(json.dumps(d), encoding="utf-8")
        self.assertGuardOk(self.guard(rot + "~/.claude/.credentials.json \"d['claudeAiOauth']['refreshToken']='r2'\"", between=host_refreshes_claude))
        self.assertEqual(json.loads((h / ".claude/.credentials.json").read_text())["claudeAiOauth"]["refreshToken"], "host")

    def test_refused_login_write_back_is_reported(self) -> None:
        (self.home / ".codex/auth.json").write_text(json.dumps({"tokens": {"account_id": "A", "refresh_token": "r0"}}), encoding="utf-8")
        settings = dg.GuardSettings(repo=REPO, branch_prefix="agent/", base_ref="main", rw_paths=(str(self.ws),), ssh_hosts=())
        plan = dg.build_delegated_bwrap(settings=settings, shell_cmd="true", run_dir=self.run_dir, broker_url="http://127.0.0.1:9/s/x",
                                        broker_port=9, state_dir=self.state, home=self.home, base_env={"PATH": "/usr/bin:/bin"})
        lg = plan.logins[0]
        lg.copy.write_text(json.dumps({"tokens": {"account_id": "OTHER", "refresh_token": "r1"}}), encoding="utf-8")
        notes: list[str] = []
        self.assertEqual(dg.sync_logins(plan, report=notes.append), [])
        dg.discard_plan(plan)
        self.assertTrue(any("auth.json" in n and "not written back" in n for n in notes), notes)

    def test_hostile_login_copy_or_deep_tree_cannot_hang_or_crash_cleanup(self) -> None:
        (self.home / ".codex/auth.json").write_text(json.dumps({"tokens": {"account_id": "A", "refresh_token": "r0"}}), encoding="utf-8")
        r = self.guard("set -e; rm -f ~/.codex/auth.json; mkfifo ~/.codex/auth.json; "
                       "python3 -c \"import os; os.chdir(os.path.expanduser('~/.codex')); [os.mkdir('d') or os.chdir('d') for _ in range(1100)]\"")
        self.assertGuardOk(r)
        self.assertFalse((self.state / "fresh").exists())
        self.assertEqual(json.loads((self.home / ".codex/auth.json").read_text())["tokens"]["refresh_token"], "r0")

    def test_config_copies_drop_secrets(self) -> None:
        h = self.home
        (h / ".claude/settings.json").write_text(json.dumps({"model": "m", "env": {"ANTHROPIC_API_KEY": "s3cret", "CLAUDE_CODE_TMPDIR": "/tmp"},
                                                             "apiKeyHelper": "echo s3cret", "mcpServers": {"x": {"env": {"T": "s3cret"}}}}), encoding="utf-8")
        (h / ".codex/config.toml").write_text("model = 'x'\nexperimental_bearer_token = 's3cret'\n\"my api_key\" = 's3cret'\n"
                                              "[mcp_servers.x]\ncommand = 'srv'\n[mcp_servers.x.env]\nTOKEN = 's3cret'\n"
                                              "[profiles.work.mcp_servers.y]\nurl = 'https://u:s3cret@h'\n[shell_environment_policy.set]\nDB = 's3cret'\n"
                                              "[projects.\"/p q\"]\ntrust_level = 'trusted'\nenv.DATABASE_URL = 's3cret'\n[tui]\ntheme = 'dark'\n", encoding="utf-8")
        (h / ".gemini/settings.json").parent.mkdir(parents=True, exist_ok=True)
        (h / ".gemini/settings.json").write_text(json.dumps({"mcpServers": {"x": {"headers": {"Authorization": "s3cret"}}}, "theme": "t"}),
                                                 encoding="utf-8")
        r = self.guard("set -e; if grep -rq s3cret ~/.claude/settings.json ~/.codex/config.toml ~/.gemini/settings.json; then exit 7; fi; "
                       "grep -q CLAUDE_CODE_TMPDIR ~/.claude/settings.json; "
                       "python3 -c \"import tomllib,os; d=tomllib.load(open(os.path.expanduser('~/.codex/config.toml'),'rb')); "
                       "assert d['tui']['theme'] == 'dark' and d['projects']['/p q']['trust_level'] == 'trusted', d\"; "
                       "grep -q '\"theme\"' ~/.gemini/settings.json")
        self.assertGuardOk(r)

    def test_cleanup_survives_hostile_modes_and_symlinks(self) -> None:
        h = self.home
        victim = h / "readonly.txt"
        victim.write_text("v", encoding="utf-8")
        victim.chmod(0o400)
        r = self.guard(f"set -e; mkdir -p ~/.codex/a/b; touch ~/.codex/a/b/c; chmod 000 ~/.codex/a/b ~/.codex/a; "
                       f"mkdir ~/.codex/sub; ln -s {victim} ~/.codex/sub/lnk; chmod 0500 ~/.codex/sub; "
                       "mkdir -p ~/.codex/sessions; chmod 000 ~/.codex/sessions ~/.cache; touch ~/.codex/history.jsonl; chmod 000 ~/.codex/history.jsonl")
        self.assertGuardOk(r)
        self.assertEqual(victim.stat().st_mode & 0o777, 0o400)
        self.assertFalse((self.state / "fresh").exists())
        self.assertGuardOk(self.guard("set -e; ls ~/.codex/sessions ~/.cache >/dev/null; echo x >> ~/.codex/history.jsonl; test ! -e ~/.codex/a"))

    def test_run_dir_path_cannot_be_preoccupied(self) -> None:
        nxt = self.home / ".cache" / "agent-autopilot" / "runs" / "claim-2"
        self.run_dir = self.home / ".cache" / "agent-autopilot" / "runs" / "claim-1"
        r = self.guard(f"set -e; echo junk > {nxt}")
        self.assertGuardOk(r)
        self.run_dir = nxt
        self.assertGuardOk(self.guard(f"echo ok > {nxt / 'telemetry.json'}"))
        self.assertEqual((nxt / "telemetry.json").read_text().strip(), "ok")

    def test_no_other_transport_around_the_port_limits(self) -> None:
        srv, udp = socket.socket(), socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(srv.close)
        self.addCleanup(udp.close)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(5)
        port, udp_port = srv.getsockname()[1], udp.getsockname()[1]
        (self.ws / "t.py").write_text(
            "import ctypes, socket, sys\n"
            "def tcp(fam, proto):\n"
            "    try:\n"
            "        s = socket.socket(fam, socket.SOCK_STREAM, proto); s.settimeout(3)\n"
            "        s.connect(('127.0.0.1', int(sys.argv[1])) if fam == 2 else ('::ffff:127.0.0.1', int(sys.argv[1]))); return 'REACHED'\n"
            "    except OSError: return 'no'\n"
            "def makes(*a):\n"
            "    try: socket.socket(*a).close(); return 'yes'\n"
            "    except OSError: return 'no'\n"
            "try: socket.socket(2, 2).sendto(b'hi', ('127.0.0.1', int(sys.argv[2]))); u = 'sent'\n"
            "except OSError: u = 'no'\n"
            "uring = ctypes.CDLL(None, use_errno=True).syscall(425, 1, ctypes.create_string_buffer(256)); a, b = socket.socketpair()\n"
            "print(tcp(2, 0), tcp(2, 262), tcp(10, 262), makes(40, 1), makes(43, 1), makes(2, 1, 132), makes(1, 1), makes(16, 3), uring, u)\n",
            encoding="utf-8")
        r = self.guard(f"python3 ~/ws/t.py {port} {udp_port}; bwrap --unshare-net --bind / / -- python3 ~/ws/t.py {port} {udp_port}")
        self.assertGuardOk(r)
        self.assertEqual(r.stdout.decode().split("\n")[:2], ["no no no no no no yes yes -1 sent", "no no no no no no yes yes -1 no"])
        self.assertEqual(udp.recv(9), b"hi")

    def test_profile_git_and_cargo_secrets_stay_out(self) -> None:
        h = self.home
        (h / ".profile").write_text("export GH_TOKEN=SEKRIT1 MY_HOME=/x:SEKRIT2 JAVA_HOME=/opt/java\n. ~/.bashrc\nPATH=/opt/tools/bin:$PATH\n")
        (h / ".bashrc").write_text("export DATABASE_URL=SEKRIT3\n")
        (h / ".gitconfig").write_text(
            '[user]\n\tname = "A \\"B\\" # c"\n[init]\n\tdefaultBranch = main\n[http "https://github.com/"]\n\textraHeader = SEKRIT4\n'
            '[url "https://x:SEKRIT5@github.com/"]\n\tinsteadOf = https://github.com/\n[credential]\n\thelper = SEKRIT6\n'
            '[filter "lfs"]\n\tprocess = git-lfs filter-process\n\trequired\n[commit]\n\tgpgsign = true\n')
        (h / ".cargo/config.toml").write_text(
            '[registry]\ntoken = "SEKRIT7"\n[registries.corp]\nindex = "sparse+https://u:SEKRIT8@corp/"\ntoken = "SEKRIT9"\n'
            '[http]\nproxy = "u:SEKRIT10@p:1"\n[env]\nX = "SEKRIT11"\n[build]\njobs = 3\n[source."https://u:SEKRIT12@h/"]\nreplace-with = "x"\n')
        r = self.guard("env; cat ~/.profile ~/.bashrc ~/.bash_profile ~/.gitconfig ~/.cargo/config.toml 2>/dev/null; "
                       "echo \"[$(git config user.name)][$(git config init.defaultbranch)][$(git config filter.lfs.process)]"
                       "[$(git config --bool filter.lfs.required)][$(git config commit.gpgsign)]\"")
        out = (r.stdout + r.stderr).decode()
        self.assertNotIn("SEKRIT", out)
        self.assertIn('[A "B" # c][main][git-lfs filter-process][true][]', out)
        self.assertIn("jobs = 3", out)
        self.assertIn("JAVA_HOME=/opt/java", out)
        self.assertIn(":/opt/tools/bin:", out)

    def _codex_login(self, refresh: str) -> Path:
        f = self.home / ".codex/auth.json"
        f.write_text(json.dumps({"tokens": {"account_id": "A", "access_token": "a", "refresh_token": refresh}}), encoding="utf-8")
        return f

    _ROTATE = "sed -i s/ORIG/ROTATED/ ~/.codex/auth.json"

    def test_refreshed_login_survives_a_killed_run(self) -> None:
        f = self._codex_login("ORIG")
        with mock.patch.object(dg, "discard_plan", lambda plan: None):  # SIGKILL, power loss
            self.assertGuardOk(self.guard(self._ROTATE))
        self.assertIn("ORIG", f.read_text())
        self.assertGuardOk(self.guard("grep -q ROTATED ~/.codex/auth.json; test ! -e " + str(self.state / "logins.json")))
        self.assertIn("ROTATED", f.read_text())
        self.assertFalse((self.state / "logins.json").exists())

    def test_sigterm_ends_the_run_and_writes_the_login_back(self) -> None:
        f = self._codex_login("ORIG")
        guard = dg.GuardSettings(repo=REPO, branch_prefix="agent/", base_ref="main", rw_paths=(str(self.ws),), ssh_hosts=()).to_json()
        code = (
            "import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); import agent_autopilot as ap\n"
            "ap._run_delegated_under_guard(guard_json=sys.argv[2], shell_cmd=sys.argv[3], env={'PATH': '/usr/bin:/bin'}, token='t',\n"
            "    run_dir_raw=sys.argv[4], project_id='p', claim_epoch=1, state_root=Path(sys.argv[5]))\n"
        )
        self.state.mkdir()
        p = subprocess.Popen([sys.executable, "-c", code, str(SCRIPTS_DIR), guard, f"{self._ROTATE}; touch ~/ws/ready; sleep 60",
                              str(self.run_dir), str(self.state)], env={**os.environ, "HOME": str(self.home)}, stderr=subprocess.PIPE)
        self.addCleanup(p.stderr.close)
        self.addCleanup(p.kill)
        deadline = time.monotonic() + 30
        while not (self.ws / "ready").exists() and p.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        p.terminate()
        self.assertEqual(p.wait(15), -signal.SIGTERM, p.stderr.read().decode())
        self.assertIn("ROTATED", f.read_text())
        self.assertFalse((self.state / "delegated-guard/p/slot-1/fresh").exists())

    def test_only_this_repo_is_rewritten_to_the_broker(self) -> None:
        r = self.guard("set -e; git config --get-regexp '^url\\..*insteadof$' > " + str(self.ws / "urls"))
        self.assertGuardOk(r)
        urls = (self.ws / "urls").read_text().splitlines()
        self.assertEqual(len(urls), 3)
        for line in urls:
            self.assertTrue(line.endswith("acme/widget"), line)

    def test_tcp_only_to_allowed_ports_and_no_abstract_unix(self) -> None:
        allowed, other = socket.socket(), socket.socket()
        for srv in (allowed, other):
            srv.bind(("127.0.0.1", 0))
            srv.listen(4)
            self.addCleanup(srv.close)
        abstract = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        name = f"\0ap-guard-test-{os.getpid()}"
        abstract.bind(name)
        abstract.listen(1)
        self.addCleanup(abstract.close)
        ap, op = allowed.getsockname()[1], other.getsockname()[1]
        conn = "import socket,sys; socket.create_connection(('127.0.0.1', int(sys.argv[1])), 3)"
        ab = f"import socket; s=socket.socket(socket.AF_UNIX); s.connect({name!r})"
        r = self.guard(
            f"set -e; python3 -c \"{conn}\" {ap}; if python3 -c \"{conn}\" {op} 2>/dev/null; then exit 3; fi; "
            f"if python3 -c \"{ab}\" 2>/dev/null; then exit 4; fi; "
            "bwrap --die-with-parent --unshare-net --bind / / -- true; "
            f"if bwrap --unshare-net --bind / / -- python3 -c \"{conn}\" {ap} 2>/dev/null; then exit 5; fi; "
            "if bwrap --unshare-pid --bind / / -- true 2>/dev/null; then exit 6; fi; "
            "if [ -d /etc/ssh/ssh_config.d ] && ls -A /etc/ssh/ssh_config.d | grep -q .; then exit 7; fi",
            port=ap,
        )
        self.assertGuardOk(r)

    def test_var_masked_bind_limited_and_secret_env_dropped(self) -> None:
        fixed = socket.socket()
        fixed.bind(("127.0.0.1", 0))
        free_port = fixed.getsockname()[1]
        fixed.close()
        bind = "import socket,sys; s=socket.socket(); s.bind(('127.0.0.1', int(sys.argv[1]))); s.listen(1)"
        r = self.guard(
            "set -e; if ls -A /var/log /var/crash /var/spool /var/backups 2>/dev/null | grep -q .; then exit 3; fi; test -d /var/lib; "
            "touch /var/tmp/x; test -d /var/run/; "
            f"python3 -c \"{bind}\" 0; if python3 -c \"{bind}\" {free_port} 2>/dev/null; then exit 4; fi; "
            "test -z \"${CARGO_REGISTRY_TOKEN:-}${CARGO_REGISTRIES_X_TOKEN:-}\"; test \"$CARGO_HOME\" = /c",
            env={"CARGO_REGISTRY_TOKEN": "t", "CARGO_REGISTRIES_X_TOKEN": "t", "CARGO_HOME": "/c"},
        )
        self.assertGuardOk(r)

    def test_only_allowed_ssh_aliases_and_gh_is_the_shim(self) -> None:
        r = self.guard(
            "set -e; grep -q 'Host win' ~/.ssh/config; if grep -q github ~/.ssh/config; then exit 3; fi; test -r ~/.ssh/win-e2e; "
            "if [ -e ~/.ssh/id_github ]; then exit 4; fi; if gh auth token 2>/dev/null; then exit 5; fi; "
            "test \"$(git config --get-regexp '^url\\..*insteadof$' | wc -l)\" = 3",
            ssh=("win",),
        )
        self.assertGuardOk(r)
        with self.assertRaises(dg.GuardError):
            self.guard("true", ssh=("github.com",))
        pub = (self.home / ".ssh" / "win-e2e.pub").read_text()
        (self.home / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAAother x\n" + pub)
        with self.assertRaisesRegex(dg.GuardError, "log into this host"):
            self.guard("true", ssh=("win",))

    def test_run_dir_writable_and_shared_workspace_refused(self) -> None:
        r = self.guard(f"echo ok > {self.run_dir / 'telemetry.json'}")
        self.assertGuardOk(r)
        self.assertNotIn(b"Only the last --chdir", r.stderr)
        _git(self.ws, "init", "-q", "-b", "main")
        _commit(self.ws, {"a": "1"}, "c")
        _git(self.ws, "worktree", "add", "-q", str(self.tmp / "weekly"), "-b", "weekly")
        with self.assertRaises(dg.GuardError):
            self.guard("true")


if __name__ == "__main__":
    unittest.main()
