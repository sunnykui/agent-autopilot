"""GitHub plugin without the network: error mapping, parsing, and where the token goes."""

from __future__ import annotations

import os
import re
import stat
import subprocess
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path

from autopilot.kernel.interfaces import (
    ChangedFile,
    CheckState,
    ClaimRef,
    Forge,
    ForgeNotMergeable,
    ForgeRejected,
    ForgeTemporaryError,
)
from autopilot.plugins.forge_github import GitHubForge, Response

TOKEN = "tok_" + "x" * 30
SHA, SHA2 = "a" * 40, "b" * 40
NOW = 1796810400.0  # 2026-12-09T10:00:00Z: the forge's clock in these tests
JUST_NOW = "2026-12-09T09:59:00Z"  # a minute before NOW


class Stub:
    def __init__(self, routes: Mapping[tuple[str, str], Response]) -> None:
        self.routes = dict(routes)
        self.calls: list[tuple[str, str, Mapping[str, str], bytes | None]] = []

    def __call__(self, method: str, url: str, headers: Mapping[str, str], data: bytes | None) -> Response:
        self.calls.append((method, url, headers, data))
        path = url.removeprefix("https://api.github.com").split("&per_page")[0].split("?per_page")[0]
        page = re.search(r"[?&]page=(\d+)", url)
        if page and (method, f"{path}#page{page.group(1)}") in self.routes:
            return self.routes[(method, f"{path}#page{page.group(1)}")]
        return self.routes.get((method, path), Response(404, {"message": "Not Found"}, {}))


def pr(number: int, branch: str, sha: str, base: str = "main", merged_at: str | None = None) -> dict[str, object]:
    return {"number": number, "head": {"ref": branch, "sha": sha}, "base": {"ref": base}, "merged_at": merged_at}


class GitHubTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.token = self.root / "token"
        self.token.write_text(TOKEN + "\n")

    def forge(self, routes: Mapping[tuple[str, str], Response], git: str = "git") -> tuple[GitHubForge, Stub]:
        stub = Stub(routes)
        forge = GitHubForge(self.token, lambda repo: self.root / "mirror.git", transport=stub, git=git, clock=lambda: NOW)
        return forge, stub

    def test_is_a_forge(self) -> None:
        self.assertIsInstance(self.forge({})[0], Forge)

    def test_claim_refs_are_created_swapped_and_deleted_only_from_what_was_seen(self) -> None:
        # gate/claims.py: a real git push --force-with-lease against a bare repository standing in for the code host.
        remote = self.root / "o" / "r.git"
        remote.parent.mkdir()
        subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
        subprocess.run(["git", "init", "-q", "--bare", str(self.root / "mirror.git")], check=True)
        forge = GitHubForge(self.token, lambda repo: self.root / "mirror.git", web=self.root.as_uri())
        other = GitHubForge(self.token, lambda repo: self.root / "other.git", web=self.root.as_uri())
        subprocess.run(["git", "init", "-q", "--bare", str(self.root / "other.git")], check=True)
        self.assertEqual(forge.claim_refs("o/r"), {})
        first = forge.put_claim("o/r", 7, '{"v":1,"host":"a"}', expected=None)
        with self.assertRaises(ForgeRejected):  # another host claims the same issue: it already exists
            other.put_claim("o/r", 7, '{"v":1,"host":"b"}', expected=None)
        seen = other.claim_refs("o/r")  # read from another mirror: fetched once, message and all
        self.assertEqual(seen, {7: ClaimRef(first, '{"v":1,"host":"a"}\n')})
        second = forge.put_claim("o/r", 7, '{"v":1,"host":"a","beat":2}', expected=first)
        with self.assertRaises(ForgeRejected):  # a swap from what is no longer there
            other.put_claim("o/r", 7, '{"v":1,"host":"b"}', expected=first)
        with self.assertRaises(ForgeRejected):
            other.drop_claim("o/r", 7, expected=first)
        forge.drop_claim("o/r", 7, expected=second)
        self.assertEqual(other.claim_refs("o/r"), {})
        heads = subprocess.run(["git", "--git-dir", str(remote), "for-each-ref"], capture_output=True, text=True)
        self.assertEqual(heads.stdout, "")  # nothing left, and no branch or tag was ever made

    def _claim_remote(self) -> Path:
        remote = self.root / "o" / "r.git"
        remote.parent.mkdir()
        for bare in (remote, self.root / "mirror.git", self.root / "other.git"):
            subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True)
        return remote

    def _logging_git(self, before_fetch: str = "") -> tuple[str, Path]:
        """A git that logs each subcommand; ``before_fetch`` (shell) runs once, just before the first fetch."""
        log, once = self.root / "git.log", self.root / "fetched-once"
        wrapper = self.root / "git-logging"
        wrapper.write_text(
            "#!/bin/sh\n"
            'for a in "$@"; do case "$a" in -c|core.*|credential.*) ;; *) echo "$a" >> ' + str(log) + "; break;; esac; done\n"
            'case " $* " in *" fetch "*) if [ ! -e ' + str(once) + " ]; then : > " + str(once) + "; " + (before_fetch or ":")
            + "; fi;; esac\n"
            'exec git "$@"\n'
        )
        wrapper.chmod(0o755)
        return str(wrapper), log

    def test_a_claim_already_in_the_local_object_store_is_read_without_fetching_or_touching_local_refs(self) -> None:
        # Every work-ticket is its own process with an empty cache, all sharing one bare mirror: a read must not fetch
        # what is already there, and must never rewrite the shared local refs/autopilot/claims/* (cannot lock ref).
        self._claim_remote()
        writer = GitHubForge(self.token, lambda repo: self.root / "mirror.git", web=self.root.as_uri())
        made = writer.put_claim("o/r", 7, '{"v":1,"host":"a"}', expected=None)
        git, log = self._logging_git()
        fresh = GitHubForge(self.token, lambda repo: self.root / "mirror.git", web=self.root.as_uri(), git=git)
        self.assertEqual(fresh.claim_refs("o/r"), {7: ClaimRef(made, '{"v":1,"host":"a"}\n')})
        self.assertNotIn("fetch", log.read_text().split())
        other = GitHubForge(self.token, lambda repo: self.root / "other.git", web=self.root.as_uri())
        self.assertEqual(other.claim_refs("o/r"), {7: ClaimRef(made, '{"v":1,"host":"a"}\n')})
        for mirror in ("mirror.git", "other.git"):
            refs = subprocess.run(["git", "--git-dir", str(self.root / mirror), "for-each-ref", "refs/autopilot"],
                                  capture_output=True, text=True, check=True)  # fmt: skip
            self.assertEqual(refs.stdout, "", mirror)

    def test_a_claim_ref_with_an_empty_message_reads_as_nobodys_claim_instead_of_stopping_all_claims(self) -> None:
        # 2026-12-09 review: one such ref made every read of the repository's claims fail, for good.
        remote = self._claim_remote()
        made = subprocess.run(["git", "--git-dir", str(remote), "commit-tree", "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
                               ], input="", capture_output=True, text=True, check=True,
                              env={**os.environ, "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@x",
                                   "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@x"}).stdout.strip()  # fmt: skip
        blob = subprocess.run(["git", "--git-dir", str(remote), "hash-object", "-w", "--stdin"], input="x",
                              capture_output=True, text=True, check=True).stdout.strip()  # fmt: skip
        for issue, oid in ((8, made), (9, blob)):
            subprocess.run(["git", "--git-dir", str(remote), "update-ref", f"refs/autopilot/claims/{issue}", oid],
                           check=True)  # fmt: skip
        reader = GitHubForge(self.token, lambda repo: self.root / "mirror.git", web=self.root.as_uri())
        self.assertEqual(reader.claim_refs("o/r"), {8: ClaimRef(made, ""), 9: ClaimRef(blob, "")})

    def test_a_claim_replaced_between_listing_and_fetching_is_read_again_not_failed(self) -> None:
        # ls-remote names the old heartbeat, the remote moves on, the fetch brings only the new one: list again.
        remote = self._claim_remote()
        writer = GitHubForge(self.token, lambda repo: self.root / "mirror.git", web=self.root.as_uri())
        writer.put_claim("o/r", 7, '{"v":1,"host":"a"}', expected=None)
        made = subprocess.run(["git", "--git-dir", str(remote), "commit-tree", "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
                               "-m", '{"v":1,"host":"a","beat":2}'], capture_output=True, text=True, check=True,
                              env={**os.environ, "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@x",
                                   "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@x"})  # fmt: skip
        newer = made.stdout.strip()
        older = subprocess.run(["git", "--git-dir", str(remote), "rev-parse", "refs/autopilot/claims/7"],
                               capture_output=True, text=True, check=True).stdout.strip()  # fmt: skip
        # The code host serves only what its refs reach: the replaced heartbeat is gone, as on GitHub.
        move = (f"env -u GIT_DIR git --git-dir={remote} update-ref refs/autopilot/claims/7 {newer}"
                f" && rm -f {remote}/objects/{older[:2]}/{older[2:]}")
        git, _ = self._logging_git(before_fetch=move)
        other = GitHubForge(self.token, lambda repo: self.root / "other.git", web=self.root.as_uri(), git=git)
        self.assertEqual(other.claim_refs("o/r"), {7: ClaimRef(newer, '{"v":1,"host":"a","beat":2}\n')})

    def test_a_pull_request_closed_without_merging_says_so(self) -> None:
        routes = {
            ("GET", "/repos/o/r/pulls/5"): Response(200, {**pr(5, "agent/t1", SHA), "state": "closed"}, {}),
            ("GET", "/repos/o/r/pulls/6"): Response(200, {**pr(6, "agent/t1", SHA), "state": "closed", "merged": True}, {}),
            ("GET", "/repos/o/r/pulls/7"): Response(200, {**pr(7, "agent/t1", SHA), "state": "open"}, {}),
        }
        forge = self.forge(routes)[0]
        states = [forge.pull_request("o/r", n) for n in (5, 6, 7)]
        self.assertEqual([(p.closed, p.merged) for p in states if p], [(True, False), (False, True), (False, False)])

    def test_whether_a_pull_request_merges_is_read_only_when_the_host_has_worked_it_out(self) -> None:
        routes = {
            ("GET", "/repos/o/r/pulls/5"): Response(200, {**pr(5, "agent/t1", SHA), "mergeable": False}, {}),
            ("GET", "/repos/o/r/pulls/6"): Response(200, {**pr(6, "agent/t1", SHA), "mergeable": True}, {}),
            ("GET", "/repos/o/r/pulls/7"): Response(200, {**pr(7, "agent/t1", SHA), "mergeable": None}, {}),
            ("GET", "/repos/o/r/pulls/8"): Response(200, {**pr(8, "agent/t1", SHA), "mergeable": "dirty"}, {}),
        }
        forge = self.forge(routes)[0]
        states = [forge.pull_request("o/r", n) for n in (5, 6, 7, 8)]
        self.assertEqual([p.mergeable for p in states if p], [False, True, None, None])

    def test_reads(self) -> None:
        forge, stub = self.forge({
            ("GET", "/repos/o/r/git/ref/heads/agent/t1"): Response(200, {"ref": "refs/heads/agent/t1", "object": {"sha": SHA}}, {}),
            ("GET", "/repos/o/r/git/ref/heads/agent/t"): Response(200, [{"ref": "refs/heads/agent/t1"}], {}),
            ("GET", "/repos/o/r/pulls/5"): Response(200, {**pr(5, "agent/t1", SHA), "merged": True}, {}),
            ("GET", "/repos/o/r/pulls?state=all&head=o%3Aagent%2Ft1"): Response(
                200, [pr(5, "agent/t1", SHA, merged_at="x"), pr(6, "agent/t1", SHA2), pr(7, "other", SHA2)], {}),
            ("GET", "/repos/o/r/issues?state=open&assignee=me"): Response(200, [
                {"number": 1, "title": "t", "body": None, "labels": [{"name": "x"}], "assignees": [{"login": "me"}]},
                {"number": 2, "title": "a pull request", "pull_request": {}},
            ], {}),
        })  # fmt: skip
        self.assertEqual(forge.branch_head("o/r", "agent/t1"), SHA)
        self.assertIsNone(forge.branch_head("o/r", "agent/t"))  # a prefix match is not the branch
        self.assertIsNone(forge.branch_head("o/r", "agent/none"))
        pull = forge.pull_request("o/r", 5)
        assert pull is not None
        self.assertTrue(pull.merged)
        self.assertFalse(pull.closed)  # a merged request is not "closed without merging"
        self.assertEqual([(p.number, p.merged) for p in forge.pull_requests("o/r", "agent/t1")], [(5, True), (6, False)])
        (issue,) = forge.issues("o/r", assignee="me")
        self.assertEqual((issue.number, issue.body, issue.labels), (1, "", frozenset({"x"})))
        self.assertTrue(all(c[2]["Authorization"] == f"Bearer {TOKEN}" for c in stub.calls))

    def test_errors(self) -> None:
        for status, headers, kind in (
            (500, {}, ForgeTemporaryError),
            (429, {}, ForgeTemporaryError),
            (403, {"X-RateLimit-Remaining": "0"}, ForgeTemporaryError),
            (403, {}, ForgeRejected),
            (422, {}, ForgeRejected),
        ):
            with self.subTest(status=status, headers=headers):
                forge, _ = self.forge({("POST", "/repos/o/r/issues/3/comments"): Response(status, {"message": "m"}, headers)})
                with self.assertRaises(kind):
                    forge.comment("o/r", 3, "hello")

    def test_a_list_the_token_cannot_see_is_an_error_not_an_empty_list(self) -> None:
        forge, _ = self.forge({})  # every route answers 404, as GitHub does for a repository the token cannot see
        with self.assertRaises(ForgeRejected):
            forge.issues("o/r", assignee="me")
        with self.assertRaises(ForgeRejected):
            forge.pull_requests("o/r", "agent/t1")

    def test_the_files_of_a_pull_request(self) -> None:
        forge, _ = self.forge({
            ("GET", "/repos/o/r/pulls/5/files#page1"): Response(200, [{"filename": f"f{n}", "patch": "+x"} for n in range(100)], {}),
            ("GET", "/repos/o/r/pulls/5/files#page2"): Response(200, [{"filename": "new", "previous_filename": "old"}], {}),
            ("GET", "/repos/o/r/pulls/6/files#page1"): Response(200, [{"filename": f"f{n}"} for n in range(100)], {}),
            ("GET", "/repos/o/r/pulls/6/files#page2"): Response(404, {"message": "Not Found"}, {}),
            ("GET", "/repos/o/r/pulls/8/files"): Response(200, [{"filename": "a"}, {"x": 1}], {}),
        })  # fmt: skip
        files = forge.pull_files("o/r", 5)
        self.assertEqual((len(files), files[0].patch, files[-1]), (101, "+x", ChangedFile("new", "old", None)))
        with self.assertRaises(ForgeRejected):
            forge.pull_files("o/r", 7)  # not visible
        with self.assertRaises(ForgeTemporaryError):
            forge.pull_files("o/r", 6)  # a later page went missing: never a cut list
        with self.assertRaises(ForgeTemporaryError):
            forge.pull_files("o/r", 8)  # an entry without a name

    def test_a_list_of_exactly_twenty_full_pages_is_whole_when_github_says_there_is_no_next(self) -> None:
        page = [{"filename": "f"}] * 100
        last = {"Link": '<https://api.github.com/x?page=19>; rel="prev"'}
        routes = {("GET", f"/repos/o/r/pulls/5/files#page{n}"): Response(200, page, {"Link": '<x>; rel="next"'})
                  for n in range(1, 20)}  # fmt: skip
        routes[("GET", "/repos/o/r/pulls/5/files#page20")] = Response(200, page, last)
        forge, _ = self.forge(routes)
        self.assertEqual(len(forge.pull_files("o/r", 5)), 2000)
        routes[("GET", "/repos/o/r/pulls/5/files#page20")] = Response(200, page, {"Link": '<x>; rel="next"'})
        forge, _ = self.forge(routes)
        with self.assertRaises(ForgeTemporaryError):
            forge.pull_files("o/r", 5)

    def test_bad_names_never_reach_the_network(self) -> None:
        forge, stub = self.forge({})
        for repo, branch in (("o/r/../x", "b"), ("o", "b"), ("o/r", "a..b"), ("o/r", "-x"), ("o/r", "b.lock")):
            with self.subTest(repo=repo, branch=branch), self.assertRaises(ValueError):
                forge.branch_head(repo, branch)
        self.assertEqual(stub.calls, [])

    def test_a_hold_counts_only_from_a_writer_and_not_knowing_is_a_hold(self) -> None:
        def routes(who: str, access: Response) -> dict[tuple[str, str], Response]:
            return {
                ("GET", "/repos/o/r/issues/7"): Response(200, {"number": 7, "labels": [{"name": "hold"}]}, {}),
                ("GET", "/repos/o/r/issues/7/events"): Response(200, [
                    {"event": "labeled", "label": {"name": "hold"}, "actor": {"login": "owner"}},
                    {"event": "labeled", "label": {"name": "hold"}, "actor": {"login": who}}], {}),
                ("GET", f"/repos/o/r/collaborators/{who}/permission"): access,
            }  # fmt: skip

        self.assertTrue(self.forge(routes("w", Response(200, {"permission": "write"}, {})))[0].held("o/r", 7, "hold"))
        self.assertFalse(self.forge(routes("t", Response(200, {"permission": "read"}, {})))[0].held("o/r", 7, "hold"))
        self.assertFalse(self.forge(routes("w", Response(200, {}, {})))[0].held("o/r", 7, "other"))
        for unknown in (Response(404, {"message": "Not Found"}, {}), Response(200, {}, {})):
            with self.assertRaises(ForgeTemporaryError):  # the gate then holds the ticket
                self.forge(routes("x", unknown))[0].held("o/r", 7, "hold")

    def test_merge_checks_target_and_passes_the_head(self) -> None:
        forge, stub = self.forge({
            ("GET", "/repos/o/r/pulls/5"): Response(200, pr(5, "agent/t1", SHA, base="release"), {}),
        })  # fmt: skip
        with self.assertRaises(ForgeRejected):
            forge.merge("o/r", 5, expected_head=SHA, expected_base="main")
        self.assertFalse(any(c[0] == "PUT" for c in stub.calls))
        # GitHub answers a repeated merge without complaint; the plugin must not report it as a fresh merge.
        forge, stub = self.forge({
            ("GET", "/repos/o/r/pulls/5"): Response(200, {**pr(5, "agent/t1", SHA), "merged": True}, {}),
            ("PUT", "/repos/o/r/pulls/5/merge"): Response(200, {"merged": True, "sha": SHA2}, {}),
        })  # fmt: skip
        with self.assertRaises(ForgeRejected):
            forge.merge("o/r", 5, expected_head=SHA, expected_base="main")
        forge, stub = self.forge({
            ("GET", "/repos/o/r/pulls/5"): Response(200, pr(5, "agent/t1", SHA), {}),
            ("PUT", "/repos/o/r/pulls/5/merge"): Response(200, {"merged": True, "sha": SHA2}, {}),
        })  # fmt: skip
        self.assertEqual(forge.merge("o/r", 5, expected_head=SHA, expected_base="main"), SHA2)
        self.assertIn(f'"sha": "{SHA}"'.encode(), stub.calls[-1][3] or b"")

    def test_a_405_while_mergeability_is_computed_is_temporary(self) -> None:
        refused = Response(405, {"message": "Pull Request is not mergeable"}, {})
        for mergeable, expected in ((None, ForgeTemporaryError), (False, ForgeNotMergeable)):
            with self.subTest(mergeable=mergeable):
                forge, _ = self.forge({
                    ("GET", "/repos/o/r/pulls/5"): Response(200, {**pr(5, "agent/t1", SHA), "mergeable": mergeable}, {}),
                    ("PUT", "/repos/o/r/pulls/5/merge"): refused,
                })  # fmt: skip
                with self.assertRaises(expected):
                    forge.merge("o/r", 5, expected_head=SHA, expected_base="main")

    def test_required_checks(self) -> None:
        base = "/repos/o/r"
        protection = ("GET", f"{base}/branches/main/protection/required_status_checks")
        runs = ("GET", f"{base}/commits/{SHA}/check-runs")
        statuses = ("GET", f"{base}/commits/{SHA}/status")
        cases = [
            ({}, CheckState.NONE_REQUIRED),
            ({protection: Response(200, {"contexts": ["ci"]}, {})}, CheckState.PENDING),
            ({protection: Response(200, {"contexts": ["ci"]}, {}),
              runs: Response(200, {"check_runs": [{"name": "ci", "status": "completed", "conclusion": "success"}]}, {})},
             CheckState.PASSED),
            ({protection: Response(200, {"checks": [{"context": "ci"}], "contexts": ["lint"]}, {}),
              runs: Response(200, {"check_runs": [{"name": "ci", "status": "completed", "conclusion": "success"}]}, {}),
              statuses: Response(200, {"statuses": [{"context": "lint", "state": "failure"}]}, {})},
             CheckState.FAILED),
        ]  # fmt: skip
        for routes, expected in cases:
            with self.subTest(expected=expected):
                self.assertIs(self.forge(routes)[0].check_state("o/r", SHA, "main"), expected)

    def test_required_check_on_a_later_page_and_skipped_checks(self) -> None:
        base = "/repos/o/r"
        protection = ("GET", f"{base}/branches/main/protection/required_status_checks")
        runs = f"{base}/commits/{SHA}/check-runs"
        filler = [{"name": f"matrix-{i}", "status": "completed", "conclusion": "success"} for i in range(100)]
        paged = {
            protection: Response(200, {"contexts": ["ci"]}, {}),
            ("GET", f"{runs}#page1"): Response(200, {"total_count": 101, "check_runs": filler}, {}),
            ("GET", f"{runs}#page2"): Response(200, {"total_count": 101, "check_runs": [
                {"name": "ci", "status": "completed", "conclusion": "success"}]}, {}),
        }  # fmt: skip
        self.assertIs(self.forge(paged)[0].check_state("o/r", SHA, "main"), CheckState.PASSED)
        # A required job that was skipped did not test this head.
        skipped = {
            protection: Response(200, {"contexts": ["ci"]}, {}),
            ("GET", runs): Response(200, {"check_runs": [{"name": "ci", "status": "completed", "conclusion": "skipped"}]}, {}),
        }  # fmt: skip
        self.assertIs(self.forge(skipped)[0].check_state("o/r", SHA, "main"), CheckState.FAILED)

    def test_failed_checks_carry_the_end_of_their_logs(self) -> None:
        base = "/repos/o/r"
        signed = "https://logs.example.invalid/signed?x=1"
        stub_routes = {
            ("GET", f"{base}/branches/main/protection/required_status_checks"):
                Response(200, {"contexts": ["ci", "lint", "docs", "deploy"]}, {}),
            ("GET", f"{base}/commits/{SHA}/check-runs"): Response(200, {"check_runs": [
                {"id": 11, "name": "ci", "status": "completed", "conclusion": "failure"},
                {"id": 12, "name": "lint", "status": "completed", "conclusion": "failure",
                 "output": {"title": "2 problems", "summary": "E501 line too long", "text": None}},
                {"id": 13, "name": "docs", "status": "completed", "conclusion": "success"},
                {"id": 14, "name": "not-required", "status": "completed", "conclusion": "failure"},
            ]}, {}),
            ("GET", f"{base}/commits/{SHA}/status"): Response(200, {"statuses": [
                {"context": "deploy", "state": "failure", "description": "build broke", "target_url": "https://x.invalid/1"},
            ]}, {}),
            ("GET", f"{base}/actions/jobs/11/logs"): Response(302, None, {"Location": signed}),
            ("GET", f"{base}/actions/jobs/12/logs"): Response(404, {"message": "Not Found"}, {}),
        }  # fmt: skip
        forge, stub = self.forge(stub_routes)
        calls: list[tuple[str, Mapping[str, str], int]] = []

        def raw(url: str, headers: Mapping[str, str], limit: int) -> tuple[int, Mapping[str, str], bytes]:
            calls.append((url, headers, limit))
            text = "\x1b[31mFAILED test_x\x1b[0m\n" + "x" * 5000 + "\nAssertionError: boom\n"
            return 206, {}, text.encode()

        forge.raw = raw
        found = forge.failed_checks("o/r", SHA, "main")
        self.assertEqual([f.name for f in found], ["ci", "deploy", "lint"])
        by = {f.name: f.log_tail for f in found}
        self.assertTrue(by["ci"].endswith("AssertionError: boom"))
        self.assertLessEqual(len(by["ci"]), 6000)
        self.assertNotIn("\x1b", by["ci"])
        self.assertIn("E501 line too long", by["lint"])  # no log: what the check run itself says
        self.assertIn("build broke", by["deploy"])
        self.assertTrue(calls)
        self.assertNotIn("Authorization", calls[0][1])  # the signed address is fetched without the token
        self.assertIn("Range", calls[0][1])  # and only the end of the log is asked for, with a byte cap
        self.assertLessEqual(calls[0][2], 1_000_000)

    def test_a_log_is_read_with_a_byte_cap(self) -> None:
        base = "/repos/o/r"
        leaked = "ghp_" + "Ab1Cd2Ef3G" * 4
        routes = {
            ("GET", f"{base}/branches/main/protection/required_status_checks"): Response(200, {"contexts": ["ci", "lint"]}, {}),
            ("GET", f"{base}/commits/{SHA}/check-runs"): Response(200, {"check_runs": [
                {"id": 11, "name": "ci", "status": "completed", "conclusion": "failure"},
                {"id": 12, "name": "lint", "status": "completed", "conclusion": "failure",
                 "output": {"title": "t", "summary": f"token={leaked}", "text": None}},
            ]}, {}),
            ("GET", f"{base}/actions/jobs/11/logs"): Response(302, None, {"Location": "https://logs.example.invalid/s"}),
        }  # fmt: skip
        forge, _ = self.forge(routes)
        seen: list[int] = []

        def raw(url: str, headers: Mapping[str, str], limit: int) -> tuple[int, Mapping[str, str], bytes]:
            seen.append(limit)
            return 200, {}, (f"password: hunter2hunter2 {leaked}\n" * 3).encode() + b"z" * (limit + 5000)

        forge.raw = raw
        found = {f.name: f.log_tail for f in forge.failed_checks("o/r", SHA, "main")}
        self.assertTrue(seen and max(seen) <= 1_000_000)
        self.assertTrue(all(len(text) <= 6000 for text in found.values()))

    def test_a_check_run_and_a_status_of_one_name_must_both_pass(self) -> None:
        base = "/repos/o/r"
        routes = {
            ("GET", f"{base}/branches/main/protection/required_status_checks"): Response(200, {"contexts": ["build"]}, {}),
            ("GET", f"{base}/commits/{SHA}/check-runs"): Response(200, {"check_runs": [
                {"name": "build", "status": "completed", "conclusion": "success"}]}, {}),
            ("GET", f"{base}/commits/{SHA}/status"): Response(200, {"statuses": [{"context": "build", "state": "failure"}]}, {}),
        }  # fmt: skip
        self.assertIs(self.forge(routes)[0].check_state("o/r", SHA, "main"), CheckState.FAILED)

    def test_only_the_newest_run_of_a_check_counts(self) -> None:
        # app #304, 2026-12-08: concurrency cancelled the first `jp-ci-ok` run; GitHub lists it beside its green
        # successor, and the old failure held a green pull request for the owner.
        base = "/repos/o/r"
        protection = ("GET", f"{base}/branches/main/protection/required_status_checks")
        runs = ("GET", f"{base}/commits/{SHA}/check-runs")
        app = {"id": 15368}
        cancelled = {"id": 148050919223, "name": "jp-ci-ok", "app": app, "status": "completed", "conclusion": "cancelled"}
        cases = [
            ([cancelled, {"id": 148052916267, "name": "jp-ci-ok", "app": app, "status": "completed",
                          "conclusion": "success"}], CheckState.PASSED, []),
            ([{"id": 148052916267, "name": "jp-ci-ok", "app": app, "status": "in_progress"}, cancelled],
             CheckState.PENDING, []),  # a re-run under way: wait for it, not the old failure
            ([{"id": 7, "name": "jp-ci-ok", "app": app, "status": "completed", "conclusion": "success"},
              {"id": 9, "name": "jp-ci-ok", "app": app, "status": "completed", "conclusion": "failure"}],
             CheckState.FAILED, ["jp-ci-ok"]),  # a newer failure still fails
            ([{"id": 9, "name": "jp-ci-ok", "app": app, "status": "completed", "conclusion": "success"},
              {"id": 7, "name": "jp-ci-ok", "app": {"id": 1}, "status": "completed", "conclusion": "failure"}],
             CheckState.FAILED, ["jp-ci-ok"]),  # another app's run of that name is a check of its own
            ([{"id": 9, "name": "jp-ci-ok", "app": app, "status": "completed", "conclusion": "success"},
              {"id": 7, "name": "jp-ci-ok", "app": {"id": 1}, "status": "in_progress"}],
             CheckState.PENDING, []),  # 2026-12-09 review: another app still running is not hidden by a pass
            ([{"id": 7, "name": "jp-ci-ok", "app": {"id": 1}, "status": "in_progress"},
              {"id": 9, "name": "jp-ci-ok", "app": app, "status": "completed", "conclusion": "success"}],
             CheckState.PENDING, []),  # in either order
        ]  # fmt: skip
        for listed, state, failing in cases:
            with self.subTest(state=state, failing=failing):
                forge = self.forge({protection: Response(200, {"contexts": ["jp-ci-ok"]}, {}),
                                    runs: Response(200, {"check_runs": listed}, {})})[0]  # fmt: skip
                self.assertIs(forge.check_state("o/r", SHA, "main"), state)
                self.assertEqual([f.name for f in forge.failed_checks("o/r", SHA, "main")], failing)

    def test_a_failed_required_check_waits_while_another_check_run_of_the_commit_is_still_running(self) -> None:
        # Seen live: one head got two workflow rounds (a push, then an edit of the pull request). The later round
        # cancelled the earlier one, whose always-run summary check failed within seconds, while the later round's
        # summary check appeared only minutes later. Until then the old failure was the newest run of its name.
        base = "/repos/o/r"
        protection = ("GET", f"{base}/branches/main/protection/required_status_checks")
        runs = ("GET", f"{base}/commits/{SHA}/check-runs")
        app = {"id": 15368}
        old_ok = {"id": 100, "name": "ci-ok", "app": app, "status": "completed", "conclusion": "failure",
                  "completed_at": JUST_NOW}
        web_running = {"id": 101, "name": "web", "app": app, "status": "in_progress"}
        web_done = {**web_running, "status": "completed", "conclusion": "success"}
        new_ok = {"id": 102, "name": "ci-ok", "app": app, "status": "completed", "conclusion": "success"}
        new_ok_failed = {**new_ok, "conclusion": "failure"}
        cases = [
            ([old_ok, web_running], CheckState.PENDING, []),  # the later round is still under way
            ([old_ok, web_done, new_ok], CheckState.PASSED, []),  # its summary check came and passed
            ([old_ok, web_done, new_ok_failed], CheckState.FAILED, ["ci-ok"]),  # nothing runs: the newest decides
        ]  # fmt: skip
        for listed, state, failing in cases:
            with self.subTest(state=state):
                forge = self.forge({protection: Response(200, {"contexts": ["ci-ok"]}, {}),
                                    runs: Response(200, {"check_runs": listed}, {})})[0]  # fmt: skip
                self.assertIs(forge.check_state("o/r", SHA, "main"), state)
                self.assertEqual([f.name for f in forge.failed_checks("o/r", SHA, "main")], failing)

    def test_a_failed_required_status_also_waits_while_a_check_run_is_still_running(self) -> None:
        base = "/repos/o/r"
        routes = {
            ("GET", f"{base}/branches/main/protection/required_status_checks"): Response(200, {"contexts": ["lint"]}, {}),
            ("GET", f"{base}/commits/{SHA}/check-runs"): Response(200, {"check_runs": [
                {"id": 4, "name": "not-required", "status": "queued"}]}, {}),
            ("GET", f"{base}/commits/{SHA}/status"): Response(200, {"statuses": [
                {"context": "lint", "state": "failure", "updated_at": JUST_NOW}]}, {}),
        }  # fmt: skip
        forge = self.forge(routes)[0]
        self.assertIs(forge.check_state("o/r", SHA, "main"), CheckState.PENDING)
        self.assertEqual(list(forge.failed_checks("o/r", SHA, "main")), [])

    def test_a_failed_required_check_is_held_only_for_a_while_after_it_failed(self) -> None:
        # 2026-12-09 review: a check run that never completes (a deployment awaiting approval, a dead runner, a
        # third-party app) held a required failure as pending forever.
        base = "/repos/o/r"
        protection = ("GET", f"{base}/branches/main/protection/required_status_checks")
        runs = ("GET", f"{base}/commits/{SHA}/check-runs")
        stuck = {"id": 101, "name": "deploy", "status": "waiting"}
        cases = [
            ("2026-12-09T09:41:00Z", CheckState.PENDING, []),  # 19 minutes ago: a later round may replace it
            ("2026-12-09T09:39:00Z", CheckState.FAILED, ["ci-ok"]),  # 21 minutes ago: it stands
            ("not a time", CheckState.FAILED, ["ci-ok"]),  # unreadable: never held
            (None, CheckState.FAILED, ["ci-ok"]),  # not given: never held
        ]  # fmt: skip
        for when, state, failing in cases:
            with self.subTest(when=when):
                failed = {"id": 100, "name": "ci-ok", "status": "completed", "conclusion": "failure",
                          **({"completed_at": when} if when else {})}  # fmt: skip
                forge = self.forge({protection: Response(200, {"contexts": ["ci-ok"]}, {}),
                                    runs: Response(200, {"check_runs": [failed, stuck]}, {})})[0]  # fmt: skip
                self.assertIs(forge.check_state("o/r", SHA, "main"), state)
                self.assertEqual([f.name for f in forge.failed_checks("o/r", SHA, "main")], failing)

    def test_a_failed_required_status_is_held_only_for_a_while_after_it_was_set(self) -> None:
        base = "/repos/o/r"
        cases = [
            ({"updated_at": "2026-12-09T09:50:00Z"}, CheckState.PENDING, []),
            ({"updated_at": "2026-12-09T09:00:00Z", "created_at": JUST_NOW}, CheckState.FAILED, ["lint"]),
            ({"created_at": JUST_NOW}, CheckState.PENDING, []),  # no update time: when it was set
            ({}, CheckState.FAILED, ["lint"]),
        ]  # fmt: skip
        for times, state, failing in cases:
            with self.subTest(times=times):
                routes = {
                    ("GET", f"{base}/branches/main/protection/required_status_checks"): Response(
                        200, {"contexts": ["lint"]}, {}),
                    ("GET", f"{base}/commits/{SHA}/check-runs"): Response(200, {"check_runs": [
                        {"id": 4, "name": "not-required", "status": "queued"}]}, {}),
                    ("GET", f"{base}/commits/{SHA}/status"): Response(200, {"statuses": [
                        {"context": "lint", "state": "failure", **times}]}, {}),
                }  # fmt: skip
                forge = self.forge(routes)[0]
                self.assertIs(forge.check_state("o/r", SHA, "main"), state)
                self.assertEqual([f.name for f in forge.failed_checks("o/r", SHA, "main")], failing)

    def test_a_failed_required_check_is_never_held_when_settling_is_not_asked_for(self) -> None:
        # The base branch's own head: any failed required check there is red at once (flow's base-red test).
        base = "/repos/o/r"
        failed = {"id": 100, "name": "ci-ok", "status": "completed", "conclusion": "failure", "completed_at": JUST_NOW}
        forge = self.forge({
            ("GET", f"{base}/branches/main/protection/required_status_checks"): Response(200, {"contexts": ["ci-ok"]}, {}),
            ("GET", f"{base}/commits/{SHA}/check-runs"): Response(200, {"check_runs": [
                failed, {"id": 101, "name": "push-job", "status": "in_progress"}]}, {}),
        })[0]  # fmt: skip
        self.assertIs(forge.check_state("o/r", SHA, "main"), CheckState.PENDING)
        self.assertIs(forge.check_state("o/r", SHA, "main", settle=False), CheckState.FAILED)

    def test_checks_required_by_a_ruleset_alone_are_required(self) -> None:
        base = "/repos/o/r"
        routes = {
            ("GET", f"{base}/rules/branches/main"): Response(200, [
                {"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "build"}]}}], {}),
            ("GET", f"{base}/commits/{SHA}/check-runs"): Response(200, {"check_runs": [
                {"id": 3, "name": "build", "status": "completed", "conclusion": "failure"}]}, {}),
        }  # fmt: skip
        forge = self.forge(routes)[0]
        self.assertIs(forge.check_state("o/r", SHA, "main"), CheckState.FAILED)
        self.assertEqual([f.name for f in forge.failed_checks("o/r", SHA, "main")], ["build"])

    def test_token_never_on_a_command_line(self) -> None:
        # A stand-in git records its arguments and whether the token arrived another way.
        record = self.root / "record"
        fake = self.root / "fakegit"
        fake.write_text(
            "#!/bin/sh\n"
            f'echo "ARGS $*" >> {record}\n'
            f'case "$GIT_CONFIG_VALUE_0" in *AUTHORIZATION*) echo ENV-OK >> {record};; esac\n'
            'case "$*" in *push*) echo " ! [rejected] (stale info)" >&2; exit 1;; esac\n'
        )
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        forge, _ = self.forge({}, git=str(fake))
        with self.assertRaises(ForgeRejected):
            forge.push("o/r", "agent/t1", SHA, expected_head=SHA2)
        text = record.read_text()
        self.assertIn("ENV-OK", text)
        self.assertNotIn(TOKEN, text)
        self.assertIn(f"--force-with-lease=refs/heads/agent/t1:{SHA2}", text)
        self.assertIn("core.hooksPath", text)
        self.assertFalse(os.environ.get("GIT_CONFIG_VALUE_0"))


class TicketContextReadsTest(GitHubTest):
    FILE = "/user-attachments/files/1/notes.txt"
    UPLOAD = f"https://github.com{FILE}"
    SIGNED = "https://objects.githubusercontent.com/signed/abc?sig=1"

    def raw_forge(self, answers: list[tuple[int, dict[str, str], bytes]]) -> tuple[GitHubForge, list[tuple[str, Mapping[str, str]]]]:
        sent: list[tuple[str, Mapping[str, str]]] = []

        def raw(url: str, headers: Mapping[str, str], limit: int) -> tuple[int, Mapping[str, str], bytes]:
            sent.append((url, dict(headers)))
            return answers.pop(0)

        forge, _ = self.forge({})
        forge.raw = raw
        return forge, sent

    def test_comments_come_with_their_authors_and_issues_with_their_state(self) -> None:
        forge, _ = self.forge({
            ("GET", "/repos/o/r/issues/4/comments"): Response(200, [
                {"user": {"login": "alice"}, "body": "first"}, {"user": None, "body": None}], {}),
            ("GET", "/repos/o/r/issues/4"): Response(200, {
                "number": 4, "title": "t", "body": "b", "state": "closed", "pull_request": {}, "user": {"login": "bob"},
                "labels": [{"name": "x"}], "assignees": [{"login": "me"}]}, {}),
        })  # fmt: skip
        self.assertEqual([(c.author, c.body) for c in forge.issue_comments("o/r", 4)], [("alice", "first"), ("", "")])
        view = forge.issue_view("o/r", 4)
        assert view is not None
        self.assertEqual((view.state, view.is_pull, view.author, view.assignees), ("closed", True, "bob", frozenset({"me"})))
        self.assertIsNone(forge.issue_view("o/r", 99))

    def test_file_text_reads_small_text_files_only(self) -> None:
        import base64

        def file(text: bytes, size: int | None = None) -> Response:
            return Response(200, {"type": "file", "encoding": "base64", "size": size or len(text),
                                  "content": base64.b64encode(text).decode()}, {})  # fmt: skip

        forge, stub = self.forge({
            ("GET", "/repos/o/r/contents/src/a.py?ref=main"): file(b"print(1)\n"),
            ("GET", "/repos/o/r/contents/bin?ref=main"): file(b"\xff\xfe\x00"),
            ("GET", "/repos/o/r/contents/big?ref=main"): file(b"x", size=5000),
            ("GET", "/repos/o/r/contents/dir?ref=main"): Response(200, [{"name": "a"}], {}),
        })  # fmt: skip
        self.assertEqual(forge.file_text("o/r", "src/a.py", "main", max_bytes=1000), "print(1)\n")
        self.assertTrue(stub.calls[0][1].endswith("/contents/src/a.py?ref=main"))
        self.assertIsNone(forge.file_text("o/r", "bin", "main", max_bytes=1000))
        self.assertIsNone(forge.file_text("o/r", "big", "main", max_bytes=1000))
        self.assertIsNone(forge.file_text("o/r", "dir", "main", max_bytes=1000))
        self.assertIsNone(forge.file_text("o/r", "../x", "main", max_bytes=1000))
        self.assertIsNone(forge.file_text("o/r", "none", "main", max_bytes=1000))

    def test_file_bytes_reads_a_binary_file_by_its_extension(self) -> None:
        import base64

        png = b"\x89PNG\r\n\x00\xff"

        def file(data: bytes, size: int | None = None) -> Response:
            return Response(200, {"type": "file", "encoding": "base64", "size": size or len(data),
                                  "content": base64.b64encode(data).decode()}, {})  # fmt: skip

        forge, _ = self.forge({
            ("GET", "/repos/o/r/contents/shots/a.png?ref=main"): file(png),
            ("GET", "/repos/o/r/contents/big.png?ref=main"): file(b"x", size=5000),
        })  # fmt: skip
        got = forge.file_bytes("o/r", "shots/a.png", "main", max_bytes=1000)
        assert got is not None
        self.assertEqual((got.content_type, got.data), ("image/png", png))
        self.assertIsNone(forge.file_bytes("o/r", "big.png", "main", max_bytes=1000))
        self.assertIsNone(forge.file_bytes("o/r", "../a.png", "main", max_bytes=1000))
        self.assertIsNone(forge.file_bytes("o/r", "none.png", "main", max_bytes=1000))

    def test_an_attachment_is_fetched_with_the_token_and_the_signed_address_without_it(self) -> None:
        forge, sent = self.raw_forge([(302, {"Location": self.SIGNED}, b""),
                                      (200, {"Content-Type": "text/plain; charset=utf-8"}, b"hello")])  # fmt: skip
        got = forge.download(self.UPLOAD, max_bytes=100)
        assert got is not None
        self.assertEqual((got.content_type, got.data, got.truncated), ("text/plain", b"hello", False))
        self.assertEqual(sent[0][1]["Authorization"], f"Bearer {TOKEN}")
        self.assertEqual(sent[1][0], self.SIGNED)
        self.assertNotIn("Authorization", sent[1][1])

    def test_an_attachment_is_cut_at_the_limit(self) -> None:
        forge, _ = self.raw_forge([(200, {"Content-Type": "image/png"}, b"x" * 11)])
        got = forge.download("https://private-user-images.githubusercontent.com/1/a.png?jwt=x", max_bytes=10)
        assert got is not None
        self.assertEqual((len(got.data), got.truncated), (10, True))

    def test_the_token_goes_only_to_github_and_only_for_uploads(self) -> None:
        forge, sent = self.raw_forge([])
        for url in (f"https://evil.test{self.FILE}", f"http://github.com{self.FILE}", "https://github.com/o/r/blob/main/a.py",
                    f"https://github.com:8443{self.FILE}", f"https://user@github.com{self.FILE}",
                    f"https://github.com.evil.test{self.FILE}"):  # fmt: skip
            with self.subTest(url):
                self.assertIsNone(forge.download(url, max_bytes=10))
        self.assertEqual(sent, [])

    def test_a_redirect_to_somewhere_else_is_not_followed(self) -> None:
        for where in ("https://evil.test/x", "http://objects.githubusercontent.com/x", "https://169.254.169.254/x"):
            forge, sent = self.raw_forge([(302, {"Location": where}, b"")])
            with self.subTest(where):
                self.assertIsNone(forge.download(self.UPLOAD, max_bytes=10))
                self.assertEqual(len(sent), 1)

    def test_attachment_errors(self) -> None:
        forge, _ = self.raw_forge([(404, {}, b"")])
        self.assertIsNone(forge.download(self.UPLOAD, max_bytes=10))
        forge, _ = self.raw_forge([(503, {}, b"")])
        with self.assertRaises(ForgeTemporaryError):
            forge.download(self.UPLOAD, max_bytes=10)

    def review_routes(self, **access: Response) -> dict[tuple[str, str], Response]:
        reviews = [
            {"id": 1, "state": "CHANGES_REQUESTED", "body": "fix the empty case", "user": {"login": "ghost"}},
            {"id": 2, "state": "APPROVED", "body": "LGTM, tests read well", "user": {"login": "alice"}},
            {"id": 3, "state": "DISMISSED", "body": "old remark", "user": {"login": "alice"}},
            {"id": 4, "state": "COMMENTED", "body": "please rename it", "user": {"login": "alice"}},
            {"id": 5, "state": "CHANGES_REQUESTED", "body": "off by one", "user": {"login": "bob"}},
        ]
        inline = [{"id": 9, "body": "here too", "user": {"login": "alice"}, "path": "a.py", "commit_id": SHA}]
        routes: dict[tuple[str, str], Response] = {
            ("GET", "/repos/o/r/pulls/5/reviews"): Response(200, reviews, {}),
            ("GET", "/repos/o/r/pulls/5/comments"): Response(200, inline, {}),
            ("GET", "/repos/o/r/collaborators/alice/permission"): Response(200, {"permission": "write"}, {}),
            ("GET", "/repos/o/r/collaborators/bob/permission"): Response(200, {"permission": "admin"}, {}),
        }
        routes.update({("GET", f"/repos/o/r/collaborators/{who}/permission"): reply for who, reply in access.items()})
        return routes

    def test_an_approval_is_not_a_request_for_changes(self) -> None:
        forge = self.forge(self.review_routes(ghost=Response(404, {"message": "Not Found"}, {})))[0]
        keys = {n.key for n in forge.review_notes("o/r", 5)}
        self.assertEqual(keys, {"review:4", "review:5", "line:9"})  # not the approval, not the dismissed review

    def test_an_author_github_knows_nothing_about_does_not_stop_the_others(self) -> None:
        for unknown in (Response(404, {"message": "Not Found"}, {}), Response(422, {}, {})):
            with self.subTest(status=unknown.status):
                forge = self.forge(self.review_routes(ghost=unknown))[0]
                self.assertIn("review:5", {n.key for n in forge.review_notes("o/r", 5)})

    def test_a_failing_host_still_stops_the_read(self) -> None:
        forge = self.forge(self.review_routes(alice=Response(503, {}, {})))[0]
        with self.assertRaises(ForgeTemporaryError):
            forge.review_notes("o/r", 5)

    def test_the_body_of_an_open_pull_request_can_be_replaced(self) -> None:
        forge, stub = self.forge({("PATCH", "/repos/o/r/pulls/5"): Response(200, {"number": 5}, {})})
        forge.update_pull_request("o/r", 5, "new text")
        self.assertEqual([c[0] for c in stub.calls], ["PATCH"])

    def test_an_issue_is_reopened_by_setting_its_state_open(self) -> None:
        forge, stub = self.forge({("PATCH", "/repos/o/r/issues/7"): Response(200, {"number": 7}, {})})
        forge.reopen_issue("o/r", 7)
        self.assertEqual([c[0] for c in stub.calls], ["PATCH"])
        self.assertIn('"state": "open"', str(stub.calls[0]))

    def test_a_pull_request_carries_the_body_it_has_on_the_host(self) -> None:
        forge, _ = self.forge({
            ("GET", "/repos/o/r/pulls?state=open&head=o%3Aagent%2Ft1"): Response(
                200, [{**pr(5, "agent/t1", SHA), "body": "written\r\nbefore"}], {}),
            ("GET", "/repos/o/r/pulls?state=open&head=o%3Aagent%2Ft2"): Response(200, [pr(6, "agent/t2", SHA2)], {}),
        })  # fmt: skip
        found = forge.find_pull_request("o/r", "agent/t1")
        assert found is not None
        self.assertEqual(found.body, "written\nbefore")  # a body edited on the web has Windows line ends
        other = forge.find_pull_request("o/r", "agent/t2")
        assert other is not None
        self.assertIsNone(other.body)  # the host gave no body: nothing is known about it


    def test_skipped_required_check_on_base_branch_is_not_failed(self) -> None:
        base = "/repos/o/r"
        routes = {
            ("GET", f"{base}/branches/main/protection/required_status_checks"): Response(
                200, {"contexts": ["typecheck", "ai-review"]}, {}
            ),
            ("GET", f"{base}/commits/{SHA}/check-runs"): Response(
                200,
                {
                    "check_runs": [
                        {"name": "typecheck", "status": "completed", "conclusion": "success", "id": 1},
                        {"name": "ai-review", "status": "completed", "conclusion": "skipped", "id": 2},
                    ]
                },
                {},
            ),
            ("GET", f"{base}/commits/{SHA}/status"): Response(200, {"statuses": []}, {}),
        }
        forge = self.forge(routes)[0]
        # On a PR head (settle=True), a skipped required check still fails.
        self.assertIs(forge.check_state("o/r", SHA, "main", settle=True), CheckState.FAILED)
        # On the base branch itself (settle=False), PR-only checks complete as skipped on push and do not mark base red.
        self.assertIs(forge.check_state("o/r", SHA, "main", settle=False), CheckState.PASSED)

    def test_pr_only_check_failure_on_base_branch_is_ignored(self) -> None:
        base = "/repos/o/r"
        routes = {
            ("GET", f"{base}/branches/main/protection/required_status_checks"): Response(
                200, {"contexts": ["typecheck", "ai-review"]}, {}
            ),
            ("GET", f"{base}/commits/{SHA}/check-runs"): Response(
                200,
                {
                    "check_runs": [
                        {"name": "typecheck", "status": "completed", "conclusion": "success", "id": 1},
                        {"name": "ai-review", "status": "completed", "conclusion": "failure", "id": 2},
                    ]
                },
                {},
            ),
            ("GET", f"{base}/commits/{SHA}/status"): Response(200, {"statuses": []}, {}),
        }
        forge = self.forge(routes)[0]
        forge.pr_only_checks = {"o/r": ("ai-review",)}
        # On a PR head (settle=True), ai-review failure still fails.
        self.assertIs(forge.check_state("o/r", SHA, "main", settle=True), CheckState.FAILED)
        # On the base branch (settle=False), PR-only ai-review failure from pull_request_target is ignored.
        self.assertIs(forge.check_state("o/r", SHA, "main", settle=False), CheckState.PASSED)

    def test_unstarted_pr_only_checks_are_named_once_every_other_required_check_passed(self) -> None:
        base = "/repos/o/r"
        runs: list[dict[str, object]] = [{"name": "typecheck", "status": "in_progress", "id": 1}]
        routes = {
            ("GET", f"{base}/branches/main/protection/required_status_checks"): Response(
                200, {"contexts": ["typecheck", "ai-review"]}, {}
            ),
            ("GET", f"{base}/commits/{SHA}/check-runs"): Response(200, {"check_runs": runs}, {}),
            ("GET", f"{base}/commits/{SHA}/status"): Response(200, {"statuses": []}, {}),
        }
        forge = self.forge(routes)[0]
        self.assertEqual(tuple(forge.unstarted_pr_checks("o/r", SHA, "main")), ())  # no PR-only checks declared
        forge.pr_only_checks = {"o/r": ("ai-review",)}
        self.assertEqual(tuple(forge.unstarted_pr_checks("o/r", SHA, "main")), ())  # typecheck still runs
        runs[0] = {"name": "typecheck", "status": "completed", "conclusion": "success", "id": 1}
        self.assertEqual(tuple(forge.unstarted_pr_checks("o/r", SHA, "main")), ("ai-review",))
        runs.append({"name": "ai-review", "status": "in_progress", "id": 2})
        self.assertEqual(tuple(forge.unstarted_pr_checks("o/r", SHA, "main")), ())  # started: nothing to ask
        runs[0] = {"name": "typecheck", "status": "completed", "conclusion": "failure", "id": 1}
        runs.pop()
        self.assertEqual(tuple(forge.unstarted_pr_checks("o/r", SHA, "main")), ())  # red: no budget spent
        forge.immediate_pr_checks = {"o/r": True}
        self.assertEqual(tuple(forge.unstarted_pr_checks("o/r", SHA, "main")), ())  # still skips when already red
        runs[0] = {"name": "typecheck", "status": "in_progress", "id": 1}
        self.assertEqual(tuple(forge.unstarted_pr_checks("o/r", SHA, "main")), ("ai-review",))  # parallel while pending


    def test_failed_checks_surfaces_failing_sibling_subjob_from_same_workflow_run(self) -> None:
        base = "/repos/o/r"
        routes = {
            ("GET", f"{base}/branches/main/protection/required_status_checks"):
                Response(200, {"contexts": ["typecheck"]}, {}),
            ("GET", f"{base}/commits/{SHA}/check-runs"): Response(200, {"check_runs": [
                {"id": 21, "name": "typecheck", "status": "completed", "conclusion": "failure",
                 "details_url": "https://github.com/o/r/actions/runs/777/job/21"},
                {"id": 22, "name": "checks", "status": "completed", "conclusion": "failure",
                 "details_url": "https://github.com/o/r/actions/runs/777/job/22"},
                {"id": 23, "name": "build", "status": "completed", "conclusion": "cancelled",
                 "details_url": "https://github.com/o/r/actions/runs/777/job/23"},
                {"id": 24, "name": "unrelated-wf", "status": "completed", "conclusion": "failure",
                 "details_url": "https://github.com/o/r/actions/runs/888/job/24"},
            ]}, {}),
            ("GET", f"{base}/commits/{SHA}/status"): Response(200, {"statuses": []}, {}),
            ("GET", f"{base}/actions/jobs/21/logs"):
                Response(302, None, {"Location": "https://logs.example.invalid/21"}),
            ("GET", f"{base}/actions/jobs/22/logs"):
                Response(302, None, {"Location": "https://logs.example.invalid/22"}),
        }  # fmt: skip
        forge, _ = self.forge(routes)

        def raw(url: str, headers: Mapping[str, str], limit: int) -> tuple[int, Mapping[str, str], bytes]:
            del headers, limit
            if url.endswith("/21"):
                return 200, {}, b"##[error]Process completed with exit code 1.\n"
            if url.endswith("/22"):
                return 200, {}, b"Guard provenance check failed: missing rationale in PR body\n"
            raise AssertionError(url)

        forge.raw = raw
        found = forge.failed_checks("o/r", SHA, "main")
        self.assertEqual([f.name for f in found], ["typecheck"])
        self.assertIn("[checks]\nGuard provenance check failed: missing rationale in PR body", found[0].log_tail)
        self.assertIn("Process completed with exit code 1.", found[0].log_tail)
        self.assertLessEqual(len(found[0].log_tail), 6000)

    def test_a_summing_check_hands_on_the_real_error_of_the_job_it_summed_up(self) -> None:
        # 2026-12-17: a required check that only sums up other jobs had a long log of its own script and environment;
        # the real error sat in the middle of a sibling's log, before the runner's clean-up. A reader that keeps the
        # end of the text must still get the error.
        base = "/repos/o/r"
        routes = {
            ("GET", f"{base}/branches/main/protection/required_status_checks"):
                Response(200, {"contexts": ["typecheck"]}, {}),
            ("GET", f"{base}/commits/{SHA}/check-runs"): Response(200, {"check_runs": [
                {"id": 21, "name": "typecheck", "status": "completed", "conclusion": "failure",
                 "details_url": "https://github.com/o/r/actions/runs/777/job/21"},
                {"id": 22, "name": "quality", "status": "completed", "conclusion": "failure",
                 "details_url": "https://github.com/o/r/actions/runs/777/job/22"},
            ]}, {}),
            ("GET", f"{base}/commits/{SHA}/status"): Response(200, {"statuses": []}, {}),
            ("GET", f"{base}/actions/jobs/21/logs"):
                Response(302, None, {"Location": "https://logs.example.invalid/21"}),
            ("GET", f"{base}/actions/jobs/22/logs"):
                Response(302, None, {"Location": "https://logs.example.invalid/22"}),
        }  # fmt: skip
        forge, _ = self.forge(routes)
        summing = "\n".join(f"  RESULTS line {n}: {{}}" for n in range(400)) + "\nquality did not succeed\n"
        quality = ("\n".join(f"lint ok {n}" for n in range(300))
                   + "\napps/x/src/a.ts:12:5  error  'foo' is never reassigned  prefer-const\n"
                   + "\n".join(f"Post job cleanup {n}" for n in range(300)))  # fmt: skip

        def raw(url: str, headers: Mapping[str, str], limit: int) -> tuple[int, Mapping[str, str], bytes]:
            del headers, limit
            return 200, {}, (summing if url.endswith("/21") else quality).encode()

        forge.raw = raw
        found = forge.failed_checks("o/r", SHA, "main")
        kept = found[0].log_tail[-3000:]  # what a reader keeping only the end still has
        self.assertIn("'foo' is never reassigned", kept)
        self.assertIn("[quality]", kept)
        self.assertLessEqual(len(found[0].log_tail), 6000)

    def test_rerun_failed_checks_reruns_only_completed_failures(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake_get(path: str) -> object:
            calls.append(("GET", path))
            return {
                "workflow_runs": [
                    {"id": 101, "status": "completed", "conclusion": "failure"},
                    {"id": 102, "status": "completed", "conclusion": "success"},
                    {"id": 103, "status": "in_progress", "conclusion": None},
                ]
            }

        def fake_write(method: str, path: str, body: object) -> object:
            calls.append((method, path))
            return {}

        forge = GitHubForge(self.token, lambda repo: self.root / "mirror.git")
        forge._get = fake_get  # type: ignore[method-assign]
        forge._write = fake_write  # type: ignore[method-assign,assignment]
        self.assertEqual(forge.rerun_failed_checks("o/r", "abc123"), 1)
        self.assertEqual(calls, [
            ("GET", "/repos/o/r/actions/runs?head_sha=abc123&per_page=30"),
            ("POST", "/repos/o/r/actions/runs/101/rerun-failed-jobs"),
        ])


if __name__ == "__main__":
    unittest.main()
