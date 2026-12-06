"""GitHub plugin without the network: error mapping, parsing, and where the token goes."""

from __future__ import annotations

import os
import re
import stat
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path

from autopilot.kernel.interfaces import ChangedFile, CheckState, Forge, ForgeRejected, ForgeTemporaryError
from autopilot.plugins.forge_github import GitHubForge, Response

TOKEN = "tok_" + "x" * 30
SHA, SHA2 = "a" * 40, "b" * 40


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
        return GitHubForge(self.token, lambda repo: self.root / "mirror.git", transport=stub, git=git), stub

    def test_is_a_forge(self) -> None:
        self.assertIsInstance(self.forge({})[0], Forge)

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


if __name__ == "__main__":
    unittest.main()
