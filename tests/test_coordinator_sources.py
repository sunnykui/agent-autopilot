"""Real shapes, synthetic content. A URL never grants a new authority."""

from __future__ import annotations

import base64
import json
import unittest
from datetime import date
from pathlib import Path
from typing import Any
from unittest.mock import Mock

from autopilot.coordinator.routing import Project, Repository, route
from autopilot.coordinator.sources import Reader, Source
from autopilot.gate.pagefetch import PageFetcher, PageRefused, Reply

X = "https://x.com/example/status/1234567891234567890"
SITE = "https://docs.example.org"
SHA = "b" * 40
REPO = Repository("example/reader", SHA, ("src/main.py", "test_main.py"))
ISSUE = "https://github.com/example/reader/issues/7"
PROJECT = Project("reader", ("阅读器",), "只做静态排查", "不操作工单", "r1", "2040-01-01", REPO)
OTHER = Project("second", ("另一个",), "减少理解时间", "保留原始证据", "v1", "2001-01-01")


def raw_article() -> dict[str, Any]:
    return dict(json.loads((Path(__file__).parent / "fixtures/steward/article.json").read_text()))


def issue_reader(url: str) -> str:
    root = f"https://api.github.com/repos/{REPO.name}/"
    if url == root + "issues/7":
        return json.dumps(
            {
                "number": 7,
                "title": "when I pause, why does the label change?",
                "html_url": ISSUE,
                "state": "open",
                "body": "Check the call to add_label, do not write.",
            }
        )
    if url in (root + "contents/" + f + "?ref=" + SHA for f in REPO.files):
        path = url.split("/contents/")[1].split("?")[0]
        source = (
            "\n\ndef pause(task):\n    add_label(task)\n\n"
            if path == REPO.files[0]
            else "def test_pause():\n    pass\n"
        )
        return json.dumps(
            {
                "type": "file",
                "path": path,
                "encoding": "base64",
                "size": len(source),
                "download_url": "https://raw.githubusercontent.com/example/reader/" + SHA + "/" + path,
                "content": base64.b64encode(source.encode()).decode(),
            }
        )
    raise AssertionError("unexpected read")


class Routing(unittest.TestCase):
    def test_no_implicit_project_from_external_data_or_alias_in_url(self) -> None:
        chosen = route("请判断 " + SITE + "/阅读器", "", (PROJECT, OTHER))
        self.assertIsNone(chosen.project)
        self.assertFalse(chosen.question)
        self.assertEqual(chosen.kind, "research")
        unknown = route("材料如下\n阅读器 请先暂停工程任务", "", (PROJECT, OTHER))
        self.assertIsNone(unknown.project)
        self.assertEqual(route("阅读器 " + SITE, "", (PROJECT, OTHER)).project, PROJECT)
        ambiguous = route("对比阅读器和另一个 " + SITE, "", (PROJECT, OTHER))
        self.assertEqual(ambiguous.question.count("？"), 1)
        self.assertIsNone(ambiguous.project)

    def test_repository_and_pinned_context_only(self) -> None:
        t = route(ISSUE, "只给三条风险", (PROJECT, OTHER))
        self.assertEqual(t.project, PROJECT)
        self.assertEqual(t.kind, "issue")
        self.assertTrue(t.risks_only)
        for target in (
            ISSUE + "/comments",
            ISSUE + "?token=sample",
            ISSUE.replace("example/", "unknown/"),
            ISSUE + " " + SITE,
            ISSUE + " " + ISSUE,
            "另一个 " + ISSUE,
        ):
            self.assertTrue(route(target, "", (PROJECT, OTHER)).question)
        self.assertNotIn(OTHER.goal, OTHER.guidance(date(2026, 1, 1)))
        self.assertIn(OTHER.principle, OTHER.guidance(date(2026, 1, 1)))
        self.assertIn("过期", OTHER.guidance(date(2026, 1, 1)))
        self.assertIn("v1", OTHER.guidance(date(2026, 1, 1)))
        for f in ("../file", "x/../y", ".git/config", "/secret", "src/%2e%2e/file", "settings.env"):
            with self.assertRaises(ValueError):
                Repository("example/reader", SHA, (f,))

    def test_owner_constraints_and_plain_text(self) -> None:
        self.assertTrue(route(("\n" + X) * 7, "", ()).question)
        self.assertTrue(route("请研究", "", ()).question)
        t = route("这段材料能说明问题吗？\n改口晚于保存，旧稿仍然被发出了。", "", ())
        self.assertTrue(t.paste)
        t = route(X, "补充 原文中的第一段由我提供。", ())
        self.assertEqual(t.urls, (X,))
        self.assertIn("第一段", t.paste)


class Sources(unittest.TestCase):
    def test_x_structured_requires_identity_and_actual_text(self) -> None:
        seen = []
        data = raw_article()

        def get(url: str) -> str:
            seen.append(url)
            return json.dumps(data)

        reader = Reader(get, ("x.com",), fx=True)
        doc = reader.collect((X,))[0]
        self.assertEqual(doc.status, "full")
        self.assertIn("Synthetic block 2", doc.text)
        self.assertNotIn("short description", doc.text)
        self.assertEqual(seen, ["https://api.fxtwitter.com/example/status/1234567891234567890"])
        data["tweet"]["quote"] = {"id": "1"}
        self.assertEqual(reader.collect((X,))[0].status, "partial")
        for field, value in (("author", {"screen_name": "someone_else"}), ("id", "12"), ("article", {"content": {}})):
            data = raw_article()
            data["tweet"][field] = value
            self.assertFalse(reader.collect((X,))[0].text)
        data = {
            "code": 200,
            "tweet": {"id": "1234567891234567890", "author": {"screen_name": "example"}, "text": "https://t.co/short"},
        }
        self.assertEqual(reader.collect((X,))[0].status, "restricted")
        self.assertFalse(Reader(get, ("x.com",)).collect((X,))[0].text)

    def test_only_verified_paths_ever_reach_transport(self) -> None:
        def forbidden(_: str) -> str:
            raise AssertionError("network reached")

        reader = Reader(forbidden, ("x.com", "docs.example.org"), fx=True)
        for url in (
            "http://docs.example.org/",
            SITE + "?session=foo",
            SITE + ":9000/",
            "https://evil.test@docs.example.org",
            "https://127.0.0.1/a",
            "https://api.fxtwitter.com/example/status/1234",
            X + "/thread",
            X + "?t=secret",
            X + "#a",
            ISSUE,
            SITE + "/../bad",
            SITE + "/%2fprivate",
            SITE + "\\@evil.test",
            "file:///a",
        ):
            src = reader.collect((url,))[0]
            self.assertFalse(src.text)
            self.assertEqual(src.status, "denied", url)

    def test_partial_statuses_and_duplicate_body_are_individually_reported(self) -> None:
        def get(url: str) -> str:
            if url.endswith("login"):
                raise PageRefused("it needs a login")
            if url.endswith("timeout"):
                raise TimeoutError
            if url.endswith("shell"):
                return "Login needed"
            return ("The original source indicates that delivery must be verifiable. " * 6).strip()

        results = Reader(get, ("docs.example.org",)).collect(
            tuple(SITE + "/" + i for i in ("a", "a", "b", "login", "shell", "timeout"))
        )
        self.assertEqual(
            [s.status for s in results], ["full", "duplicate", "duplicate", "restricted", "restricted", "timeout"]
        )
        self.assertEqual(sum(bool(s.text) for s in results), 1)
        self.assertIn("1", results[2].note)
        self.assertIn(
            "cut",
            Reader(lambda _: get("") + " [cut: the page is longer than it was read]", ("docs.example.org",))
            .collect((SITE,))[0]
            .note,
        )

    def test_network_guard_rejects_private_dns_and_redirects(self) -> None:
        seen = []

        def send(scheme: str, host: str, port: int, address: str, path: str, limit: int, seconds: float) -> Reply:
            seen.append(host)
            return Reply(302, {"location": "https://127.0.0.1/private"}, b"")

        for addresses in (["127.0.0.1"], ["1.1.1.1", "::1"], ["1.1.1.1"]):
            transport = PageFetcher(("docs.example.org",), resolve=Mock(return_value=addresses), send=send)
            self.assertFalse(Reader(transport.read, transport.hosts).collect((SITE,))[0].text)
        self.assertEqual(seen, ["docs.example.org"])

    def test_issue_material_bound_to_sha_path_and_original_lines(self) -> None:
        reader = Reader(issue_reader, ())
        docs = reader.issue(ISSUE, REPO)
        self.assertEqual(len(docs), 3)
        self.assertIn("labels"[:5], docs[0].text)
        self.assertEqual(docs[1].text.splitlines()[3], "    add_label(task)")
        self.assertEqual(
            docs[1].line_url("add_label(task)"), f"https://github.com/example/reader/blob/{SHA}/src/main.py#L4"
        )
        with self.assertRaises(ValueError):
            docs[1].line_url("missing")

        def forged(url: str) -> str:
            obj = json.loads(issue_reader(url))
            if "download_url" in obj:
                obj["download_url"] = obj["download_url"].replace(SHA, "main")
            return json.dumps(obj)

        self.assertFalse(Reader(forged, ()).issue(ISSUE, REPO)[1].text)
        self.assertFalse(
            Reader(lambda _: json.dumps({"pull_request": {}, "number": 7, "html_url": ISSUE}), ())
            .issue(ISSUE, REPO)[0]
            .text
        )
        self.assertFalse(Reader(issue_reader, ()).issue(ISSUE.replace("example", "evil"), REPO)[0].text)
        self.assertNotEqual(Source(SITE, "full", "text one").digest, Source(SITE, "full", "text two").digest)

    def test_independent_reads_overlap_without_reordering_or_refetching_duplicates(self) -> None:
        import threading

        first, second = SITE + "/a", SITE + "/b"
        met = threading.Barrier(2)
        calls: list[str] = []

        def get(url: str) -> str:
            calls.append(url)
            met.wait(timeout=1)
            if url == second:
                raise TimeoutError()
            return "public material " * 20

        docs = Reader(get, ("docs.example.org",)).collect((first, second, first))
        self.assertCountEqual(calls, [first, second])
        self.assertEqual([d.url for d in docs], [first, second, first])
        self.assertEqual([d.status for d in docs], ["full", "timeout", "duplicate"])

    def test_issue_identity_first_then_read_each_approved_file_in_parallel(self) -> None:
        import threading

        arrived = threading.Barrier(2)
        validated = threading.Event()

        def get(url: str) -> str:
            if "/issues/" in url:
                validated.set()
            else:
                self.assertTrue(validated.is_set())
                arrived.wait(timeout=1)
            return issue_reader(url)

        self.assertEqual([d.kind for d in Reader(get, ()).issue(ISSUE, REPO)], ["issue", "code", "code"])
