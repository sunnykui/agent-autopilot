"""Offline unit tests for Content Studio file-backed workbench and HTTP endpoints."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

from autopilot.coordinator.content_studio import ContentStudioStore
from autopilot.coordinator.context_bridge import ContextBridge
from autopilot.coordinator.deck_server import DeckServer
from autopilot.coordinator.issue_flow import CommandDeckStore


class ContentStudioTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name).resolve()
        self.drafts = self.base / "content-studio/drafts"
        self.studio = ContentStudioStore(self.drafts)
        self.store = CommandDeckStore(self.base / "state", ContextBridge(), artifact_dir=self.drafts)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_create_list_update_revise_and_traversal_defense(self) -> None:
        card = self.studio.create_card_from_source(
            title="公众号测试文章：个人 Agent 三层架构",
            source_url="https://mp.weixin.qq.com/s/demo123",
            raw_content="核心观点：先保证可验证与可回滚，再谈多 Agent 并发。",
            coverage="full_text",
            use_llm=False,
        )
        self.assertEqual(card["platform"], "wechat")
        self.assertEqual(card["channel"], "wechat")
        self.assertEqual(card["status"], "draft")
        self.assertIn("## 核心观点提炼", card["body"])
        self.assertEqual(len(self.studio.list_cards()), 1)

        updated = self.studio.update_meta_or_body(card["filename"], channel="x", status="ready")
        self.assertEqual(updated["channel"], "x")
        self.assertEqual(updated["status"], "ready")

        # Invalid/traversal filenames are rejected cleanly
        with self.assertRaises(ValueError):
            self.studio.get_card("../../etc/passwd")

        # HTTP API round-trip
        server = DeckServer(
            ("127.0.0.1", 0),
            self.store,
            studio_store=self.studio,
            enable_gh_board=False,
        )
        port = server.server_address[1]
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            listing = json.loads(urlopen(f"http://127.0.0.1:{port}/api/deck/studio", timeout=5).read())
            self.assertEqual(len(listing["cards"]), 1)

            req_up = Request(
                f"http://127.0.0.1:{port}/api/deck/studio/{quote(card['filename'])}/update",
                data=json.dumps({"status": "published"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            pub = json.loads(urlopen(req_up, timeout=5).read())
            self.assertEqual(pub["status"], "published")

            with self.assertRaises(HTTPError) as err_404:
                urlopen(f"http://127.0.0.1:{port}/api/deck/studio/..%2Fsecret.md", timeout=5)
            self.assertEqual(err_404.exception.code, 404)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
