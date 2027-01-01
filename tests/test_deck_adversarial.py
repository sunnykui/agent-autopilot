"""Adversarial regression suite for Steward Command Deck lifecycle, multimodal uploads, and security."""

from __future__ import annotations

import base64
import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from autopilot.coordinator.attachments import AttachmentStore
from autopilot.coordinator.context_bridge import ContextBridge
from autopilot.coordinator.deck_server import DeckServer
from autopilot.coordinator.issue_flow import CommandDeckStore, DryRunIssueBackend


def _seed_brain(root: Path) -> Path:
    (root / "projects").mkdir(parents=True, exist_ok=True)
    (root / "pulse").mkdir(parents=True, exist_ok=True)
    catalog = {
        "api-svc": {
            "group": "Core",
            "aliases": ["API Service", "接口服务"],
            "repo_slug": "org/api-svc",
            "visibility": "company",
            "my_repo": True,
        },
        "oss-cli": {
            "group": "Personal",
            "aliases": ["OSS CLI"],
            "repo_slug": "owner/oss-cli",
            "visibility": "public",
            "my_repo": True,
        },
    }
    (root / "projects/catalog.json").write_text(json.dumps(catalog), encoding="utf-8")
    (root / "pulse/latest.json").write_text(json.dumps({"updated_at": "2027-01-02T01:20:00Z", "items": []}), "utf-8")
    return root


class DeckAdversarialTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name).resolve()
        self.brain = _seed_brain(self.base / "brain")
        self.bridge = ContextBridge.load(self.brain)
        self.backend = DryRunIssueBackend()
        self.att_store = AttachmentStore(self.base / "uploads")
        self.store = CommandDeckStore(
            self.base / "state",
            self.bridge,
            backend=self.backend,
            private_terms=("top-secret-project-x",),
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_concurrent_duplicate_pulse_id_is_idempotent(self) -> None:
        def _submit(_: int) -> str:
            t = self.store.create_thread("接口服务 报错 500", pulse_id="pulse-race-1")
            return str(t["id"])

        with ThreadPoolExecutor(max_workers=6) as pool:
            ids = list(pool.map(_submit, range(6)))
        self.assertEqual(len(set(ids)), 1)

    def test_multimodal_attachments_upload_format_secret_redaction_and_traversal_block(self) -> None:
        fake_sk = "sk-" + "abcdefghijklmnopqrstuvwxyz123456"
        log_att = self.att_store.save_bytes(
            "../../evil_error.log",
            f"ERROR 500 token={fake_sk} traceback line 42".encode(),
            analyze=False,
        )
        self.assertEqual(log_att["kind"], "text")
        self.assertNotIn("..", log_att["filename"])
        self.assertNotIn(fake_sk, log_att["summary"])
        self.assertIn("[REDACTED]", log_att["summary"])

        # Path traversal attempt must fail closed
        with self.assertRaises(ValueError):
            self.att_store.resolve_path("../../etc/passwd")

        # Image & video attachments formatted cleanly into Issue body
        png_bytes = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
        )
        img_att = self.att_store.save_bytes("screen.png", png_bytes, analyze=False)
        mp4_att = self.att_store.save_bytes("repro.mp4", b"\x00\x00\x00\x18ftypmp42", analyze=False)

        thread = self.store.create_thread("接口服务 提单截图反馈", attachments=[log_att, img_att])
        self.assertIn("## 附件与复现证据", thread["issue_body"])
        self.assertIn("evil_error.log", thread["issue_body"])
        self.assertIn("screen.png", thread["issue_body"])
        self.assertNotIn(fake_sk, thread["issue_body"])

        # Supplementing an additional video attachment re-renders section without duplicating header
        updated = self.store.add_attachments(thread["id"], [mp4_att])
        self.assertEqual(updated["issue_body"].count("## 附件与复现证据"), 1)
        self.assertIn("repro.mp4", updated["issue_body"])

        # Public repo secret/private term must still block publish even after attachment update
        pub_t = self.store.create_thread("OSS CLI bug mentioning top-secret-project-x", attachments=[img_att])
        with self.assertRaisesRegex(RuntimeError, "Outbound privacy gate blocked"):
            self.store.publish_issue(pub_t["id"])

    def test_http_adversarial_upload_lifecycle_and_error_guards(self) -> None:
        server = DeckServer(
            ("127.0.0.1", 0),
            self.store,
            attachment_store=self.att_store,
            enable_gh_board=False,
        )
        port = server.server_address[1]
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            # 1. Raw binary attachment upload via X-Filename
            req = Request(
                f"http://127.0.0.1:{port}/api/deck/attachments",
                data=b"ERROR line 9: NullPointer",
                headers={"X-Filename": "crash.log", "Content-Type": "text/plain"},
                method="POST",
            )
            with urlopen(req, timeout=5) as resp:
                att = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(att["filename"], "crash.log")

            # 2. Traversal GET returns 404
            with self.assertRaises(HTTPError) as ctx_err:
                urlopen(f"http://127.0.0.1:{port}/api/deck/attachments/..%2Fsecret.txt", timeout=5)
            self.assertEqual(ctx_err.exception.code, 404)

            # 3. Create thread with attachment -> publish -> pause -> resume -> close
            req_t = Request(
                f"http://127.0.0.1:{port}/api/deck/threads",
                data=json.dumps({"text": "接口服务 线上崩溃复现", "attachments": [att]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(req_t, timeout=5) as resp:
                t = json.loads(resp.read().decode("utf-8"))
                self.assertIn("crash.log", t["issue_body"])
            pub_req = Request(
                f"http://127.0.0.1:{port}/api/deck/threads/{t['id']}/publish",
                data=b"{}",
                method="POST",
            )
            pub = json.loads(urlopen(pub_req, timeout=5).read())
            self.assertEqual(pub["status"], "issue_linked")

            # Cannot re-target repo or archive as context_only after publishing
            with self.assertRaises(HTTPError) as e_arch:
                urlopen(
                    Request(f"http://127.0.0.1:{port}/api/deck/threads/{t['id']}/archive", data=b"{}", method="POST"),
                    timeout=5,
                )
            self.assertEqual(e_arch.exception.code, 400)

            for action, expect_status in [("paused", "paused"), ("active", "issue_linked"), ("closed", "closed")]:
                st_res = json.loads(
                    urlopen(
                        Request(
                            f"http://127.0.0.1:{port}/api/deck/threads/{t['id']}/state",
                            data=json.dumps({"action": action}).encode("utf-8"),
                            headers={"Content-Type": "application/json"},
                            method="POST",
                        ),
                        timeout=5,
                    ).read()
                )
                self.assertEqual(st_res["status"], expect_status)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
