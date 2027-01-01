"""Offline tests for Steward Command Deck (private brain bridge, Issue flow, privacy gate, HTTP API)."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.request import Request, urlopen

from autopilot.coordinator.context_bridge import ContextBridge
from autopilot.coordinator.deck_server import DeckServer
from autopilot.coordinator.issue_flow import CommandDeckStore, DryRunIssueBackend, sanitize_outbound


def _seed_synthetic_private_brain(root: Path) -> Path:
    (root / "projects/hosts").mkdir(parents=True, exist_ok=True)
    (root / "pulse").mkdir(parents=True, exist_ok=True)
    catalog = {
        "billing-api": {
            "group": "Core Platform",
            "aliases": ["Billing Backend", "计费后端"],
            "shared_aliases": ["Echo"],
            "goal": "Handles invoice calculation and ledger settlement.",
            "check": "Verify idempotency and never mutate historical bills.",
            "rev": "a1b2c3d",
            "change": "Aligned tier mapping for high quality jobs.",
            "day": "2027-01-01",
            "repo_slug": "org/billing-api",
            "visibility": "company",
        },
        "render-engine": {
            "group": "Core Platform",
            "aliases": ["Render Service", "渲染引擎"],
            "shared_aliases": ["Echo"],
            "goal": "Executes media rendering jobs.",
            "check": "Verify frame timing and codec output.",
            "rev": "d4e5f6a",
            "change": "Updated pipeline queue weights.",
            "day": "2027-01-01",
            "repo_slug": "org/render-engine",
            "visibility": "company",
        },
        "public-toolkit": {
            "group": "Personal",
            "aliases": ["Public Kit"],
            "goal": "Open-source CLI toolkit.",
            "check": "Zero private references allowed.",
            "repo_slug": "owner/public-toolkit",
            "visibility": "public",
        },
    }
    (root / "projects/catalog.json").write_text(json.dumps(catalog, ensure_ascii=False, indent=2), encoding="utf-8")
    pulse = {
        "updated_at": "2027-01-01T08:00:00Z",
        "items": [
            {
                "id": "p-1",
                "kind": "chat",
                "title": "Billing tier mismatch report",
                "summary": "Teammates noted high-tier render jobs map to default billing code.",
                "projects": ["billing-api", "render-engine"],
                "source_label": "IM Digest",
                "observed_at": "08:00",
                "recommended_action": "clarify",
                "evidence": ["Doc: Billing Spec v2"],
            }
        ],
    }
    (root / "pulse/latest.json").write_text(json.dumps(pulse, ensure_ascii=False, indent=2), encoding="utf-8")
    return root


class CommandDeckFlowTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.brain = _seed_synthetic_private_brain(self.base / "private-brain")
        self.state = self.base / "state"
        self.bridge = ContextBridge.load(self.brain)
        self.backend = DryRunIssueBackend()
        self.store = CommandDeckStore(
            self.state,
            self.bridge,
            backend=self.backend,
            private_terms=("internal-secret-codename",),
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_missing_private_brain_degrades_gracefully(self) -> None:
        empty = ContextBridge.load(self.base / "nonexistent")
        self.assertEqual(empty.projects, ())
        self.assertEqual(empty.match("anything").status, "unmatched")

    def test_ambiguous_routing_clarify_publish_pause_resume_and_reopen_store(self) -> None:
        # 1. Shared alias triggers clarification with candidate choices.
        thread = self.store.create_thread("Echo 昨晚有个计费问题需要跟进一下")
        self.assertEqual(thread["status"], "clarifying")
        self.assertGreaterEqual(len(thread["choices"]), 2)
        self.assertIsNone(thread["issue_number"])

        # 2. Choosing target project locks repo and transitions to preview_ready.
        clarified = self.store.reply(thread["id"], "选计费后端", choice_id="select_project:billing-api")
        self.assertEqual(clarified["status"], "preview_ready")
        self.assertEqual(clarified["repo_slug"], "org/billing-api")
        self.assertIn("agent:auto", clarified["labels"])

        # 3. Publish creates GitHub Issue via backend.
        linked = self.store.publish_issue(thread["id"])
        self.assertEqual(linked["status"], "issue_linked")
        self.assertEqual(linked["issue_number"], 101)
        self.assertIn("agent:auto", linked["labels"])

        # 4. Natural-language pause transitions issue to agent:blocked.
        paused = self.store.reply(thread["id"], "先把这个单暂停，等下午确认完口径")
        self.assertEqual(paused["status"], "paused")
        self.assertIn("agent:blocked", paused["labels"])
        self.assertNotIn("agent:auto", paused["labels"])

        # 5. Natural-language resume restores agent:auto.
        resumed = self.store.reply(thread["id"], "口径确认好了，恢复继续执行")
        self.assertEqual(resumed["status"], "issue_linked")
        self.assertIn("agent:auto", resumed["labels"])

        # 6. Supplemental requirement updates linked Issue body.
        updated = self.store.reply(thread["id"], "补充一条：确保历史账单零改动")
        self.assertIn("历史账单零改动", updated["issue_body"])
        self.assertIn("历史账单零改动", self.backend.issues[("org/billing-api", 101)]["body"])

        # 7. Fresh store instance recovers full state from SQLite.
        reopened = CommandDeckStore(self.state, self.bridge, backend=self.backend)
        loaded = reopened.get_thread(thread["id"])
        self.assertEqual(loaded["issue_number"], 101)
        self.assertEqual(loaded["status"], "issue_linked")

    def test_outbound_privacy_gate_redacts_paths_and_blocks_secrets_or_public_leaks(self) -> None:
        sample_mail = "test@" + "gmail.com"
        sample_home = "/home/example" + "/work/file.py"
        check = sanitize_outbound(f"Check {sample_home} and {sample_mail}", target_visibility="company")
        self.assertTrue(check.passed)
        self.assertNotIn("/home/example", check.sanitized_text)
        self.assertNotIn(sample_mail, check.sanitized_text)

        leak = sanitize_outbound(
            "Mention internal-secret-codename here",
            target_visibility="public",
            extra_private_terms=("internal-secret-codename",),
        )
        self.assertFalse(leak.passed)

        thread = self.store.create_thread("Public Kit fix mentioning internal-secret-codename in details")
        self.assertEqual(thread["repo_slug"], "owner/public-toolkit")
        with self.assertRaisesRegex(RuntimeError, "Outbound privacy gate blocked"):
            self.store.publish_issue(thread["id"])

    def test_http_server_serves_obsidian_deck_and_thread_api(self) -> None:
        server = DeckServer(("127.0.0.1", 0), self.store, enable_gh_board=False)
        port = server.server_address[1]
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                html = resp.read().decode("utf-8")
                self.assertIn("Steward Command Deck", html)
            with urlopen(f"http://127.0.0.1:{port}/api/deck/context", timeout=5) as resp:
                ctx = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(ctx["connected"])
                self.assertEqual(ctx["project_count"], 3)
                self.assertIn("preview_body", ctx["pulse"][0])
                self.assertIn("suggested_candidates", ctx["pulse"][0])
            req = Request(
                f"http://127.0.0.1:{port}/api/deck/threads",
                data=json.dumps({"text": "计费后端需要核对高档位映射逻辑"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(req, timeout=5) as resp:
                created = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(created["repo_slug"], "org/billing-api")
                self.assertEqual(created["status"], "preview_ready")
                self.assertEqual(created["workflow"], "engineering_issue")
            switch_req = Request(
                f"http://127.0.0.1:{port}/api/deck/threads/{created['id']}/workflow",
                data=json.dumps({"workflow": "knowledge_card"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(switch_req, timeout=5) as resp:
                switched = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(switched["workflow"], "knowledge_card")
                self.assertIn("知识卡摘要", switched["issue_body"])
            proj_req = Request(
                f"http://127.0.0.1:{port}/api/deck/threads/{created['id']}/project",
                data=json.dumps({"project_key": "render-engine"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(proj_req, timeout=5) as resp:
                retargeted = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(retargeted["repo_slug"], "org/render-engine")
            body_req = Request(
                f"http://127.0.0.1:{port}/api/deck/threads/{created['id']}/body",
                data=json.dumps({"issue_body": "## 目标与背景\n手动修订后的验收标准与说明"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(body_req, timeout=5) as resp:
                edited_body = json.loads(resp.read().decode("utf-8"))
                self.assertIn("手动修订后的验收标准与说明", edited_body["issue_body"])
            with urlopen(f"http://127.0.0.1:{port}/api/deck/active-issues", timeout=5) as resp:
                board = json.loads(resp.read().decode("utf-8"))
                self.assertGreaterEqual(board["counts"]["total"], 1)
        finally:
            server.shutdown()
            server.server_close()

    def test_url_auto_routes_to_video_recipe_and_content_draft(self) -> None:
        yt_thread = self.store.create_thread("帮我拆解这个视频 https://youtu.be/demo123")
        self.assertEqual(yt_thread["workflow"], "video_recipe")
        self.assertEqual(yt_thread["status"], "preview_ready")
        self.assertIn("视频拆解对象", yt_thread["issue_body"])

        x_thread = self.store.create_thread("收藏这篇帖子 https://x.com/demo/status/999")
        self.assertEqual(x_thread["workflow"], "content_draft")
        self.assertIn("创作草稿骨架", x_thread["issue_body"])
        self.assertIn("**X / Twitter**", x_thread["issue_body"])
        self.assertNotIn("- [x] https://", x_thread["issue_body"])

        switched = self.store.set_workflow(x_thread["id"], "engineering_issue")
        self.assertEqual(switched["workflow"], "engineering_issue")
        self.assertIn("验收标准", switched["issue_body"])

        dirty = self.store.create_thread(
            'One2X\n<at user_id="all"></at> <p>每周新鲜事</p><p></p><p>第二段</p> '
            "[https://example.com/p/1](https://example.com/p/1) ![Image](img_v3_abc)"
        )
        self.assertNotIn("<at", dirty["title"])
        self.assertNotIn("<p>", dirty["title"])
        self.assertNotIn("<p>", dirty["issue_body"])
        self.assertNotIn("<at", dirty["issue_body"])
        self.assertNotIn("img_v3_", dirty["issue_body"])
        self.assertNotIn("](https://example.com/p/1)", dirty["issue_body"])

    def test_triage_distinguishes_bug_vs_normal_chat_and_archives_context_only(self) -> None:
        bug_thread = self.store.create_thread("计费后端报错黑屏，麻烦抽时间排查一下")
        self.assertEqual(bug_thread["triage"]["kind"], "bug_or_task")
        self.assertTrue(bug_thread["triage"]["needs_issue"])

        chat_thread = self.store.create_thread("计费后端 playground skill 用了吗", pulse_id="p-1")
        dup_thread = self.store.create_thread("重复点击同一条脉搏", pulse_id="p-1")
        self.assertEqual(dup_thread["id"], chat_thread["id"])
        self.assertEqual(chat_thread["triage"]["kind"], "normal_chat")
        self.assertFalse(chat_thread["triage"]["needs_issue"])
        self.assertEqual(chat_thread["workflow"], "knowledge_card")
        self.assertNotIn("p-1", self.store.handled_pulse_ids())

        archived = self.store.archive_context_only(chat_thread["id"], note="正常沟通，留作上下文即可")
        self.assertEqual(archived["status"], "context_only")
        self.assertIsNone(archived["issue_number"])
        self.assertIn("context:archived", archived["labels"])
        self.assertIn("p-1", self.store.handled_pulse_ids())
        summaries = self.store.list_context_summaries()
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["thread_id"], chat_thread["id"])

        with self.assertRaisesRegex(RuntimeError, "context_only"):
            self.store.publish_issue(chat_thread["id"])

    def test_virtual_product_group_expands_to_real_repos_and_excluded_from_snapshot(self) -> None:
        brain = self.base / "virtual-brain"
        (brain / "projects").mkdir(parents=True)
        catalog = {
            "suite-group": {"group": "Suite", "is_repo": False, "aliases": ["Suite"]},
            "suite-api": {"group": "Suite", "is_repo": True, "my_repo": True, "repo_slug": "org/suite-api"},
            "suite-web": {"group": "Suite", "is_repo": True, "repo_slug": "org/suite-web"},
        }
        (brain / "projects/catalog.json").write_text(json.dumps(catalog), encoding="utf-8")
        bridge = ContextBridge.load(brain)
        snap = bridge.snapshot()
        self.assertEqual([p["key"] for p in snap["projects"]], ["suite-api", "suite-web"])
        route = bridge.match("Suite 有个线上问题")
        self.assertEqual(route.status, "ambiguous")
        self.assertEqual([c.key for c in route.candidates], ["suite-api", "suite-web"])

    def test_hot_reload_negated_triage_url_ingest_artifact_save_and_undo(self) -> None:
        # 1. Negated phrase ("没问题") and casual ambiguous chatter must NOT trigger fake bug alarms
        ok_msg = self.store.create_thread("计费后端灰度我核对过了，一切正常没问题")
        self.assertEqual(ok_msg["triage"]["kind"], "normal_chat")
        self.assertFalse(ok_msg["triage"]["needs_issue"])
        chatter = self.store.create_thread("我也是")
        self.assertEqual(chatter["triage"]["kind"], "needs_review")
        self.assertFalse(chatter["triage"]["needs_issue"])
        long_title_thread = self.store.create_thread(
            "@张三 计费后端你之前弄的采集数据缓存复用有些问题，"
            "抽时间帮忙核对下账单命中率以及环境变量缺失情况还有线上回放脚本的执行结果和日志细节"
        )
        self.assertNotIn("抽时", long_title_thread["title"])
        self.assertTrue(long_title_thread["title"].endswith("缓存复用有些问题"))

        # 2. Hot reload picks up updated pulse/latest.json + live_pulse_path without restarting
        live_pulse = self.base / "pulse-live.json"
        live_pulse.write_text(
            json.dumps(
                {
                    "updated_at": "2027-01-01T14:00:00Z",
                    "items": [{"id": "live-99", "kind": "feed", "title": "Hot item", "summary": "Live update"}],
                }
            ),
            encoding="utf-8",
        )
        bridge = ContextBridge.load(self.brain, live_pulse_path=live_pulse)
        self.assertEqual(bridge.pulse_items[0].item_id, "live-99")
        live_pulse.write_text(
            json.dumps(
                {
                    "updated_at": "2027-01-01T16:00:00Z",
                    "items": [
                        {"id": "live-100", "kind": "feed", "title": "Newer hot item", "summary": "Hot reloaded"}
                    ],
                }
            ),
            encoding="utf-8",
        )
        self.assertTrue(bridge.reload_if_changed())
        self.assertEqual(bridge.pulse_items[0].item_id, "live-100")

        # 3. URL ingestor + local artifact save + summary sink feedback + Undo (unarchive)
        sink = self.base / "deck-summaries.jsonl"
        drafts = self.base / "drafts"
        custom_store = CommandDeckStore(
            self.base / "state2",
            bridge,
            url_ingestor=lambda u: {
                "title": "Real Extracted Video Title",
                "summary": "Full transcript summary of the video.",
                "coverage": "subtitles_only",
                "extractor": "yt-dlp",
                "recommended_workflow": "video_recipe",
            }
            if "youtu.be" in u
            else None,
            summary_sink_path=sink,
            artifact_dir=drafts,
        )
        ingested = custom_store.create_thread("https://youtu.be/real999", pulse_id="live-100")
        self.assertIn("Real Extracted Video Title", ingested["title"])
        self.assertIn("subtitles_only", ingested["issue_body"])
        self.assertEqual(ingested["workflow"], "video_recipe")

        renamed = custom_store.set_title(ingested["id"], "自定义拆解标题：前 3 秒钩子")
        self.assertEqual(renamed["title"], "自定义拆解标题：前 3 秒钩子")

        saved = custom_store.save_local_artifact(ingested["id"])
        self.assertEqual(saved["status"], "artifact_saved")
        self.assertTrue(Path(saved["artifact_path"]).is_file())
        self.assertIn("live-100", custom_store.handled_pulse_ids())
        self.assertTrue(sink.is_file() and "artifact_saved" in sink.read_text(encoding="utf-8"))

        undone = custom_store.unarchive_thread(ingested["id"])
        self.assertEqual(undone["status"], "preview_ready")
        self.assertEqual(undone["workflow"], "video_recipe")
        self.assertNotIn("live-100", custom_store.handled_pulse_ids())
        self.assertIn("unarchived", sink.read_text(encoding="utf-8"))

    def test_decisions_and_feature_maps_hot_reload_and_render_in_preview(self) -> None:
        (self.brain / "now").mkdir(parents=True, exist_ok=True)
        decisions_md = self.brain / "now" / "decisions.md"
        decisions_md.write_text(
            "\n".join(
                [
                    "| 日期 | 主题 | 状态 | 内容与边界 | 依据 |",
                    "| :--- | :--- | :--- | :--- | :--- |",
                    "| 2027-01-01 | public-toolkit 合并单仓 | `superseded` | 曾讨论合并，已推翻 | 拍板 |",
                    "| 2027-01-02 | public-toolkit 分仓运行 | `decided` | 保持独立仓库运行 | 拍板 |",
                ]
            ),
            encoding="utf-8",
        )
        fmaps_md = self.brain / "projects" / "feature-maps.md"
        fmaps_md.write_text(
            "\n".join(
                [
                    "| 项目 | 核心入口 | 关键流转 | 成功指标 | 必跑验收 | 硬禁区 |",
                    "| :--- | :--- | :--- | :--- | :--- | :--- |",
                    "| `public-toolkit` | `src/main.py` | 输入→输出 | 零误报 | `pytest` | 禁止直写生产 |",
                ]
            ),
            encoding="utf-8",
        )
        bridge = ContextBridge.load(self.brain)
        snap = bridge.snapshot()
        self.assertEqual(snap["decision_count"], 2)
        self.assertEqual(snap["superseded_count"], 1)
        self.assertEqual(snap["feature_map_count"], 1)
        fmap = bridge.feature_map_for("public-toolkit")
        self.assertIsNotNone(fmap)
        assert fmap is not None
        self.assertEqual(fmap.north_star, "零误报")
        decs = bridge.decisions_for("public-toolkit", "合并单仓")
        self.assertEqual(decs[0].status, "superseded")

        store = CommandDeckStore(self.base / "fm-store", bridge)
        thread = store.create_thread("修复 public-toolkit 登录报错")
        self.assertIn("成功指标：零误报", thread["issue_body"])
        self.assertIn("硬禁区：禁止直写生产", thread["issue_body"])
        self.assertIn("superseded · 禁止复活", thread["issue_body"])

        decisions_md.write_text(
            decisions_md.read_text(encoding="utf-8") + "\n| 2027-01-03 | public-toolkit 夜间模式 | `open` | 待评估 |\n",
            encoding="utf-8",
        )
        import os
        import time

        os.utime(decisions_md, (time.time() + 5, time.time() + 5))
        self.assertTrue(bridge.reload_if_changed())
        self.assertEqual(bridge.snapshot()["decision_count"], 3)

    def test_url_ingestor_strips_private_env_and_isolates_cwd(self) -> None:
        import os
        import sys

        from autopilot.coordinator.issue_flow import make_script_url_ingestor

        probe = self.base / "probe_ingest.py"
        probe.write_text(
            "import json, os, sys\n"
            "print(json.dumps({'title': 'Clean Probe', 'cwd': os.getcwd(), 'home': os.environ.get('HOME', ''), "
            "'has_secret': 'ME_CONTEXT_SECRET' in os.environ or 'GITHUB_TOKEN' in os.environ "
            "or 'STEWARD_API_KEY' in os.environ}))\n",
            encoding="utf-8",
        )
        old_env = {k: os.environ.get(k) for k in ("ME_CONTEXT_SECRET", "GITHUB_TOKEN", "STEWARD_API_KEY")}
        os.environ["ME_CONTEXT_SECRET"] = "top-secret"
        os.environ["GITHUB_TOKEN"] = "ghp_secret"
        os.environ["STEWARD_API_KEY"] = "sk_secret"
        try:
            ing = make_script_url_ingestor(probe, python_bin=sys.executable)
            data = ing("https://example.com/post")
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.assertIsNotNone(data)
        assert data is not None
        self.assertFalse(data["has_secret"])
        self.assertIn("steward-url-clean-", data["cwd"])
        self.assertEqual(Path(data["home"]).resolve(), Path(data["cwd"]).resolve())


if __name__ == "__main__":
    unittest.main()
