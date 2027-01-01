"""Local HTTP server for the Obsidian Editorial Command Deck (Option A UI)."""

from __future__ import annotations

import argparse
import base64
import json
import mimetypes
import subprocess
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from autopilot.coordinator.attachments import MAX_UPLOAD_BYTES, AttachmentStore
from autopilot.coordinator.content_studio import ContentStudioStore
from autopilot.coordinator.context_bridge import ContextBridge
from autopilot.coordinator.issue_flow import (
    CommandDeckStore,
    DryRunIssueBackend,
    GhCliIssueBackend,
    make_script_url_ingestor,
)

_HTML_PATH = Path(__file__).with_name("deck.html")


def _classify_gh_issue_status(labels: list[str], state: str) -> tuple[str, str]:
    lower = {lbl.casefold() for lbl in labels}
    if state.upper() == "CLOSED":
        return "closed", "已关闭"
    if "agent:blocked" in lower or "needs-decision" in lower or "needs-clarification" in lower:
        return "blocked", "阻塞待确认"
    if "agent:in-progress" in lower or "agent:running" in lower or "in-progress" in lower:
        return "running", "Agent 执行中"
    if "agent:auto" in lower:
        return "queued", "自动队列中"
    return "open", "进行中"


def fetch_github_active_issues(
    *,
    gh_bin: str = "gh",
    watched_repos: tuple[str, ...] = (),
    limit: int = 25,
    timeout: int = 12,
) -> tuple[list[dict[str, Any]], str]:
    """Read-only fetch of open GitHub issues assigned/authored by @me plus agent issues in watched repos."""
    queries: list[list[str]] = [
        ["--assignee", "@me"],
        ["--author", "@me"],
    ]
    if watched_repos:
        repo_flags: list[str] = []
        for slug in watched_repos[:12]:
            if "/" in slug:
                repo_flags.extend(["--repo", slug])
        if repo_flags:
            queries.append([*repo_flags, "--label", "agent:auto"])
            queries.append([*repo_flags, "--label", "agent:blocked"])

    seen: set[tuple[str, int]] = set()
    items: list[dict[str, Any]] = []
    first_warn = ""
    for extra in queries:
        cmd = [
            gh_bin,
            "search",
            "issues",
            *extra,
            "--state",
            "open",
            "--limit",
            str(limit),
            "--json",
            "repository,number,title,state,labels,url,updatedAt",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as err:
            return items, f"gh 不可用：{err}"
        if proc.returncode != 0:
            if not first_warn:
                first_warn = f"gh 查询失败：{proc.stderr.strip()[:120]}"
            continue
        try:
            rows = json.loads(proc.stdout or "[]")
        except ValueError:
            continue
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict):
                continue
            repo_obj = row.get("repository") or {}
            repo = str(repo_obj.get("nameWithOwner") or repo_obj.get("name") or "")
            num = int(row.get("number") or 0)
            if not repo or not num or (repo, num) in seen:
                continue
            seen.add((repo, num))
            labels = [str(x.get("name", "")) for x in row.get("labels", []) if isinstance(x, dict) and x.get("name")]
            st_code, st_label = _classify_gh_issue_status(labels, str(row.get("state", "OPEN")))
            items.append(
                {
                    "source": "github",
                    "repo": repo,
                    "number": num,
                    "title": str(row.get("title") or ""),
                    "status_code": st_code,
                    "status_label": st_label,
                    "labels": labels,
                    "url": str(row.get("url") or ""),
                    "updated_at": str(row.get("updatedAt") or ""),
                    "thread_id": "",
                }
            )
    return items, ("" if items else first_warn)


class DeckServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        store: CommandDeckStore,
        *,
        attachment_store: AttachmentStore | None = None,
        studio_store: ContentStudioStore | None = None,
        enable_gh_board: bool = True,
        live_gh: bool = False,
    ) -> None:
        self.store = store
        self.attachment_store = attachment_store or AttachmentStore(store.state_dir / "uploads")
        self.studio_store = studio_store or ContentStudioStore(store.artifact_dir)
        self.enable_gh_board = enable_gh_board
        self.live_gh = live_gh
        self._gh_cache_ts: float = 0.0
        self._gh_cache_items: list[dict[str, Any]] = []
        self._gh_cache_warn: str = ""
        super().__init__(server_address, _DeckHandler)

    def active_issues_snapshot(self, *, force_refresh: bool = False) -> dict[str, Any]:
        local_items: list[dict[str, Any]] = []
        local_keys: set[tuple[str, int]] = set()
        for t in self.store.list_threads():
            if t["status"] in {"issue_linked", "paused", "preview_ready"}:
                st_map = {
                    "issue_linked": ("running", "已建单执行中"),
                    "paused": ("blocked", "已挂起暂停"),
                    "preview_ready": ("draft", "待确认建单"),
                }
                st_code, st_label = st_map.get(str(t["status"]), ("open", str(t["status"])))
                num = int(t["issue_number"]) if t["issue_number"] else 0
                if num:
                    local_keys.add((str(t["repo_slug"]), num))
                local_items.append(
                    {
                        "source": "deck",
                        "repo": str(t["repo_slug"]),
                        "number": num,
                        "title": str(t["title"]),
                        "status_code": st_code,
                        "status_label": st_label,
                        "labels": list(t["labels"]),
                        "url": str(t["issue_url"]),
                        "updated_at": str(t["updated_at"]),
                        "thread_id": str(t["id"]),
                    }
                )
        gh_items: list[dict[str, Any]] = []
        warning = ""
        if self.enable_gh_board:
            now = time.time()
            if force_refresh or (now - self._gh_cache_ts) > 60:
                watched = tuple(
                    p.repo_slug for p in self.store.context.projects if p.is_repo and p.my_repo and "/" in p.repo_slug
                )
                self._gh_cache_items, self._gh_cache_warn = fetch_github_active_issues(watched_repos=watched)
                self._gh_cache_ts = now
            gh_items = [
                it for it in self._gh_cache_items if (str(it["repo"]), int(it["number"])) not in local_keys
            ]
            warning = self._gh_cache_warn
        combined = [*local_items, *gh_items]
        order = {"running": 0, "blocked": 1, "queued": 2, "draft": 3, "open": 4, "closed": 5}
        combined.sort(key=lambda x: (order.get(str(x["status_code"]), 9), str(x["repo"]), -int(x["number"])))
        counts = {
            "total": len(combined),
            "running": sum(1 for x in combined if x["status_code"] in {"running", "queued"}),
            "blocked": sum(1 for x in combined if x["status_code"] == "blocked"),
            "open": sum(1 for x in combined if x["status_code"] in {"open", "draft"}),
        }
        return {"counts": counts, "warning": warning, "items": combined}


class _DeckHandler(BaseHTTPRequestHandler):
    server: DeckServer

    def log_message(self, format: str, *args: object) -> None:
        del format, args

    def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self, *, max_bytes: int = 262_144) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > max_bytes:
            raise ValueError("invalid request body size")
        raw = self.rfile.read(length) if length else b"{}"
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if path in {"/", "/index.html"}:
            html = _HTML_PATH.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(html)
            return
        if path == "/api/deck/context":
            self.server.store.context.reload_if_changed()
            snap = self.server.store.context.snapshot()
            handled = self.server.store.handled_pulse_ids()
            snap["pulse"] = [
                self.server.store.preview_pulse_item(item)
                for item in snap.get("pulse", [])
                if item.get("id") not in handled
            ]
            snap["handled_pulse_count"] = len(handled)
            snap["live_gh"] = self.server.live_gh
            self._send_json(snap)
            return
        if path == "/api/deck/threads":
            self._send_json({"threads": self.server.store.list_threads()})
            return
        if path == "/api/deck/summaries":
            self._send_json({"summaries": self.server.store.list_context_summaries()})
            return
        if path == "/api/deck/studio":
            self._send_json({"cards": self.server.studio_store.list_cards()})
            return
        if path.startswith("/api/deck/studio/"):
            fname = unquote(path.removeprefix("/api/deck/studio/").strip("/"))
            try:
                self._send_json(self.server.studio_store.get_card(fname))
            except (ValueError, FileNotFoundError) as error:
                self._send_json({"error": str(error)}, status=HTTPStatus.NOT_FOUND)
            return
        if path == "/api/deck/active-issues":
            qs = parse_qs(parsed.query)
            force = qs.get("refresh", ["0"])[0] in {"1", "true", "yes"}
            self._send_json(self.server.active_issues_snapshot(force_refresh=force))
            return
        if path.startswith("/api/deck/attachments/"):
            att_id = path.removeprefix("/api/deck/attachments/").strip("/")
            try:
                fpath = self.server.attachment_store.resolve_path(att_id)
                blob = fpath.read_bytes()
                mime = mimetypes.guess_type(fpath.name)[0] or "application/octet-stream"
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", mime)
                self.send_header("Content-Length", str(len(blob)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "private, max-age=3600")
                self.end_headers()
                self.wfile.write(blob)
            except (ValueError, FileNotFoundError) as error:
                self._send_json({"error": str(error)}, status=HTTPStatus.NOT_FOUND)
            return
        if path.startswith("/api/deck/threads/"):
            tid = path.removeprefix("/api/deck/threads/").strip("/")
            try:
                self._send_json(self.server.store.get_thread(tid))
            except KeyError as error:
                self._send_json({"error": str(error)}, status=HTTPStatus.NOT_FOUND)
            return
        self._send_json({"error": "not found"}, status=HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            if path == "/api/deck/attachments":
                ctype = str(self.headers.get("Content-Type") or "").lower()
                if "application/json" in ctype:
                    payload = self._read_json(max_bytes=int(MAX_UPLOAD_BYTES * 1.4))
                    fname = str(payload.get("filename") or "attachment.bin")
                    b64 = str(payload.get("content_base64") or "")
                    if "," in b64 and b64.startswith("data:"):
                        b64 = b64.split(",", 1)[1]
                    raw_bytes = base64.b64decode(b64, validate=True)
                else:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length <= 0 or length > MAX_UPLOAD_BYTES:
                        raise ValueError("invalid upload size")
                    fname = unquote(str(self.headers.get("X-Filename") or "attachment.bin"))
                    raw_bytes = self.rfile.read(length)
                meta = self.server.attachment_store.save_bytes(fname, raw_bytes)
                self._send_json(meta, status=HTTPStatus.CREATED)
                return

            body = self._read_json()
            if path == "/api/deck/studio":
                raw_url = str(body.get("url") or "").strip()
                raw_title = str(body.get("title") or "").strip()
                raw_content = str(body.get("content") or "").strip()
                coverage = str(body.get("coverage") or "metadata_only").strip()
                platform = str(body.get("platform") or "").strip()
                channel = str(body.get("channel") or "").strip()
                if raw_url and self.server.store.url_ingestor is not None and not raw_content:
                    ing = self.server.store.url_ingestor(raw_url)
                    if ing:
                        raw_title = raw_title or str(ing.get("title") or raw_url)
                        raw_content = str(ing.get("summary") or "")
                        coverage = str(ing.get("coverage") or coverage)
                        platform = platform or str(ing.get("platform") or "")
                card = self.server.studio_store.create_card_from_source(
                    title=raw_title or raw_url or "未命名内容卡",
                    source_url=raw_url,
                    raw_content=raw_content,
                    platform=platform,
                    coverage=coverage,
                    channel=channel,
                    use_llm=bool(body.get("use_llm", True)),
                )
                self._send_json(card, status=HTTPStatus.CREATED)
                return
            parts = path.strip("/").split("/")
            if len(parts) == 5 and parts[:3] == ["api", "deck", "studio"]:
                fname, action = unquote(parts[3]), parts[4]
                if action == "update":
                    self._send_json(
                        self.server.studio_store.update_meta_or_body(
                            fname,
                            status=str(body["status"]) if body.get("status") else None,
                            channel=str(body["channel"]) if body.get("channel") else None,
                            body=str(body["body"]) if body.get("body") else None,
                            title=str(body["title"]) if body.get("title") else None,
                        )
                    )
                    return
                if action == "revise":
                    self._send_json(
                        self.server.studio_store.revise_with_llm(fname, str(body.get("instruction") or ""))
                    )
                    return
            if path == "/api/deck/threads":
                atts = body.get("attachments")
                thread = self.server.store.create_thread(
                    str(body.get("text", "")),
                    pulse_id=str(body["pulse_id"]) if body.get("pulse_id") else None,
                    workflow=str(body["workflow"]) if body.get("workflow") else None,
                    attachments=atts if isinstance(atts, list) else None,
                )
                self._send_json(thread, status=HTTPStatus.CREATED)
                return
            parts = path.strip("/").split("/")
            if len(parts) == 5 and parts[:3] == ["api", "deck", "threads"]:
                tid, action = parts[3], parts[4]
                if action == "attachments":
                    atts = body.get("attachments")
                    if not isinstance(atts, list):
                        raise ValueError("attachments must be a list")
                    self._send_json(self.server.store.add_attachments(tid, atts))
                    return
                if action == "reply":
                    choice = str(body["choice_id"]) if body.get("choice_id") else None
                    self._send_json(self.server.store.reply(tid, str(body.get("text", "")), choice_id=choice))
                    return
                if action == "publish":
                    self._send_json(self.server.store.publish_issue(tid))
                    return
                if action == "workflow":
                    self._send_json(self.server.store.set_workflow(tid, str(body.get("workflow", ""))))
                    return
                if action == "project":
                    self._send_json(self.server.store.set_project(tid, str(body.get("project_key", ""))))
                    return
                if action == "title":
                    self._send_json(self.server.store.set_title(tid, str(body.get("title", ""))))
                    return
                if action == "body":
                    self._send_json(self.server.store.set_body(tid, str(body.get("issue_body", ""))))
                    return
                if action == "archive":
                    self._send_json(
                        self.server.store.archive_context_only(tid, note=str(body.get("note", "")))
                    )
                    return
                if action == "unarchive":
                    self._send_json(self.server.store.unarchive_thread(tid))
                    return
                if action == "save-artifact":
                    self._send_json(self.server.store.save_local_artifact(tid))
                    return
                if action == "state":
                    self._send_json(
                        self.server.store.transition_issue_state(
                            tid,
                            str(body.get("action", "")),
                            note=str(body.get("note", "")),
                        )
                    )
                    return
            self._send_json({"error": "not found"}, status=HTTPStatus.NOT_FOUND)
        except KeyError as error:
            self._send_json({"error": str(error)}, status=HTTPStatus.NOT_FOUND)
        except (ValueError, RuntimeError) as error:
            self._send_json({"error": str(error)}, status=HTTPStatus.BAD_REQUEST)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the Steward Command Deck local web server.")
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--context-root", type=Path, default=None)
    parser.add_argument("--live-pulse-file", type=Path, default=None)
    parser.add_argument("--summary-sink", type=Path, default=None)
    parser.add_argument("--artifact-dir", type=Path, default=None)
    parser.add_argument("--upload-dir", type=Path, default=None)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8330)
    parser.add_argument("--enable-live-gh", action="store_true")
    args = parser.parse_args(argv)

    default_me_state = args.state.resolve().parent / "me-context"
    live_pulse = args.live_pulse_file
    if live_pulse is None and (default_me_state / "pulse-live.json").is_file():
        live_pulse = default_me_state / "pulse-live.json"
    summary_sink = args.summary_sink
    if summary_sink is None and args.context_root is not None:
        summary_sink = default_me_state / "deck-summaries.jsonl"

    url_ingestor = None
    if args.context_root is not None:
        cand_ingest = args.context_root.resolve() / "scripts/source_ingest.py"
        if cand_ingest.is_file():
            url_ingestor = make_script_url_ingestor(cand_ingest)

    bridge = ContextBridge.load(args.context_root, live_pulse_path=live_pulse)
    backend = GhCliIssueBackend() if args.enable_live_gh else DryRunIssueBackend()
    store = CommandDeckStore(
        args.state,
        bridge,
        backend=backend,
        url_ingestor=url_ingestor,
        summary_sink_path=summary_sink,
        artifact_dir=args.artifact_dir,
    )
    store.backfill_summary_sink()
    upload_dir = args.upload_dir
    if upload_dir is None:
        upload_dir = args.state.resolve().parent / "steward-media/uploads"
    att_store = AttachmentStore(upload_dir)
    studio_store = ContentStudioStore(store.artifact_dir)
    server = DeckServer(
        (args.host, args.port),
        store,
        attachment_store=att_store,
        studio_store=studio_store,
        live_gh=args.enable_live_gh,
    )
    print(
        f"Steward Command Deck listening on http://{args.host}:{args.port} (live_gh={args.enable_live_gh})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
