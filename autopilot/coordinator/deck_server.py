"""Local HTTP server for the Obsidian Editorial Command Deck (Option A UI)."""

from __future__ import annotations

import argparse
import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from autopilot.coordinator.context_bridge import ContextBridge
from autopilot.coordinator.issue_flow import CommandDeckStore, DryRunIssueBackend, GhCliIssueBackend

_HTML_PATH = Path(__file__).with_name("deck.html")


class DeckServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], store: CommandDeckStore) -> None:
        self.store = store
        super().__init__(server_address, _DeckHandler)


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

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > 262_144:
            raise ValueError("invalid request body size")
        raw = self.rfile.read(length) if length else b"{}"
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def do_GET(self) -> None:
        path = urlparse(self.path).path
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
            self._send_json(self.server.store.context.snapshot())
            return
        if path == "/api/deck/threads":
            self._send_json({"threads": self.server.store.list_threads()})
            return
        if path == "/api/deck/summaries":
            self._send_json({"summaries": self.server.store.list_context_summaries()})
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
            body = self._read_json()
            if path == "/api/deck/threads":
                thread = self.server.store.create_thread(
                    str(body.get("text", "")),
                    pulse_id=str(body["pulse_id"]) if body.get("pulse_id") else None,
                    workflow=str(body["workflow"]) if body.get("workflow") else None,
                )
                self._send_json(thread, status=HTTPStatus.CREATED)
                return
            parts = path.strip("/").split("/")
            if len(parts) == 5 and parts[:3] == ["api", "deck", "threads"]:
                tid, action = parts[3], parts[4]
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
                if action == "archive":
                    self._send_json(
                        self.server.store.archive_context_only(tid, note=str(body.get("note", "")))
                    )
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
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8330)
    parser.add_argument("--enable-live-gh", action="store_true")
    args = parser.parse_args(argv)
    bridge = ContextBridge.load(args.context_root)
    backend = GhCliIssueBackend() if args.enable_live_gh else DryRunIssueBackend()
    store = CommandDeckStore(args.state, bridge, backend=backend)
    server = DeckServer((args.host, args.port), store)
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
