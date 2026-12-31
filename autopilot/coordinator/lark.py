"""Narrow Feishu p2p adapter. The CLI holds credentials outside the worker.

Use the durable, bound conversation as the transport queue. Do not acknowledge
a WebSocket stream before SQLite has committed, or subscribe to other chats.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from autopilot.coordinator.commands import command
from autopilot.coordinator.store import Address, Envelope, Outgoing

Call = Callable[[list[str], str | None], dict[str, Any]]
_HISTORY = "/open-apis/im/v1/messages"
_MID = re.compile(r"om_[0-9a-zA-Z_-]{1,160}")


class TransportError(RuntimeError):
    """Possibly delivered. Never log the underlying payload or error."""


def cli(args: list[str], data: str | None) -> dict[str, Any]:
    try:
        result = subprocess.run(
            ["lark-cli", *args],
            input=data or "",
            text=True,
            capture_output=True,
            timeout=12,
            env={
                k: os.environ[k]
                for k in ("PATH", "HOME", "LANG", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")
                if k in os.environ
            },
        )
        if result.returncode or len(result.stdout) > 4_000_000:
            raise TransportError("transport unavailable")
        obj = json.loads(result.stdout)
        response = obj.get("data", obj)
        if obj.get("ok") is False or obj.get("code", 0) != 0 or not isinstance(response, dict):
            raise TransportError("unconfirmed response")
        return response
    except (OSError, subprocess.TimeoutExpired, ValueError, AttributeError):
        raise TransportError("no verified response") from None


@dataclass(frozen=True)
class Binding:
    address: Address
    bot: str
    since: int
    allowed: tuple[str, ...]
    public: bool = False

    def __post_init__(self) -> None:
        self.address.fingerprint()
        if not self.bot or self.bot == self.address.owner or not isinstance(self.since, int) or self.since < 1:
            raise ValueError("missing owner binding or cut-off")
        if (
            type(self.public) is not bool
            or (not self.public and not self.allowed)
            or not all(isinstance(s, str) and 0 < len(s) <= 24000 for s in self.allowed)
        ):
            raise ValueError("no approved test inputs")

    def accept_text(self, body: str) -> str:
        if body in self.allowed:
            return body
        if self.public and 0 < len(body) <= 24000:
            if body.startswith("Steward 公开 "):
                return body.removeprefix("Steward 公开 ").strip()
            if re.fullmatch(r"https://[a-z0-9.-]+/[a-zA-Z0-9_./~+-]+", body):
                return body
            if len(body.splitlines()) > 1:
                return ""
            op, _, _ = command(body, False)
            if op and op != "edit":
                return body
        return ""

    @classmethod
    def load(cls, path: Path) -> Binding:
        if path.is_symlink() or path.stat().st_mode & 0o077 or path.stat().st_uid != os.geteuid():
            raise PermissionError("binding must be private")
        obj = json.loads(path.read_text())
        address = Address(obj["tenant"], obj["app"], obj["owner"], obj["chat"])
        if not isinstance(obj["allowed"], list):
            raise ValueError("expected an explicit input list")
        return cls(address, obj["bot"], obj["since"], tuple(obj["allowed"]), obj.get("public", False))


def _plain_post(post: dict[str, Any]) -> str:
    """A mobile paste may be a post. Never strip other content to manufacture a command."""
    content = post.get("content")
    if (
        post.keys() - {"title", "content", "content_v2"}
        or post.get("title", "") != ""
        or not isinstance(content, list)
        or post.get("content_v2", content) != content
    ):
        return ""
    lines = []
    for paragraph in content:
        if not isinstance(paragraph, list) or not paragraph:
            return ""
        parts = []
        for node in paragraph:
            if (
                not isinstance(node, dict)
                or node.keys() - {"tag", "text", "style"}
                or node.get("tag") != "text"
                or node.get("style", []) != []
                or not isinstance(node.get("text"), str)
            ):
                return ""
            parts.append(node["text"])
        lines.append("".join(parts))
    return "\n".join(lines)


class Channel:
    def __init__(self, binding: Binding, call: Call = cli):
        self.binding, self.call = binding, call
        self.verified = False
        self.parents: set[str] = set()
        self.echoes: dict[tuple[str, str], str] = {}

    def verify(self) -> None:
        self.verified = False
        self.parents.clear()
        a = self.binding.address
        d = self.call(["auth", "status", "--json"], None)
        if d.get("appId") != a.app or d.get("identities", {}).get("user", {}).get("openId") != a.owner:
            raise PermissionError("unexpected application or identity")
        b = self.call(["api", "GET", "/open-apis/bot/v3/info/", "--as", "bot", "--format", "json"], None)
        if b.get("open_id") != self.binding.bot or b.get("activate_status") != 2:
            raise PermissionError("bot unavailable")
        self.verified = True

    def _parse(self, row: dict[str, Any]) -> Envelope | None:
        a = self.binding.address
        try:
            user = row["sender"]
            stamp = int(row["create_time"])
            mid = row["message_id"]
            if (
                row["chat_id"] != a.chat
                or row.get("chat_type") != "p2p"
                or row.get("forward_from")
                or user.get("tenant_key") != a.tenant
                or row.get("deleted") is not False
                or row.get("msg_type") not in ("text", "post")
                or stamp < self.binding.since * 1000
                or not _MID.fullmatch(mid)
                or row.get("mentions")
            ):
                return None
            content = json.loads(row["body"]["content"])
            if not isinstance(content, dict):
                return None
            if row["msg_type"] == "post":
                if user.get("sender_type") != "user":
                    return None
                body = _plain_post(content)
            else:
                body = content["text"]
            parent = row.get("parent_id") or ""
            if not isinstance(body, str) or (parent and not _MID.fullmatch(parent)):
                return None
            # Bot replies can carry updated=true. Match a receipt by parent and exact body.
            if user.get("sender_type") == "app" and user.get("id") in (a.app, self.binding.bot) and parent:
                self.echoes[parent, body] = mid
                return None
            if (
                user.get("id") != a.owner
                or row.get("updated") is not False
                or user.get("sender_type") != "user"
                or user.get("id_type") != "open_id"
                or user.get("is_agent") is not False
            ):
                return None
            body = self.binding.accept_text(body)
            if not body:
                return None
            self.parents.add(mid)
            return Envelope(a, mid, stamp, body, parent)
        except (TypeError, ValueError, KeyError, AttributeError, RecursionError):
            return None

    def poll(self, cursor: int) -> list[Envelope]:
        if not self.verified:
            raise PermissionError("verify binding first")
        query: dict[str, Any] = {
            "container_id_type": "chat",
            "container_id": self.binding.address.chat,
            "start_time": str(max(self.binding.since, cursor)),
            "sort_type": "ByCreateTimeAsc",
            "page_size": 50,
        }
        events = []
        for _ in range(20):
            data = self.call(
                ["api", "GET", _HISTORY, "--as", "bot", "--params", json.dumps(query), "--format", "json"], None
            )
            items = data.get("items")
            if not isinstance(items, list) or not isinstance(data.get("has_more"), bool):
                raise TransportError("incomplete history")
            for row in items:
                if event := self._parse(row):
                    events.append(event)
            if not data["has_more"]:
                return sorted(events, key=lambda e: e.sent_ms)
            token = data.get("page_token")
            if not token or token == query.get("page_token"):
                raise TransportError("history gap")
            query["page_token"] = token
        raise TransportError("backlog exceeds safe window")

    def reply(self, item: Outgoing) -> str:
        if not self.verified or item.address != self.binding.address or item.parent not in self.parents:
            raise PermissionError("unverified destination")
        if not re.fullmatch("[a-f0-9]{32}", item.op) or len(item.body.encode()) > 14000:
            raise ValueError("invalid outgoing message")
        data = self.call(
            [
                "im",
                "+messages-reply",
                "--as",
                "bot",
                "--message-id",
                item.parent,
                "--msg-type",
                "text",
                "--content",
                "-",
                "--idempotency-key",
                item.op,
                "--format",
                "json",
            ],
            json.dumps({"text": item.body}, ensure_ascii=False),
        )
        remote = data.get("message_id")
        if data.get("chat_id") != item.address.chat or not isinstance(remote, str) or not _MID.fullmatch(remote):
            raise TransportError("reply not confirmed")
        return remote
