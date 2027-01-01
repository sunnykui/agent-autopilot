"""Replay the shape from a redacted, owner-generated p2p message."""

from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any

from autopilot.coordinator.lark import Binding, Channel, TransportError
from autopilot.coordinator.store import Address, Store

ADDRESS = Address("tenant", "cli_sample", "ou_owner", "oc_target")
BINDING = Binding(ADDRESS, "ou_bot", 1700000000, ("Steward sample",))


def fixture() -> dict[str, Any]:
    return dict(json.loads((Path(__file__).parent / "fixtures/steward/owner.json").read_text()))


class OwnerChannel(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Store(Path(tmp.name), ADDRESS)
        self.row = fixture()
        self.calls: list[list[str]] = []
        self.channel = Channel(BINDING, self.call)

    def call(self, args: list[str], data: str | None) -> dict[str, Any]:
        self.calls.append(args)
        if args[0] == "auth":
            return {"appId": ADDRESS.app, "identities": {"user": {"openId": ADDRESS.owner}}}
        if "info/" in args[2]:
            return {"open_id": BINDING.bot, "activate_status": 2}
        if args[0] == "im":
            self.assertIsNotNone(data)
            self.assertNotIn("已保存", str(args))
            self.assertIn("--idempotency-key", args)
            self.assertNotIn("--user-id", args)
            return {"message_id": "om_reply", "chat_id": ADDRESS.chat}
        if args[2].endswith("/om_example"):
            return {"items": [self.row]}
        query = json.loads(args[args.index("--params") + 1])
        self.assertEqual(query["container_id"], ADDRESS.chat)
        self.assertGreaterEqual(int(query["start_time"]), BINDING.since)
        return {"items": [self.row], "has_more": False}

    def test_replay_and_restrict_target(self) -> None:
        self.channel.verify()
        events = self.channel.poll(0)
        self.assertEqual(len(events), 1)
        self.assertEqual(self.channel.poll(0), events)
        self.db.accept(events[0])
        out = self.db.release()
        if not out:
            self.fail()
        with self.assertRaises(PermissionError):
            self.channel.reply(replace(out, address=replace(ADDRESS, chat="other")))
        with self.assertRaises(PermissionError):
            self.channel.reply(replace(out, parent="om_wrong"))
        self.assertEqual(self.channel.reply(out), "om_reply")
        self.assertEqual(sum(a[0] == "im" for a in self.calls), 1)

    def test_reject_echo_group_edited_earlier_and_unapproved_content(self) -> None:
        self.channel.verify()
        patch: dict[str, Any]
        for patch in (
            {"chat_type": "group"},
            {"updated": True},
            {"chat_id": "oc_other"},
            {"deleted": True},
            {"msg_type": "post"},
            {"body": {"content": json.dumps({"text": "Steward other"})}},
            {"create_time": "1699999999000"},
            {"sender": {}},
            {"forward_from": "somebody"},
        ):
            self.row = fixture() | patch
            self.assertEqual(self.channel.poll(0), [])
        for name in ("id", "tenant_key", "sender_type", "id_type", "is_agent"):
            self.row = fixture()
            self.row["sender"][name] = "other"
            self.assertEqual(self.channel.poll(0), [])

    def test_wrong_profile_and_pagination_fail_closed(self) -> None:
        def bad(args: list[str], data: str | None) -> dict[str, Any]:
            return {"has_more": True}

        channel = Channel(BINDING, bad)
        with self.assertRaises(PermissionError):
            channel.verify()
        with self.assertRaises(PermissionError):
            channel.poll(0)
        self.channel.verify()
        self.channel.call = bad
        with self.assertRaises(TransportError):
            self.channel.poll(0)

    def test_plain_mobile_post_keeps_same_owner_gate_and_message_id(self) -> None:
        post = json.loads((Path(__file__).parent / "fixtures/steward/mobile_post.json").read_text())
        self.row.update(msg_type="post", body={"content": json.dumps(post)})
        self.channel.verify()
        self.assertEqual(self.channel.poll(0), [])
        bound = Channel(replace(BINDING, allowed=("S-000001 全文",)), self.call)
        bound.verify()
        [event] = bound.poll(0)
        self.assertEqual((event.text, event.mid), ("S-000001 全文", "om_example"))
        self.assertEqual(bound.poll(0), [event])
        self.assertEqual(bound.parents, {"om_example"})
        patch: dict[str, Any]
        for patch in ({"chat_type": "group"}, {"updated": True}, {"mentions": [{}]}, {"sender": {}}):
            self.row = fixture() | {"msg_type": "post", "body": {"content": json.dumps(post)}} | patch
            self.assertEqual(bound.poll(0), [])

    def test_mobile_post_keeps_paragraphs_and_does_not_invent_a_control(self) -> None:
        public = Channel(replace(BINDING, public=True), self.call)
        public.verify()
        self.row["msg_type"] = "post"
        content = [[{"tag": "text", "text": "Steward 公开 研究"}], [{"tag": "text", "text": "S-000001 取消"}]]
        self.row["body"] = {"content": json.dumps({"title": "", "content": content})}
        [event] = public.poll(0)
        self.assertEqual(event.text, "研究\nS-000001 取消")
        self.assertFalse(self.db.accept(event).duplicate)
        self.assertTrue(self.db.accept(public.poll(0)[0]).duplicate)

    def test_ambiguous_or_decorated_posts_do_not_become_plain_commands(self) -> None:
        public = Channel(replace(BINDING, public=True), self.call)
        public.verify()
        self.row["msg_type"] = "post"
        text = {"tag": "text", "text": "S-000001 全文"}
        basic = {"title": "", "content": [[text]]}
        patch: dict[str, Any]
        for patch in (
            {"title": "context"},
            {"content_v2": [[{"tag": "text", "text": "取消"}]]},
            {"content_v2": None},
            {"extra": "discarded"},
            {"content": [[text, {"tag": "img"}]]},
            {"content": [[text | {"tag": "a", "href": "https://example.com/"}]]},
            {"content": [[text | {"tag": "at"}]]},
            {"content": [[text | {"style": ["lineThrough"]}]]},
            {"content": [[text | {"hidden": True}]]},
            {"content": [[text | {"text": 1}]]},
            {"content": [[], [text]]},
            {"content": [1]},
            {"content": []},
        ):
            with self.subTest(patch=patch):
                self.row["body"] = {"content": json.dumps(basic | patch)}
                self.assertEqual(public.poll(0), [])
        self.assertFalse(public.parents)

    def test_bot_post_cannot_reconcile_a_text_reply(self) -> None:
        self.row = json.loads((Path(__file__).parent / "fixtures/steward/reply.json").read_text())
        body = {"title": "", "content": [[{"tag": "text", "text": "Synthetic reply"}]]}
        self.row.update(msg_type="post", body={"content": json.dumps(body)})
        self.channel.verify()
        self.assertEqual(self.channel.poll(0), [])
        self.assertFalse(self.channel.echoes)

    def test_record_updated_bot_echo_only_for_exact_parent_body_and_identity(self) -> None:
        self.row = json.loads((Path(__file__).parent / "fixtures/steward/reply.json").read_text())
        self.channel.verify()
        self.assertEqual(self.channel.poll(0), [])
        self.assertEqual(self.channel.echoes, {("om_example", "Synthetic reply"): "om_reply"})
        self.channel.echoes.clear()
        self.row["sender"]["tenant_key"] = "other"
        self.assertEqual(self.channel.poll(0), [])
        self.assertFalse(self.channel.echoes)

    def test_optional_public_input_requires_explicit_marker_or_bare_public_link(self) -> None:
        public = Channel(replace(BINDING, public=True), self.call)
        public.verify()
        for body, accepted in (
            ("ordinary unrelated chat", False),
            ("Steward 私人材料", False),
            ("Steward 公开 这里有一份明确允许处理的模拟正文", True),
            ("https://x.com/example/status/123456789", True),
            ("S-000001 全文", True),
            ("暂停", True),
            ("联系某人", False),
        ):
            self.row["body"] = {"content": json.dumps({"text": body})}
            self.assertEqual(bool(public.poll(0)), accepted)
        self.channel.verify()
        self.row["body"] = {"content": json.dumps({"text": "S-000001 全文"})}
        self.assertEqual(self.channel.poll(0), [])
