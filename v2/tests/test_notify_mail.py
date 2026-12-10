"""The root-side mailer that brings the gate's notices to the owner (the script itself is run by a timer)."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any

_path = Path(__file__).parent.parent / "install" / "notify_mail.py"
_spec = importlib.util.spec_from_file_location("notify_mail", _path)
assert _spec is not None and _spec.loader is not None
mail = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mail)


def _line(key: str, urgent: bool, body: str = "b") -> str:
    return json.dumps({"at": 1, "key": key, "title": key, "body": body, "urgent": urgent}) + "\n"


class MailerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.cfg: dict[str, Any] = {
            "log": os.path.join(self.dir, "notices.log"), "state": os.path.join(self.dir, "st", "s.json"),
            "run_as": "nobody", "argv": ["/bin/true", "--subject", "{subject}", "--body", "{body}"],
        }  # fmt: skip
        Path(self.cfg["log"]).write_text(_line("old:waiting_human:0", True))
        self.sent: list[dict[str, Any]] = []
        self.ok = True

    def sender(self, argv: list[str], user: str, entry: dict[str, Any]) -> bool:
        if self.ok:
            self.sent.append(entry)
        return self.ok

    def append(self, text: str) -> None:
        with open(self.cfg["log"], "a") as handle:
            handle.write(text)

    def test_the_first_run_starts_at_the_end_and_later_ones_mail_what_is_new_and_wanted(self) -> None:
        self.assertEqual(mail.run(self.cfg, self.sender), 0)
        self.assertEqual(self.sent, [])  # history is not mailed
        self.append(_line("o/r#1:waiting_human:0", True) + _line("o/r#1:slot:0", False) + _line("daily:d", False))
        mail.run(self.cfg, self.sender)
        self.assertEqual([e["key"] for e in self.sent], ["o/r#1:waiting_human:0", "daily:d"])
        mail.run(self.cfg, self.sender)
        self.assertEqual(len(self.sent), 2)  # nothing twice

    def test_a_failed_send_is_tried_again_in_order_and_a_half_written_line_waits(self) -> None:
        mail.run(self.cfg, self.sender)
        self.append(_line("a:1", True) + _line("b:1", True) + '{"key": "c:1", "urg')
        self.ok = False
        self.assertEqual(mail.run(self.cfg, self.sender), 1)
        self.ok = True
        mail.run(self.cfg, self.sender)
        self.assertEqual([e["key"] for e in self.sent], ["a:1", "b:1"])
        self.append('ent": true, "title": "c", "body": ""}\n')
        mail.run(self.cfg, self.sender)
        self.assertEqual([e["key"] for e in self.sent], ["a:1", "b:1", "c:1"])

    def test_a_report_that_never_goes_out_is_given_up_and_does_not_block_the_rest(self) -> None:
        mail.run(self.cfg, self.sender)
        self.append(_line("daily:stuck", False) + _line("next:1", True))
        self.ok = False
        for _ in range(mail.MAX_TRIES - 1):
            self.assertEqual(mail.run(self.cfg, self.sender), 1)
        mail.run(self.cfg, self.sender)  # the last try gives it up
        self.ok = True
        mail.run(self.cfg, self.sender)
        self.assertEqual([e["key"] for e in self.sent], ["next:1"])

    def test_a_notice_that_waits_for_the_owner_is_never_given_up(self) -> None:
        mail.run(self.cfg, self.sender)
        self.append(_line("o/r#3:waiting_human:0", True))
        self.ok = False
        for _ in range(mail.MAX_TRIES + 5):  # far longer than a report is tried
            self.assertEqual(mail.run(self.cfg, self.sender), 1)
        self.ok = True
        mail.run(self.cfg, self.sender)
        self.assertEqual([e["key"] for e in self.sent], ["o/r#3:waiting_human:0"])

    def test_a_line_longer_than_one_read_is_skipped(self) -> None:
        mail.run(self.cfg, self.sender)
        self.append("x" * (mail.MAX_READ + 10) + "\n" + _line("after:1", True))
        for _ in range(3):
            mail.run(self.cfg, self.sender)
        self.assertEqual([e["key"] for e in self.sent], ["after:1"])

    def test_a_log_that_is_not_a_plain_file_is_refused(self) -> None:
        os.unlink(self.cfg["log"])
        os.mkfifo(self.cfg["log"])
        with self.assertRaises(ValueError):
            mail.read_new(self.cfg["log"], 0)

    def test_kinds_daily_mails_only_the_daily_report(self) -> None:
        cfg = {**self.cfg, "kinds": ["daily"]}
        mail.run(cfg, self.sender)
        self.append(_line("o/r#1:waiting_human:0", True) + _line("weekly:w", False) + _line("daily:d", False))
        mail.run(cfg, self.sender)
        self.assertEqual([e["key"] for e in self.sent], ["daily:d"])

    def test_a_named_host_leads_the_title_and_none_leaves_it_as_it_was(self) -> None:
        # Two hosts mail the same owner: the second one's notices say where they came from.
        mail.run(self.cfg, self.sender)
        self.append(_line("o/r#1:waiting_human:0", True))
        mail.run({**self.cfg, "host": "claude-vps2"}, self.sender)
        self.append(_line("o/r#2:waiting_human:0", True))
        mail.run(self.cfg, self.sender)
        titles = [e["title"] for e in self.sent]
        self.assertEqual(titles, ["claude-vps2 · o/r#1:waiting_human:0", "o/r#2:waiting_human:0"])
        self.assertEqual(mail.subject_of(self.sent[0]), "[Autopilot 待你处理] claude-vps2 · o/r#1:waiting_human:0")

    def test_values_replace_whole_arguments_only_and_the_body_is_escaped(self) -> None:
        argv = mail.command(["/bin/x", "--subject", "{subject}", "--body", "{body}", "x{body}"],
                            {"key": "o/r#2:waiting_human:1", "title": "o/r#2: waiting_human", "body": "<b>&"})
        self.assertEqual(argv[2], "[Autopilot 待你处理] o/r#2: waiting_human")
        self.assertIn("&lt;b&gt;&amp;", argv[4])
        self.assertEqual(argv[5], "x{body}")

    def test_a_nul_character_in_a_notice_never_reaches_the_mail_command(self) -> None:
        entry = {"key": "daily:d", "title": "t\x00itle", "body": "bo\x00dy", "html": "<div>a\x00b</div>"}
        argv = mail.command(["/bin/x", "--subject", "{subject}", "--body", "{body}"], entry)
        self.assertFalse(any("\x00" in part for part in argv))
        self.assertIn("title", argv[2])
        self.assertIn("ab", argv[4])

    def test_a_send_that_raises_value_error_is_a_failed_send_tried_again_and_not_a_crash(self) -> None:
        mail.run(self.cfg, self.sender)
        self.append(_line("o/r#1:waiting_human:0", True))

        def refuses(argv: list[str], user: str, entry: dict[str, Any]) -> bool:
            raise ValueError("embedded null byte")

        self.assertEqual(mail.run(self.cfg, refuses), 1)
        self.assertEqual(json.loads(Path(self.cfg["state"]).read_text())["tries"], 1)
        self.assertEqual(mail.run(self.cfg, self.sender), 0)
        self.assertEqual([e["key"] for e in self.sent], ["o/r#1:waiting_human:0"])

    def test_a_style_that_loads_an_image_by_image_set_element_or_src_is_not_passed_on(self) -> None:
        for style in ("background:image-set('x.png' 1x)", "background:-webkit-image-set(url(x) 1x)",
                      "background:image('x.png')", "background:element(#x)", "background:src('x.png')"):  # fmt: skip
            self.assertFalse(mail.plain_markup(f'<div style="{style}">x</div>'), style)
        self.assertTrue(mail.plain_markup('<div style="color:#333;background:#fafafa">x</div>'))
