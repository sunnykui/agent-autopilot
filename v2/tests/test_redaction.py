"""Credentials never leave the gate in a notice, an issue or pull request text, or a report."""

from __future__ import annotations

import ast
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from autopilot import wiring
from autopilot.gate.broker import Broker
from autopilot.gate.executor import BUILT_IN_PROTECTED
from autopilot.gate.flow import Limits
from autopilot.gate.report import Digest, Fanout, Reports
from autopilot.kernel.config import ConfigError
from autopilot.kernel.interfaces import Notice
from autopilot.kernel.ledger import Ledger
from autopilot.kernel.redact import MASK, SECRET_PATTERNS, RedactingNotifier, redact
from autopilot.kernel.states import State
from autopilot.plugins.fakes import FakeForge, FakeNotifier

PACKAGE = Path(wiring.__file__).resolve().parent
GITHUB = "ghp_" + "a1B2c3D4e5" * 4
SECRETS = {
    "github token": f"clone failed with {GITHUB} in the url",
    "fine-grained token": "github_pat_" + "A1b2C3d4E5" * 4,
    "model key": "sk-ant-" + "x1y2z3" * 10,
    "chat token": "xoxb-1234567890-abcdefghijkl",
    "cloud key": "AKIA" + "ABCDEFGHIJKLMNOP",
    "bearer": "Authorization: Bearer abcdefghijklmnop12345",
    "basic": "authorization: Basic dXNlcjpwYXNzd29yZA==",
    "password": "connect with password=hunter2hunter2 now",
    "quoted": "api_key: \"s3cr3t value here\"",
    "json": '{"ok": false, "password": "Qx9-real-service-pass", "n": 1}',
    "json spaced": '{"db_password" : "Zz8-real-service-pass"}',
    "json in a string": 'out: "{\\"api_key\\": \\"Yy7-real-service-key\\"}"',
    "url": "git clone https://user:pa55w0rd@example.invalid/o/r.git",
    "key block": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n-----END OPENSSH PRIVATE KEY-----",
}
LEAK = ("Qx9-real", "Zz8-real", "Yy7-real", "ghp_a1B2", "A1b2C3d4E5", "x1y2z3", "abcdefghijkl", "ABCDEFGHIJKLMNOP",
        "abcdefghijklmnop12345", "dXNlcjpwYXNzd29yZA", "hunter2", "s3cr3t", "pa55w0rd", "b3BlbnNzaC1rZXk")  # fmt: skip


class RedactTest(unittest.TestCase):
    def test_every_shape_is_masked(self) -> None:
        for label, text in SECRETS.items():
            out = redact(f"before {text} after")
            self.assertIn(MASK, out, label)
            for piece in LEAK:
                self.assertNotIn(piece, out, label)
            self.assertTrue(out.startswith("before "), label)

    def test_ordinary_text_is_left_alone(self) -> None:
        text = "the writer changed nothing; approve ask --config <host file> resume 'o/r#1' (sk-learn, a token bucket)"
        self.assertEqual(redact(text), text)

    def test_quoted_header_values_and_empty_user_urls(self) -> None:
        for text, leak in (
            ('Authorization="Basic dXNlcjpwYXNz1234"', "dXNlcjpwYXNz1234"),
            ("Authorization: 'Bearer abcdefghijkl12'", "abcdefghijkl12"),
            ("redis://:prodpw99@10.0.0.5:6379", "prodpw99"),
        ):
            out = redact(text)
            self.assertIn(MASK, out, text)
            self.assertNotIn(leak, out, text)
        self.assertEqual(redact("http://host:8080/x"), "http://host:8080/x")

    def test_json_headers_any_scheme_cookies_and_google_tokens_are_masked(self) -> None:
        # 2026-12-09 review: these went out whole.
        google = "ya29." + "a0AfH6SMB" * 4
        key = "AIza" + "SyA1234567" * 3 + "abcde"
        refresh = "1//0g" + "abcdefghij" * 3
        texts = ['{"Authorization": "Basic dXNlcjpwYXNzd29yZA"}', "Authorization: ApiKey secret12345abc",
                 f"token {google} end", f"key {key} x", f"r {refresh} end", "Cookie: sid=abc123secret; other=def",
                 "Set-Cookie: session=zzzzzzzzzzzz; Path=/"]  # fmt: skip
        for text in texts:
            with self.subTest(text=text[:20]):
                out = redact(text)
                secrets = ("dXNlcjpwYXNzd29yZA", "secret12345abc", google, key, refresh, "abc123secret", "zzzzzzzzzzzz")
                for part in secrets:
                    self.assertNotIn(part, out)
        for text in ("the cookie jar is fine", "authorization required"):
            self.assertEqual(redact(text), text)
        found = {name for name, pattern in SECRET_PATTERNS for text in (google, key) if pattern.search(text)}
        self.assertEqual(found, {"google access token", "google api key"})  # a patch that adds one is refused

    def test_names_stay_and_values_go(self) -> None:
        self.assertEqual(redact("password=hunter2hunter2"), f"password={MASK}")
        self.assertEqual(redact("Authorization: Bearer abcdefghijklmnop"), f"Authorization: {MASK}")

    def test_the_executors_patterns_are_the_same_list(self) -> None:
        from autopilot.gate import executor

        self.assertIs(vars(executor)["SECRET_PATTERNS"], SECRET_PATTERNS)  # one list of credential shapes
        for label, pattern in SECRET_PATTERNS:
            self.assertTrue(label and pattern.pattern)


class ExitsTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.ledger = Ledger(self.root / "ledger.db")
        self.addCleanup(self.ledger.close)

    def test_the_notifier_front_masks_before_the_channel(self) -> None:
        channel = FakeNotifier()
        RedactingNotifier(channel).notify(Notice("k", f"t {GITHUB}", f"b {GITHUB}", True))
        self.assertNotIn("ghp_", channel.sent[0].title + channel.sent[0].body)
        self.assertEqual(channel.sent[0].dedupe_key, "k")

    def test_the_digest_masks_what_it_keeps_and_sends(self) -> None:
        channel = FakeNotifier()
        Digest(self.ledger, channel).notify(Notice("k", "t", f"b {GITHUB}", True))
        self.assertNotIn("ghp_", channel.sent[0].body)
        recorded = json.dumps([e.payload for e in self.ledger.events()])
        self.assertNotIn("ghp_", recorded)

    def test_the_reports_mask_what_the_ledger_holds(self) -> None:
        self.ledger.create_ticket("o/r#1", "o/r")
        self.ledger.move_ticket("o/r#1", State.CLAIMED, reason="x", slot_limit=2)
        self.ledger.move_ticket("o/r#1", State.RUNNING, reason="x")
        self.ledger.move_ticket("o/r#1", State.WAITING_HUMAN, reason=f"clone failed: {GITHUB}", wake="owner:o/r#1")
        flow = SimpleNamespace(repos={}, limits=Limits(), issue_gone=lambda ticket: False)
        reports = Reports(self.ledger, flow, FakeNotifier())  # type: ignore[arg-type]
        self.assertIn("clone failed", reports.daily())
        self.assertNotIn("ghp_", reports.daily())
        self.assertNotIn("ghp_", reports.weekly())

    def test_comments_and_pull_requests_are_masked_by_the_broker(self) -> None:
        forge = FakeForge()
        broker = Broker(forge, self.ledger, settle_seconds=0)
        self.ledger.create_ticket("o/r#1", "o/r")
        broker.comment("o/r", 1, f"see {GITHUB}", ticket_id="o/r#1", generation=self.ledger.generation())
        self.assertNotIn("ghp_", forge.notes[("o/r", 1)][0])
        self.assertIn(MASK, forge.notes[("o/r", 1)][0])

    def test_one_failing_channel_does_not_keep_the_notice_from_the_others(self) -> None:
        class Broken:
            name = "broken"

            def notify(self, notice: Notice) -> None:
                raise OSError("disk full")

        good = FakeNotifier()
        with self.assertRaises(OSError):  # raised afterwards: the digest does not record it as sent
            Fanout((Broken(), good)).notify(Notice("k", "t", "b"))
        self.assertEqual(len(good.sent), 1)


# -- the call paths, read from the source -----------------------------------------------------------------

# Receivers of ``.notify(`` calls: each is the notifier the wiring builds (gate/report.Digest over the
# redacting front), a channel inside that chain, or the front itself.
NOTIFY_RECEIVERS = {
    "self.notifier", "notifier", "gate.flow.notifier", "self.channel", "channel", "self.inner",
}  # fmt: skip
# Where the code host is written to: only the broker, which masks every body it sends.
FORGE_WRITES = {"comment", "open_pull_request", "close_issue", "reopen_issue", "add_label"}


def calls(tree: ast.AST, names: set[str]) -> list[tuple[int, str, str]]:
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in names:
            found.append((node.lineno, node.func.attr, ast.unparse(node.func.value)))
    return found


def modules() -> list[tuple[Path, ast.AST]]:
    return [(p, ast.parse(p.read_text(encoding="utf-8"))) for p in sorted(PACKAGE.rglob("*.py"))]


def mentions(tree: ast.AST, owner: str, method: str, name: str) -> bool:
    """Whether ``owner.method`` (a class and its method) refers to ``name``."""
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == owner:
            for item in node.body:
                if isinstance(item, ast.FunctionDef) and item.name == method:
                    return any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(item))
    return False


class CallPathsTest(unittest.TestCase):
    def test_every_notice_goes_to_a_notifier_the_wiring_builds_behind_the_masking_front(self) -> None:
        for path, tree in modules():
            if "plugins" in path.parts:
                continue  # the fakes call each other in tests; real plugins are leaves
            for line, _, receiver in calls(tree, {"notify"}):
                self.assertIn(receiver, NOTIFY_RECEIVERS, f"{path.name}:{line}: a notice sent to {receiver}")
        source = (PACKAGE / "wiring.py").read_text(encoding="utf-8")
        self.assertIn("channel: Notifier = RedactingNotifier(Fanout(", source)
        self.assertIn("Digest(ledger, channel)", source)  # the notifier the flow and the rest use

    def test_only_the_broker_writes_text_to_the_code_host_and_it_masks_it(self) -> None:
        for path, tree in modules():
            if path.name in ("broker.py", "fakes.py") or "plugins" in path.parts:
                continue
            for line, method, receiver in calls(tree, FORGE_WRITES):
                where = f"{path.name}:{line}: {receiver}.{method} bypasses the broker"
                self.assertNotIn("forge", receiver.lower(), where)
        broker = ast.parse((PACKAGE / "gate/broker.py").read_text(encoding="utf-8"))
        self.assertTrue(mentions(broker, "Broker", "comment", "redact"))
        self.assertTrue(mentions(broker, "Broker", "open_pull_request", "redact"))

    def test_the_digest_and_the_reports_mask(self) -> None:
        tree = ast.parse((PACKAGE / "gate/report.py").read_text(encoding="utf-8"))
        self.assertTrue(mentions(tree, "Digest", "notify", "redact"))
        # The reports are written out by the renderer, which masks the whole text and every string in the HTML.
        for method in ("daily", "weekly", "run_once"):
            self.assertTrue(mentions(tree, "Reports", method, "render_text"), method)
        self.assertTrue(mentions(tree, "Reports", "run_once", "render_html"))
        render = ast.parse((PACKAGE / "gate/report_render.py").read_text(encoding="utf-8"))
        for function in ("render_text", "esc"):
            body = next(n for n in render.body if isinstance(n, ast.FunctionDef) and n.name == function)
            self.assertTrue(any(isinstance(n, ast.Name) and n.id == "redact" for n in ast.walk(body)), function)

    def test_the_owner_comment_text_is_masked_in_the_flow_too(self) -> None:
        tree = ast.parse((PACKAGE / "gate/flow_claims.py").read_text(encoding="utf-8"))
        self.assertTrue(mentions(tree, "FlowClaimsMixin", "_send_comment", "redact"))


class WiringTest(unittest.TestCase):
    """The real wiring from a host file: the chain a notice takes, and the options reaching the flow."""

    def build(self, extra_gate: str = "", repo_options: str = "") -> wiring.Gate:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        config = self.root / "host.toml"
        config.write_text(f"""
[gate]
ledger = "{self.root}/ledger.db"
mirrors = "{self.root}/mirrors"
forge = {{ plugin = "autopilot.plugins.forge_github:GitHubForge", token_file = "{self.root}/token" }}
isolation = {{ plugin = "autopilot.plugins.isolation_local:LocalIsolation" }}
notifier = {{ plugin = "autopilot.plugins.notify_log:LogNotifier", path = "{self.root}/notices.log" }}
{extra_gate}

[team]
writer = "w"

[agents.w]
family = "f"
write = ["true"]
read_only = ["true"]
output = "json"
final_text = "result"

[repos."o/r".options]
intake.assignee = "me"
{repo_options}
""", encoding="utf-8")
        return wiring.build(config)

    def test_a_notice_is_masked_logged_and_handed_to_the_command(self) -> None:
        out = Path(tempfile.mkdtemp()) / "said"
        command = json.dumps(["sh", "-c", 'cat > "$1"', "x", str(out)])
        gate = self.build(f'notifier_command = {{ plugin = "autopilot.plugins.notify_command:CommandNotifier", '
                          f'command = {command}, timeout_seconds = 20 }}')  # fmt: skip
        gate.flow.notifier.notify(Notice("key", "a title", f"body {GITHUB}", True))
        for text in ((self.root / "notices.log").read_text(), out.read_text()):
            self.assertIn("a title", text)
            self.assertNotIn("ghp_", text)
        self.assertIn(MASK, out.read_text())

    def test_the_options_reach_the_flow(self) -> None:
        gate = self.build(repo_options="notify.issue_comments = false\nhost.min_free_disk_gb = 1\n")
        self.assertFalse(gate.flow.repos["o/r"].owner_comments)
        self.assertEqual(gate.flow.repos["o/r"].protected, BUILT_IN_PROTECTED)
        self.assertEqual(self.build().flow.repos["o/r"].owner_comments, True)
        self.assertEqual(gate.flow.pressure_wait_seconds, 30)

    def test_a_bad_disk_list_is_refused(self) -> None:
        with self.assertRaises(ConfigError):
            self.build(extra_gate='disk_paths = "nope"')


if __name__ == "__main__":
    unittest.main()
