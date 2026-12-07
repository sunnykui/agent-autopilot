"""The owner's approval entry, with real ``ssh-keygen`` keys and signatures (SPEC §3)."""

from __future__ import annotations

import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from autopilot.gate.approvals import NAMESPACE, ApprovalError, Approvals, Request
from autopilot.kernel.ledger import EventKind, Ledger

HEAD = "a" * 40


def keypair(folder: Path, name: str) -> Path:
    key = folder / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)], check=True)
    return key


def sign(key: Path, text: str, namespace: str = NAMESPACE) -> bytes:
    return subprocess.run(
        ["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", namespace],
        input=text.encode(), capture_output=True, check=True,
    ).stdout  # fmt: skip


class ApprovalsTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.device = root / "device"  # stands for the owner's other device
        self.device.mkdir()
        self.owner = keypair(self.device, "owner")
        self.stranger = keypair(self.device, "stranger")
        self.host = root / "host"
        self.host.mkdir(mode=0o755)
        self.signers = self.host / "owner_signers"
        self.signers.write_text(f"owner {Path(str(self.owner) + '.pub').read_text()}")
        self.signers.chmod(0o644)
        self.now = [1_000_000.0]
        self.ledger = Ledger(root / "ledger.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)
        self.approvals = Approvals(self.ledger, self.signers, clock=lambda: self.now[0])

    def ask(self, subject: str = HEAD) -> Request:
        return self.approvals.ask("rules", "merge", "o/r", "main", subject, ticket="o/r#1", what="merge o/r#1 (rules)")

    def test_the_owners_signature_approves_once(self) -> None:
        request = self.ask()
        signature = sign(self.owner, request.text())
        checked = self.approvals.check(request.id, signature)
        self.assertEqual(checked, request)
        self.approvals.spend(checked)
        with self.assertRaisesRegex(ApprovalError, "used already"):
            self.approvals.check(request.id, signature)
        with self.assertRaisesRegex(ApprovalError, "used already"):
            self.approvals.spend(checked)
        done = [e.payload for e in self.ledger.events(kind=EventKind.HUMAN_ACTION)]
        self.assertEqual([p["action"] for p in done], ["approval"])

    def test_anyone_elses_key_approves_nothing(self) -> None:
        request = self.ask()
        with self.assertRaisesRegex(ApprovalError, "does not match"):
            self.approvals.check(request.id, sign(self.stranger, request.text()))

    def test_a_signature_for_another_purpose_or_text_approves_nothing(self) -> None:
        request, other = self.ask(), self.ask("b" * 40)
        with self.assertRaisesRegex(ApprovalError, "does not match"):  # signed for git, not for approvals
            self.approvals.check(request.id, sign(self.owner, request.text(), "git"))
        with self.assertRaisesRegex(ApprovalError, "does not match"):  # one field differs
            self.approvals.check(request.id, sign(self.owner, other.text()))
        with self.assertRaisesRegex(ApprovalError, "not an SSH signature"):
            self.approvals.check(request.id, b"yes")

    def test_an_expired_request_approves_nothing(self) -> None:
        request = self.ask()
        signature = sign(self.owner, request.text())
        self.now[0] += 3601
        with self.assertRaisesRegex(ApprovalError, "expired"):
            self.approvals.check(request.id, signature)

    def test_a_key_file_others_can_change_is_refused(self) -> None:
        request = self.ask()
        signature = sign(self.owner, request.text())
        self.signers.chmod(0o666)
        with self.assertRaisesRegex(ApprovalError, "changed by others"):
            self.approvals.check(request.id, signature)
        self.signers.chmod(0o644)
        self.host.chmod(0o777)
        self.addCleanup(self.host.chmod, 0o755)
        with self.assertRaisesRegex(ApprovalError, "folder"):
            self.approvals.check(request.id, signature)

    def test_no_owner_key_no_approvals(self) -> None:
        approvals = Approvals(self.ledger, None, clock=lambda: self.now[0])
        request = approvals.ask("rules", "merge", "o/r", "main", HEAD, ticket="o/r#1", what="x")
        with self.assertRaisesRegex(ApprovalError, "no owner key"):
            approvals.check(request.id, sign(self.owner, request.text()))

    def test_an_action_only_approves_its_own_kinds(self) -> None:
        with self.assertRaises(ApprovalError):
            self.approvals.ask("unconverged", "merge", "o/r", "main", HEAD, what="x")
        with self.assertRaises(ApprovalError):
            self.approvals.ask("rules", "resume", "o/r", "-", "waiting_human:-", what="x")

    def test_text_that_could_forge_another_line_is_refused(self) -> None:
        with self.assertRaisesRegex(ApprovalError, "cannot go into"):
            self.approvals.ask("rules", "merge", "o/r", "main\nsubject: " + "b" * 40, HEAD, what="x")

    def test_a_long_summary_is_cut_but_a_long_checklist_batch_is_refused(self) -> None:
        request = self.approvals.ask("rules", "merge", "o/r", "main", HEAD, ticket="o/r#1", what="w " * 400)
        self.assertEqual(300, len(request.what))
        shown = self.approvals.ask("rules", "checklist", "o/r", "-", "1 " + "d" * 64, what="c " * 1000)
        self.assertEqual(len(("c " * 1000).strip()), len(shown.what))  # signed in full
        with self.assertRaisesRegex(ApprovalError, "cannot go into"):
            self.approvals.ask("rules", "checklist", "o/r", "-", "1 " + "d" * 64, what="c " * 4000)

    def test_two_uses_at_the_same_time_only_one_wins(self) -> None:
        request = self.ask()
        checked = self.approvals.check(request.id, sign(self.owner, request.text()))
        wins: list[bool] = []

        def use() -> None:
            ledger = Ledger(self.ledger.path)
            try:
                wins.append(ledger.spend_once(f"approval:{checked.id}", None, {"action": "approval"}))
            finally:
                ledger.close()

        threads = [threading.Thread(target=use) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(wins), [False, False, False, True])

    def test_only_open_requests_are_listed(self) -> None:
        used, waiting, old = self.ask(), self.ask("b" * 40), self.ask("c" * 40)
        self.approvals.spend(self.approvals.request(used.id))
        self.now[0] += 1800
        fresh = self.ask("d" * 40)
        self.now[0] += 1801  # the first three expire
        self.assertEqual([r.id for r in self.approvals.open_requests()], [fresh.id])
        del waiting, old


if __name__ == "__main__":
    unittest.main()
