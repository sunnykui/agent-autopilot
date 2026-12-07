"""What v1's patch gate and state store taught: a key body swapped under its header is a new key, a rename out of a
protected or high-risk folder still touches it, and a read-only look at the ledger changes nothing."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from autopilot.gate.executor import PatchRejected, Reason
from autopilot.gate.flow import is_high_risk
from autopilot.kernel.ledger import EventKind, Ledger, LedgerError, Verdict
from tests.test_gate import GateCase, git

KEY = "-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----\n"
OLD_BODY = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo="
NEW_BODY = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODk="


class PatchGateLessonsTest(GateCase):
    def commit(self, message: str) -> str:
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", message)
        base = git(self.work, "rev-parse", "HEAD").decode().strip()
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        return base

    def with_fixture(self) -> str:
        (self.work / "fixture.txt").write_text("# test fixture\n" + KEY.format(body=OLD_BODY) + "end\n")
        return self.commit("fixture")

    def try_patch(self, base: str, text: str) -> None:
        (self.work / "fixture.txt").write_text(text)
        git(self.work, "add", "-A")
        patch = git(self.work, "diff", "--cached", "--binary", base)
        git(self.work, "reset", "-q", "--hard", base)
        self.executor.accept_patch("t1", base, patch, "msg")

    def test_a_key_that_was_already_there_does_not_block_an_edit_next_to_it(self) -> None:
        base = self.with_fixture()
        self.try_patch(base, "# test fixture, edited\n" + KEY.format(body=OLD_BODY) + "end\n")

    def test_replacing_the_body_under_an_unchanged_header_is_a_new_key(self) -> None:
        base = self.with_fixture()
        with self.assertRaises(PatchRejected) as caught:
            self.try_patch(base, "# test fixture\n" + KEY.format(body=NEW_BODY) + "end\n")
        self.assertIs(caught.exception.reason, Reason.SECRET)
        self.assertNotIn(NEW_BODY, str(caught.exception))  # the finding never echoes the secret

    def test_a_second_copy_of_the_old_key_and_a_longer_body_are_new_too(self) -> None:
        base = self.with_fixture()
        for text in (
            "# test fixture\n" + KEY.format(body=OLD_BODY) * 2 + "end\n",
            "# test fixture\n" + KEY.format(body=OLD_BODY + "\n" + NEW_BODY) + "end\n",
        ):
            with self.subTest(text=text[:40]), self.assertRaises(PatchRejected) as caught:
                self.try_patch(base, text)
            self.assertIs(caught.exception.reason, Reason.SECRET)

    def test_a_key_block_without_its_end_marker_is_judged_by_what_follows_the_header(self) -> None:
        (self.work / "fixture.txt").write_text("-----BEGIN PRIVATE KEY-----\n" + OLD_BODY + "\n")
        base = self.commit("open block")
        with self.assertRaises(PatchRejected):  # more text after the header is part of the block: a changed block
            self.try_patch(base, "-----BEGIN PRIVATE KEY-----\n" + OLD_BODY + "\nmore text after\n")
        with self.assertRaises(PatchRejected):
            self.try_patch(base, "-----BEGIN PRIVATE KEY-----\n" + NEW_BODY + "\n")
        self.try_patch(base, "# comment above\n-----BEGIN PRIVATE KEY-----\n" + OLD_BODY + "\n")  # block untouched

    def test_moving_a_file_out_of_a_protected_folder_is_still_a_change_to_it(self) -> None:
        (self.work / ".github" / "extra.yml").write_text("on: push\n")
        base = self.commit("extra workflow")
        git(self.work, "mv", ".github/extra.yml", "docs_extra.yml")
        git(self.work, "add", "-A")
        patch = git(self.work, "diff", "--cached", "--binary", "-M", base)
        git(self.work, "reset", "-q", "--hard", base)
        with self.assertRaises(PatchRejected) as caught:
            self.executor.accept_patch("t1", base, patch, "msg")
        self.assertIs(caught.exception.reason, Reason.PROTECTED_PATH)
        self.assertEqual(caught.exception.paths, (".github/extra.yml",))  # the old path, though the new one is fine

    def test_moving_a_file_out_of_a_high_risk_folder_still_counts_as_touching_it(self) -> None:
        (self.work / "auth").mkdir()
        (self.work / "auth" / "level.py").write_text("LEVEL = 1\n")
        base = self.commit("auth")
        git(self.work, "mv", "auth/level.py", "level.py")
        git(self.work, "add", "-A")
        patch = git(self.work, "diff", "--cached", "--binary", "-M", base)
        git(self.work, "reset", "-q", "--hard", base)
        candidate = self.executor.accept_patch("t1", base, patch, "msg")
        self.assertEqual(sorted(candidate.paths), ["auth/level.py", "level.py"])  # both ends of the move
        self.assertTrue(is_high_risk(candidate.paths, ("auth",)))


class ReadOnlyLedgerTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "ledger.db"
        self.live = Ledger(self.path)  # the scheduler's own connection stays open, as in real life
        self.addCleanup(self.live.close)
        self.live.create_ticket("o/r#1", "o/r")

    def files(self) -> dict[str, tuple[int, float]]:
        stats = {name: os.stat(self.root / name) for name in sorted(os.listdir(self.root))}
        return {name: (st.st_size, st.st_mtime) for name, st in stats.items()}

    def test_a_read_only_open_reads_and_changes_nothing_on_disk(self) -> None:
        before = self.files()
        look = Ledger.open_readonly(self.path)
        self.addCleanup(look.close)
        self.assertEqual(look.tickets(), ["o/r#1"])
        self.assertEqual(look.ticket("o/r#1").state.value, "eligible")
        self.assertEqual(self.files(), before)  # not a file made, not a byte or a timestamp moved

    def test_every_kind_of_write_is_refused(self) -> None:
        look = Ledger.open_readonly(self.path)
        self.addCleanup(look.close)
        with self.assertRaises(LedgerError):
            look.create_ticket("o/r#2", "o/r")
        with self.assertRaises(LedgerError):
            look.record(EventKind.FACT, "o/r#1", {"x": 1})
        with self.assertRaises(LedgerError):
            look.record_evidence("o/r#1", "review", "h", Verdict.PASS, family="f")
        self.assertEqual(self.live.tickets(), ["o/r#1"])
        self.assertEqual(len(self.live.events()), len(look.events()))

    def test_a_missing_ledger_is_an_error_and_nothing_is_created(self) -> None:
        before = sorted(os.listdir(self.root))
        with self.assertRaises(LedgerError):
            Ledger.open_readonly(self.root / "absent.db")
        self.assertEqual(sorted(os.listdir(self.root)), before)


if __name__ == "__main__":
    unittest.main()
