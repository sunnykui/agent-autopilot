from __future__ import annotations

import io
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from autopilot.gate.broker import Broker, OutcomeUnknown, Refused, ReviewPolicy, branch_of, revert_branch_of
from autopilot.gate.executor import Candidate, PatchRejected, PatchRules, Reason, WriteExecutor, is_protected
from autopilot.gate.mirror import GitError, Identity, Mirror
from autopilot.gate.rooms import collect_patch, stage_snapshot, stage_workspace
from autopilot.gate.text import closing_keyword
from autopilot.kernel.interfaces import ForgeRejected, IsolationError, PullRequest, Role
from autopilot.kernel.ledger import EventKind, IntentStatus, Ledger, Verdict
from autopilot.plugins.fakes import FakeForge
from autopilot.plugins.isolation_local import LocalIsolation

RULES = PatchRules(protected=(".github/**", ".autopilot/**", "*.pem"))

POLICY = ReviewPolicy(required_families=1, writer_family="fam-writer", questions=frozenset())
REPO = "owner/repo"


def git(cwd: Path, *args: str, stdin: bytes | None = None) -> bytes:
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(cwd),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
    }
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.hooksPath=/dev/null"]
    return subprocess.run(
        ["git", *identity, *args], cwd=cwd, input=stdin, capture_output=True, check=True, env=env
    ).stdout


class GateCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        # A working copy stands in for the workspace; the mirror is the gate's own bare repository.
        self.work = root / "work"
        self.work.mkdir()
        git(self.work, "init", "-q", "-b", "main")
        (self.work / "app.py").write_text("print('one')\n")
        (self.work / ".github").mkdir()
        (self.work / ".github" / "ci.yml").write_text("on: push\n")
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "base")
        self.base = git(self.work, "rev-parse", "HEAD").decode().strip()
        self.mirror = Mirror.init(root / "mirror.git")
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        self.now = [1000.0]
        self.ledger = Ledger(root / "ledger.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)
        self.ledger.create_ticket("t1", REPO)
        self.executor = WriteExecutor(
            self.mirror, self.ledger, RULES, Identity("gate", "gate@example.invalid"), clock=lambda: 1000.0
        )
        self.forge = FakeForge()
        self.broker = Broker(self.forge, self.ledger, max_reconcile_tries=2)

    def patch(self) -> bytes:
        """What the workspace would hand over: its changes as patch text."""
        git(self.work, "add", "-A")
        out = git(self.work, "diff", "--cached", "--binary", self.base)
        git(self.work, "reset", "-q", "--hard", self.base)
        git(self.work, "clean", "-qfdx")
        return out

    def accepted(self) -> Candidate:
        (self.work / "app.py").write_text("print('two')\n")
        return self.executor.accept_patch("t1", self.base, self.patch(), "change app")

    def reviewed(self) -> Candidate:
        candidate = self.accepted()
        self.ledger.record_evidence("t1", "review", candidate.head_sha, Verdict.PASS, family="fam-other")
        self.ledger.record_evidence("t1", "test_validity", candidate.head_sha, Verdict.PASS)
        return candidate


class ExecutorTest(GateCase):
    def assert_rejected(self, reason: Reason, message: str = "msg") -> PatchRejected:
        with self.assertRaises(PatchRejected) as caught:
            self.executor.accept_patch("t1", self.base, self.patch(), message)
        self.assertIs(caught.exception.reason, reason)
        decisions = self.ledger.events(kind=EventKind.GATE_DECISION, ticket_id="t1")
        self.assertEqual(decisions[-1].payload["reason"], reason.value)
        return caught.exception

    def test_good_patch_becomes_a_commit_by_the_gate(self) -> None:
        candidate = self.accepted()
        self.assertEqual(candidate.paths, ("app.py",))
        self.assertEqual(self.mirror.resolve(candidate.head_sha), candidate.head_sha)
        tar = tarfile.open(fileobj=io.BytesIO(self.mirror.snapshot(candidate.head_sha, max_bytes=10**6)))
        member = tar.extractfile("app.py")
        assert member is not None
        self.assertEqual(member.read(), b"print('two')\n")
        self.assertIs(self.ledger.latest_evidence("t1", candidate.head_sha)[("patch_gate", None)], Verdict.PASS)

    def test_protected_paths(self) -> None:
        for name in (".github/ci.yml", ".GitHub/extra.yml", ".autopilot/policy.yml", "keys/server.pem"):
            with self.subTest(name=name):
                target = self.work / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("changed\n")
                self.assertEqual(self.assert_rejected(Reason.PROTECTED_PATH).paths, (name,))

    def test_deleting_a_protected_file_is_also_refused(self) -> None:
        (self.work / ".github" / "ci.yml").unlink()
        self.assert_rejected(Reason.PROTECTED_PATH)

    def test_symlinks(self) -> None:
        for target in ("/etc/passwd", "../../outside", "../.git/config", ".github/ci.yml", "sub/../../x"):
            with self.subTest(target=target):
                (self.work / "link").symlink_to(target)
                self.assert_rejected(Reason.SYMLINK_ESCAPE)
        (self.work / "link").symlink_to("app.py")
        candidate = self.executor.accept_patch("t1", self.base, self.patch(), "msg")
        # The snapshot carries the link as a link; nothing was followed.
        tar = tarfile.open(fileobj=io.BytesIO(self.mirror.snapshot(candidate.head_sha, max_bytes=10**6)))
        self.assertTrue(tar.getmember("link").issym())

    def test_link_through_another_link_is_judged_on_where_it_really_lands(self) -> None:
        # Text-wise "d/../outside" stays inside; on disk "d" is the root, so it lands one level above.
        (self.work / "d").symlink_to(".")
        (self.work / "l").symlink_to("d/../outside")
        self.assertEqual(self.assert_rejected(Reason.SYMLINK_ESCAPE).paths, ("l",))
        # An existing, harmless link changes its landing when a directory on its way becomes a link.
        (self.work / "d").mkdir()
        (self.work / "d" / "keep").write_text("x\n")
        (self.work / "l").symlink_to("d/../app.py")
        base = self.executor.accept_patch("t1", self.base, self.patch(), "msg").head_sha
        git(self.work, "fetch", "-q", str(self.mirror.git_dir), f"refs/candidates/{base}")
        git(self.work, "reset", "-q", "--hard", base)
        (self.work / "d" / "keep").unlink()
        (self.work / "d").rmdir()
        (self.work / "d").symlink_to(".github")
        git(self.work, "add", "-A")
        patch = git(self.work, "diff", "--cached", "--binary", base)
        with self.assertRaises(PatchRejected) as caught:
            self.executor.accept_patch("t1", base, patch, "msg")
        self.assertIs(caught.exception.reason, Reason.SYMLINK_ESCAPE)
        self.assertEqual(set(caught.exception.paths), {"d", "l"})

    def test_new_link_onto_an_inherited_bad_link_is_refused(self) -> None:
        # The base already carries a link out of the repository (from before the gate existed).
        (self.work / "old").symlink_to("/etc")
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "inherited")
        base = git(self.work, "rev-parse", "HEAD").decode().strip()
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        for target in ("old", "old/", "./old", "old/passwd"):
            with self.subTest(target=target):
                (self.work / "fresh").symlink_to(target)
                git(self.work, "add", "-A")
                patch = git(self.work, "diff", "--cached", "--binary", base)
                git(self.work, "reset", "-q", "--hard", base)
                with self.assertRaises(PatchRejected) as caught:
                    self.executor.accept_patch("t1", base, patch, "msg")
                self.assertIs(caught.exception.reason, Reason.SYMLINK_ESCAPE)
                self.assertEqual(caught.exception.paths, ("fresh",))
        # The inherited link itself does not block an unrelated link.
        (self.work / "fine").symlink_to("app.py")
        git(self.work, "add", "-A")
        self.executor.accept_patch("t1", base, git(self.work, "diff", "--cached", "--binary", base), "msg")

    def test_hand_written_patch_cannot_reach_outside_the_repository(self) -> None:
        evil = (
            b"diff --git a/../outside b/../outside\nnew file mode 100644\n"
            b"--- /dev/null\n+++ b/../outside\n@@ -0,0 +1 @@\n+x\n"
        )
        with self.assertRaises(PatchRejected) as caught:
            self.executor.accept_patch("t1", self.base, evil, "msg")
        self.assertIs(caught.exception.reason, Reason.DOES_NOT_APPLY)

    def test_submodules_are_refused(self) -> None:
        git(self.work, "update-index", "--add", "--cacheinfo", f"160000,{self.base},vendored")
        out = git(self.work, "diff", "--cached", "--binary", self.base)
        git(self.work, "reset", "-q", "--hard", self.base)
        with self.assertRaises(PatchRejected) as caught:
            self.executor.accept_patch("t1", self.base, out, "msg")
        self.assertIn(caught.exception.reason, (Reason.BAD_MODE, Reason.DOES_NOT_APPLY))

    def test_secrets(self) -> None:
        samples = [
            "-----BEGIN RSA PRIVATE KEY-----",
            "key = 'AKIA" + "ABCDEFGHIJKLMNOP'",
            "token: ghp_" + "a" * 36,
            "fetch('https://user:hunter2pass@host.example/x')",
            "++ token: ghp_" + "b" * 36,  # in a diff this line starts with "+++", like a file header
            "\x00binary\x00 ghp_" + "c" * 36,  # git calls the file binary; it is scanned all the same
        ]
        for sample in samples:
            with self.subTest(sample=sample[:12]):
                (self.work / "conf.txt").write_text(sample + "\n")
                rejected = self.assert_rejected(Reason.SECRET)
                self.assertNotIn(sample, str(rejected))
        (self.work / "conf.txt").write_text("see https://example.com/docs and token: <your token>\n")
        self.executor.accept_patch("t1", self.base, self.patch(), "msg")

    def test_secret_that_was_already_there_does_not_block_other_edits(self) -> None:
        old = "token: ghp_" + "d" * 36
        (self.work / "legacy.txt").write_text(old + "\nline\n")
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "legacy")
        base = git(self.work, "rev-parse", "HEAD").decode().strip()
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        (self.work / "legacy.txt").write_text(old + "\nline changed\n")
        git(self.work, "add", "-A")
        patch = git(self.work, "diff", "--cached", "--binary", base)
        self.executor.accept_patch("t1", base, patch, "msg")
        # A second copy of the same line is an addition, even though the line itself is not new.
        (self.work / "legacy.txt").write_text(old + "\nline\n" + old + "\n")
        git(self.work, "add", "-A")
        patch = git(self.work, "diff", "--cached", "--binary", base)
        with self.assertRaises(PatchRejected) as caught:
            self.executor.accept_patch("t1", base, patch, "msg")
        self.assertIs(caught.exception.reason, Reason.SECRET)

    def test_second_secret_on_a_line_with_an_old_dummy_key_is_seen(self) -> None:
        dummy = "-----BEGIN PRIVATE KEY-----\\nAAAA\\n-----END PRIVATE KEY-----"
        old = '{"dummyKey": "' + dummy + '", "token": ""}'
        (self.work / "fixture.json").write_text(old + "\n")
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "fixture")
        base = git(self.work, "rev-parse", "HEAD").decode().strip()
        git(self.work, "push", "-q", str(self.mirror.git_dir), "main")
        (self.work / "fixture.json").write_text(old.replace('"token": ""', '"token": "ghp_' + "e" * 36 + '"') + "\n")
        git(self.work, "add", "-A")
        patch = git(self.work, "diff", "--cached", "--binary", base)
        with self.assertRaises(PatchRejected) as caught:
            self.executor.accept_patch("t1", base, patch, "msg")
        self.assertIs(caught.exception.reason, Reason.SECRET)

    def test_protected_globs_with_wildcards_and_zero_directories(self) -> None:
        self.assertTrue(is_protected("apps/api/secrets/prod.json", ["apps/*/secrets/**"]))
        self.assertTrue(is_protected("apps/api/secrets", ["apps/*/secrets/**"]))
        self.assertFalse(is_protected("apps/api/other/x", ["apps/*/secrets/**"]))
        self.assertTrue(is_protected("src/conf.yml", ["src/**/conf.yml"]))  # "**" may match no directory
        self.assertTrue(is_protected("src/a/b/conf.yml", ["src/**/conf.yml"]))
        self.assertFalse(is_protected("srcx/conf.yml", ["src/**/conf.yml"]))

    def test_patch_that_unpacks_into_a_huge_file_is_refused(self) -> None:
        (self.work / "zeros.bin").write_bytes(b"\0" * 8_000_000)  # compresses to a few kilobytes of patch
        patch = self.patch()
        self.assertLess(len(patch), 100_000)
        with self.assertRaises(PatchRejected) as caught:
            self.executor.accept_patch("t1", self.base, patch, "msg")
        self.assertIs(caught.exception.reason, Reason.TOO_LARGE)

    def test_paths_that_are_not_plain_text_are_refused_and_the_refusal_is_recorded(self) -> None:
        for name in (b"bad\xff.txt", b".github/bad\xff.yml", b"new\nline.txt"):
            with self.subTest(name=name):
                with open(os.path.join(os.fsencode(self.work), name), "wb") as handle:
                    handle.write(b"x\n")
                patch = self.patch()
                with self.assertRaises(PatchRejected) as caught:
                    self.executor.accept_patch("t1", self.base, patch, "msg")
                self.assertIs(caught.exception.reason, Reason.BAD_PATH)
                decisions = self.ledger.events(kind=EventKind.GATE_DECISION, ticket_id="t1")
                self.assertEqual(decisions[-1].payload["reason"], "bad_path")

    def test_snapshot_size_is_checked_before_anything_is_read(self) -> None:
        (self.work / "big.bin").write_bytes(b"x" * 400_000)
        for index in range(50):
            (self.work / f"empty{index}").write_text("")
        candidate = self.executor.accept_patch("t1", self.base, self.patch(), "msg")
        with self.assertRaises(GitError):
            self.mirror.snapshot(candidate.head_sha, max_bytes=300_000)
        with self.assertRaises(GitError):  # many empty files still cost archive space
            self.mirror.snapshot(candidate.head_sha, max_bytes=410_000)
        with self.assertRaises(GitError):
            self.mirror.snapshot(candidate.head_sha, max_bytes=10**7, max_entries=10)
        self.mirror.snapshot(candidate.head_sha, max_bytes=10**7)
        # What comes back never exceeds the limit, also for tiny trees (archives are padded).
        with self.assertRaises(GitError):
            self.mirror.snapshot(self.base, max_bytes=3000)
        self.assertLessEqual(len(self.mirror.snapshot(self.base, max_bytes=20_480)), 20_480)

    def test_limits_empty_and_message(self) -> None:
        self.assert_rejected(Reason.EMPTY)
        (self.work / "big.txt").write_text("x" * 3_000_000)
        self.assert_rejected(Reason.TOO_LARGE)
        for message in ("", "Fixes #12", "closes: owner/repo#3"):
            (self.work / "app.py").write_text("print('two')\n")
            self.assert_rejected(Reason.BAD_MESSAGE, message)

    def test_patch_for_another_base_does_not_apply(self) -> None:
        (self.work / "app.py").write_text("print('two')\n")
        text = self.patch().replace(b"print('one')", b"print('zero')")
        with self.assertRaises(PatchRejected) as caught:
            self.executor.accept_patch("t1", self.base, text, "msg")
        self.assertIs(caught.exception.reason, Reason.DOES_NOT_APPLY)

    def test_closing_keywords(self) -> None:
        for text in ("Fixes #1", "closes: o/r#3", "resolved GH-12", "fix https://example.com/o/r/pull/5"):
            self.assertTrue(closing_keyword(text), text)
        for text in ("Refs #5; fixes the parser", "closing remarks", "prefixes #3"):
            self.assertFalse(closing_keyword(text), text)

    def test_helpers(self) -> None:
        self.assertTrue(is_protected(".github", RULES.protected))
        self.assertFalse(is_protected(".githubx/a", RULES.protected))
        self.assertTrue(closing_keyword("This resolves https://example.com/o/r/issues/5"))
        self.assertFalse(closing_keyword("Refs #5; fixes the parser"))


class BrokerTest(GateCase):
    def test_push_needs_patch_gate_and_independent_review(self) -> None:
        candidate = self.accepted()
        with self.assertRaises(Refused):
            self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        # A pass from the writer's own family is not an independent review.
        self.ledger.record_evidence("t1", "review", candidate.head_sha, Verdict.PASS, family="fam-writer")
        with self.assertRaises(Refused):
            self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        self.ledger.record_evidence("t1", "review", candidate.head_sha, Verdict.PASS, family="fam-other")
        # Reviewed, but the local test check has not passed on this commit (SPEC §4.1).
        with self.assertRaises(Refused):
            self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        self.ledger.record_evidence("t1", "test_validity", candidate.head_sha, Verdict.FAIL)
        with self.assertRaises(Refused):
            self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        self.ledger.record_evidence("t1", "test_validity", candidate.head_sha, Verdict.PASS)
        # High risk needs more families.
        with self.assertRaises(Refused):
            self.broker.push(REPO, "agent/t1", candidate, ReviewPolicy(3, "fam-writer", frozenset()), generation=1)
        self.assertEqual(self.forge.writes, [])
        self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        self.assertEqual(self.forge.branch_head(REPO, "agent/t1"), candidate.head_sha)
        # A later failure of the test check on the same commit withdraws the permission.
        self.ledger.record_evidence("t1", "test_validity", candidate.head_sha, Verdict.FAIL)
        self.forge.branches.clear()
        with self.assertRaises(Refused):
            self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        self.assertEqual(self.forge.writes, [f"push {REPO} agent/t1 {candidate.head_sha}"])

    def test_commit_that_skipped_the_patch_gate_is_not_pushed(self) -> None:
        forged = Candidate("t1", self.base, self.base, ("app.py",))
        self.ledger.record_evidence("t1", "review", self.base, Verdict.PASS, family="fam-other")
        with self.assertRaises(Refused):
            self.broker.push(REPO, "agent/t1", forged, POLICY, generation=1)

    def test_evidence_only_counts_for_the_tickets_own_repository_and_branch(self) -> None:
        candidate = self.reviewed()
        self.ledger.create_ticket("t2", REPO)
        for repo, branch in (("other/repo", "agent/t1"), (REPO, "agent/t2"), (REPO, "agent/t1-x")):
            with self.subTest(repo=repo, branch=branch), self.assertRaises(Refused):
                self.broker.push(repo, branch, candidate, POLICY, generation=1)
        with self.assertRaises(Refused):
            self.broker.open_pull_request(
                "other/repo", "agent/t1", "main", ticket_id="t1", issue=7, title="t", summary="s", generation=1
            )
        self.assertEqual(self.forge.writes, [])
        self.assertRegex(branch_of("owner/name#12"), r"\Aagent/owner-name-12-[0-9a-f]{10}\Z")
        # Different tickets never share a branch, however long or similar their ids are.
        long = "o/" + "r" * 100
        names = {branch_of(t) for t in (f"{long}#1", f"{long}#2", "a/b#1", "a-b-1", "a.b.1", "t1")}
        self.assertEqual(len(names), 6)
        self.assertIn("agent/t1", names)
        self.assertTrue(all(len(name) <= 100 for name in names))

    def test_evidence_of_one_ticket_does_not_serve_another(self) -> None:
        candidate = self.reviewed()
        self.ledger.create_ticket("t2", REPO)
        borrowed = Candidate("t2", candidate.base_sha, candidate.head_sha, candidate.paths)
        with self.assertRaises(Refused):
            self.broker.push(REPO, "agent/t2", borrowed, POLICY, generation=1)
        self.assertEqual(self.forge.writes, [])

    def test_branch_names(self) -> None:
        for ticket in ("x\n", "a..b", "a.lock", "x.", "-", "a/b"):
            with self.subTest(ticket=ticket):
                self.assertRegex(branch_of(ticket), r"\Aagent/[A-Za-z0-9][A-Za-z0-9-]*\Z")
        self.ledger.create_ticket("x\n", REPO)
        with self.assertRaises(Refused):  # a caller-chosen spelling of the branch is not accepted
            self.broker.push(REPO, "agent/x\n", Candidate("x\n", self.base, self.base, ()), POLICY, generation=1)

    def test_only_agent_branches(self) -> None:
        candidate = self.reviewed()
        for branch in ("main", "agent/", "agent/../main", "refs/heads/main", "agent/a b", "Agent/x"):
            with self.subTest(branch=branch), self.assertRaises(Refused):
                self.broker.push(REPO, branch, candidate, POLICY, generation=1)
        self.assertEqual(self.forge.writes, [])

    def test_writer_requests_are_refused_and_logged(self) -> None:
        with self.assertRaises(Refused):
            self.broker.refuse_writer_request("t1", "merge")
        self.assertEqual(self.ledger.events(kind=EventKind.GATE_DECISION)[-1].payload["request"], "merge")

    def test_pull_request_text(self) -> None:
        candidate = self.reviewed()
        self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        with self.assertRaises(Refused):
            self.broker.open_pull_request(
                REPO, "agent/t1", "main", ticket_id="t1", issue=7, title="Fixes #7", summary="s", generation=1
            )
        pull = self.broker.open_pull_request(
            REPO,
            "agent/t1",
            "main",
            ticket_id="t1",
            issue=7,
            title="change app",
            summary="what changed",
            generation=1,
        )
        self.assertTrue(self.forge.bodies[(REPO, pull.number)].endswith("Refs #7"))
        again = self.broker.open_pull_request(
            REPO,
            "agent/t1",
            "main",
            ticket_id="t1",
            issue=7,
            title="change app",
            summary="what changed",
            generation=1,
        )
        self.assertEqual(again.number, pull.number)

    def test_a_pull_request_body_is_edited_only_when_its_text_changes(self) -> None:
        # An edit of a pull request starts another round of the repository's workflows on the same head, which
        # cancels the round of the push: an edit that writes the text already there is not sent at all.
        candidate = self.reviewed()
        self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)

        def publish(summary: str) -> None:
            self.broker.open_pull_request(REPO, "agent/t1", "main", ticket_id="t1", issue=7, title="change app",
                                          summary=summary, generation=1, refresh_body=True)  # fmt: skip

        publish("what changed")
        publish("what changed")
        self.assertEqual([w for w in self.forge.writes if w.startswith("edit")], [])
        publish("what changed, and why")
        self.assertEqual([w for w in self.forge.writes if w.startswith("edit")], [f"edit {REPO} #1"])
        self.assertIn("and why", self.forge.bodies[(REPO, 1)])

    def published(self) -> tuple[Candidate, int]:
        candidate = self.reviewed()
        self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        pull = self.broker.open_pull_request(
            REPO, "agent/t1", "main", ticket_id="t1", issue=7, title="change app", summary="s", generation=1
        )
        return candidate, pull.number

    def test_merge_needs_all_four_conditions_on_this_head(self) -> None:
        candidate, number = self.published()
        with self.assertRaises(Refused):
            self.broker.merge(REPO, number, "main", POLICY, ticket_id="t1", generation=1)
        self.ledger.record_evidence("t1", "checks", candidate.head_sha, Verdict.PASS)
        self.ledger.record_evidence("t1", "run_record", "another-head", Verdict.PASS)
        with self.assertRaises(Refused):
            self.broker.merge(REPO, number, "main", POLICY, ticket_id="t1", generation=1)
        self.ledger.record_evidence("t1", "run_record", candidate.head_sha, Verdict.PASS)
        # Everything is there, but for another target branch, another ticket, or a number that is not ours.
        self.ledger.create_ticket("t2", REPO)
        for base, ticket, pr in (("release", "t1", number), ("main", "t2", number), ("main", "t1", number + 1)):
            with self.subTest(base=base, ticket=ticket, pr=pr), self.assertRaises(Refused):
                self.broker.merge(REPO, pr, base, POLICY, ticket_id=ticket, generation=1)
        # Retargeted between the gate's look and the merge itself: the code host must refuse, not the gate's memory.
        seen = self.forge.pull_request
        self.forge.pull_request = lambda repo, n: PullRequest(n, "agent/t1", candidate.head_sha, False, "main")  # type: ignore[method-assign, assignment]
        self.forge.pulls[(REPO, number)] = PullRequest(number, "agent/t1", candidate.head_sha, False, "release")
        with self.assertRaises(Refused):
            self.broker.merge(REPO, number, "main", POLICY, ticket_id="t1", generation=1)
        self.assertFalse(self.forge.pulls[(REPO, number)].merged)
        self.forge.pull_request = seen  # type: ignore[method-assign]
        self.forge.pulls[(REPO, number)] = PullRequest(number, "agent/t1", candidate.head_sha, False, "main")
        self.broker.merge(REPO, number, "main", POLICY, ticket_id="t1", generation=1)
        self.assertTrue(self.forge.pulls[(REPO, number)].merged)

    def test_head_that_moved_after_the_evidence_is_not_merged(self) -> None:
        candidate, number = self.published()
        for kind in ("checks", "test_validity", "run_record"):
            self.ledger.record_evidence("t1", kind, candidate.head_sha, Verdict.PASS)
        self.forge.push(REPO, "agent/t1", "someone-else", expected_head=candidate.head_sha)
        with self.assertRaises(Refused):
            self.broker.merge(REPO, number, "main", POLICY, ticket_id="t1", generation=1)
        self.assertFalse(self.forge.pulls[(REPO, number)].merged)

    def test_remote_succeeded_but_gate_never_heard_back(self) -> None:
        """SPEC §4.3 acceptance case, for each kind of write: settle by asking the remote, never resend."""
        candidate = self.reviewed()
        self.forge.fail_next(after_effect=True)
        with self.assertRaises(OutcomeUnknown):
            self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        writes = list(self.forge.writes)
        with self.assertRaises(Exception):  # noqa: B017 - the same write cannot be issued again while unsettled
            self.ledger.prepare_intent("push", f"{REPO}:agent/t1", generation=1)
        self.assertEqual(set(self.broker.reconcile().values()), {IntentStatus.DONE})
        self.assertEqual(self.forge.writes, writes)

        self.forge.fail_next(after_effect=True)
        with self.assertRaises(OutcomeUnknown):
            self.broker.open_pull_request(
                REPO, "agent/t1", "main", ticket_id="t1", issue=7, title="t", summary="s", generation=1
            )
        self.assertEqual(set(self.broker.reconcile().values()), {IntentStatus.DONE})
        pull = self.forge.find_pull_request(REPO, "agent/t1")
        assert pull is not None

        self.forge.fail_next(after_effect=True)
        with self.assertRaises(OutcomeUnknown):
            self.broker.comment(REPO, pull.number, "status", ticket_id="t1", generation=1)
        self.assertEqual(set(self.broker.reconcile().values()), {IntentStatus.DONE})
        self.assertEqual(len(self.forge.comments(REPO, pull.number)), 1)

        for kind in ("checks", "test_validity", "run_record"):
            self.ledger.record_evidence("t1", kind, candidate.head_sha, Verdict.PASS)
        self.forge.fail_next(after_effect=True)
        with self.assertRaises(OutcomeUnknown):
            self.broker.merge(REPO, pull.number, "main", POLICY, ticket_id="t1", generation=1)
        self.assertEqual(set(self.broker.reconcile().values()), {IntentStatus.DONE})
        self.assertEqual(self.ledger.open_intents(), [])

    def test_merge_is_settled_by_its_own_pull_request_not_by_an_older_one_of_the_same_branch(self) -> None:
        candidate, first = self.published()
        for kind in ("checks", "run_record"):
            self.ledger.record_evidence("t1", kind, candidate.head_sha, Verdict.PASS)
        self.broker.merge(REPO, first, "main", POLICY, ticket_id="t1", generation=1)
        second = self.broker.open_pull_request(
            REPO, "agent/t1", "main", ticket_id="t1", issue=7, title="again", summary="s", generation=1
        ).number
        self.assertNotEqual(first, second)
        self.forge.fail_next(after_effect=False)  # the merge request never reaches the code host
        with self.assertRaises(OutcomeUnknown):
            self.broker.merge(REPO, second, "main", POLICY, ticket_id="t1", generation=1)
        self.now[0] += 120
        self.assertEqual(set(self.broker.reconcile().values()), {IntentStatus.FAILED})
        self.assertFalse(self.forge.pulls[(REPO, second)].merged)

    def test_comment_quoting_an_older_marker_is_still_recognised_as_sent(self) -> None:
        _, number = self.published()
        self.broker.comment(REPO, number, "first", ticket_id="t1", generation=1)
        quoted = self.forge.comments(REPO, number)[0]
        self.forge.fail_next(after_effect=True)
        with self.assertRaises(OutcomeUnknown):
            self.broker.comment(REPO, number, f"as said before:\n{quoted}", ticket_id="t1", generation=1)
        self.now[0] += 120
        self.assertEqual(set(self.broker.reconcile().values()), {IntentStatus.DONE})
        self.assertEqual(len(self.forge.comments(REPO, number)), 2)
        self.assertEqual(self.forge.comments(REPO, number)[1].count("<!-- op:"), 1)

    def test_comments_go_to_the_tickets_own_repository_only(self) -> None:
        with self.assertRaises(Refused):
            self.broker.comment("other/repo", 1, "hello", ticket_id="t1", generation=1)
        self.assertEqual(self.forge.writes, [])

    def test_pull_request_opened_then_closed_before_reconciliation_is_not_opened_twice(self) -> None:
        candidate = self.reviewed()
        self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        self.forge.fail_next(after_effect=True)
        with self.assertRaises(OutcomeUnknown):
            self.broker.open_pull_request(
                REPO, "agent/t1", "main", ticket_id="t1", issue=7, title="t", summary="s", generation=1
            )
        (key,) = self.forge.pulls
        self.forge.pulls[key] = PullRequest(key[1], "agent/t1", candidate.head_sha, True, "main")  # merged meanwhile
        self.now[0] += 120
        self.assertEqual(set(self.broker.reconcile().values()), {IntentStatus.DONE})

    def test_writes_of_other_kinds_are_left_to_their_own_reconciler(self) -> None:
        # Found in design review: the broker used to take every open intent, a deploy included, and hand it
        # to the owner as undecided.
        op = self.ledger.prepare_intent("deliver", "o/r:dev", generation=1, ticket_id=None, detail={"x": 1})
        self.ledger.begin_send(op)
        self.assertNotIn(op, self.broker.reconcile())
        self.assertIs(self.ledger.intent(op).status, IntentStatus.SENDING)

    def test_closing_an_issue_whose_answer_was_lost_is_found_closed(self) -> None:
        self.forge.fail_next(after_effect=True)
        with self.assertRaises(OutcomeUnknown):
            self.broker.close_issue(REPO, 7, ticket_id="t1", generation=1)
        self.assertEqual(set(self.broker.reconcile().values()), {IntentStatus.DONE})
        self.assertTrue(self.forge.issue_closed(REPO, 7))

    def test_reopening_an_issue_whose_answer_was_lost_is_found_open(self) -> None:
        self.forge.closed_issues.add((REPO, 7))
        self.forge.fail_next(after_effect=True)
        with self.assertRaises(OutcomeUnknown):
            self.broker.reopen_issue(REPO, 7, ticket_id="t1", generation=1)
        self.assertEqual(set(self.broker.reconcile().values()), {IntentStatus.DONE})
        self.assertFalse(self.forge.issue_closed(REPO, 7))
        with self.assertRaises(Refused):  # only the ticket's own repository
            self.broker.reopen_issue("other/repo", 7, ticket_id="t1", generation=1)

    def test_a_revert_is_pushed_only_with_the_pure_revert_check_on_that_commit(self) -> None:
        with self.assertRaises(Refused):
            self.broker.push_revert(REPO, "t1", "abc123", generation=1)
        self.ledger.record_evidence("t1", "pure_revert", "abc123", Verdict.PASS)
        self.broker.push_revert(REPO, "t1", "abc123", generation=1)
        self.assertEqual(self.forge.branch_head(REPO, revert_branch_of("t1")), "abc123")

    def test_one_intent_that_cannot_be_checked_does_not_block_the_others(self) -> None:
        candidate, number = self.published()
        self.forge.fail_next(after_effect=True)
        with self.assertRaises(OutcomeUnknown):
            self.broker.comment(REPO, number, "status", ticket_id="t1", generation=1)
        self.ledger.create_ticket("t2", REPO)
        other = Candidate("t2", candidate.base_sha, candidate.head_sha, candidate.paths)
        for kind, family in (("patch_gate", None), ("review", "fam-other"), ("test_validity", None)):
            self.ledger.record_evidence("t2", kind, candidate.head_sha, Verdict.PASS, family=family)
        self.forge.fail_next(after_effect=True)
        with self.assertRaises(OutcomeUnknown):
            self.broker.push(REPO, "agent/t2", other, POLICY, generation=1)
        self.forge.comments = lambda repo, number: (_ for _ in ()).throw(ForgeRejected("gone"))  # type: ignore[method-assign]
        settled = sorted(status.value for status in self.broker.reconcile().values())
        self.assertEqual(settled, ["done", "reconciling"])

    def test_write_that_did_not_happen_is_closed_and_can_be_issued_again(self) -> None:
        candidate = self.reviewed()
        self.forge.fail_next(after_effect=False)
        with self.assertRaises(OutcomeUnknown):
            self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        # The code host's reads can lag behind its writes: "not there" is not believed right away,
        # and waiting for it does not use up reconciliation attempts.
        for _ in range(5):
            self.assertEqual(set(self.broker.reconcile().values()), {IntentStatus.SENDING})
        self.now[0] += 61
        self.assertEqual(set(self.broker.reconcile().values()), {IntentStatus.FAILED})
        self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        self.assertEqual(self.forge.branch_head(REPO, "agent/t1"), candidate.head_sha)

    def test_undecidable_outcome_goes_to_the_owner_and_is_never_resent(self) -> None:
        candidate = self.reviewed()
        self.forge.fail_next(after_effect=True)
        with self.assertRaises(OutcomeUnknown):
            self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        # Someone else moved the branch meanwhile: neither "ours" nor "as before".
        self.forge.branches[(REPO, "agent/t1")] = "third-party"
        self.assertEqual(set(self.broker.reconcile().values()), {IntentStatus.RECONCILING})
        self.assertEqual(set(self.broker.reconcile().values()), {IntentStatus.NEEDS_HUMAN})
        with self.assertRaises(Exception):  # noqa: B017
            self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)

    def test_stale_generation_cannot_write(self) -> None:
        candidate = self.reviewed()
        self.ledger.advance_generation("cut-over")
        with self.assertRaises(Exception):  # noqa: B017
            self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        self.assertEqual(self.forge.writes, [])


class FlowTest(GateCase):
    """Snapshot into the work room, patch back out, through the gates, onto the code host."""

    def test_workspace_round_trip(self) -> None:
        rooms = LocalIsolation()
        work = rooms.open(Role.WORK)
        self.addCleanup(work.close)
        baseline = stage_workspace(work, self.mirror.snapshot(self.base, max_bytes=10**6))
        edit = "cd repo && echo \"print('three')\" > app.py && echo new > added.txt && ln -s app.py alias"
        self.assertEqual(work.run(["sh", "-c", edit], timeout_seconds=30).exit_code, 0)
        candidate = self.executor.accept_patch("t1", self.base, collect_patch(work, baseline), "change app")
        self.assertEqual(sorted(candidate.paths), ["added.txt", "alias", "app.py"])

        # The judging room sees exactly the candidate, and nothing of the writer's room.
        review = rooms.open(Role.REVIEW)
        self.addCleanup(review.close)
        stage_snapshot(review, self.mirror.snapshot(candidate.head_sha, max_bytes=10**6))
        seen = review.run(["sh", "-c", "cat repo/app.py; ls -a repo"], timeout_seconds=30).stdout.decode()
        self.assertIn("print('three')", seen)
        self.assertNotIn(".git\n", seen)

        self.ledger.record_evidence("t1", "review", candidate.head_sha, Verdict.PASS, family="fam-other")
        self.ledger.record_evidence("t1", "test_validity", candidate.head_sha, Verdict.PASS)
        self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        self.assertEqual(self.forge.branch_head(REPO, "agent/t1"), candidate.head_sha)

    def test_interpreter_caches_never_enter_the_patch(self) -> None:
        # Found on the testbed: the writer ran the tests and __pycache__/*.pyc rode along into the change.
        rooms = LocalIsolation()
        work = rooms.open(Role.WORK)
        self.addCleanup(work.close)
        baseline = stage_workspace(work, self.mirror.snapshot(self.base, max_bytes=10**6))
        edit = (
            "cd repo && echo \"print('three')\" > app.py && mkdir -p __pycache__ sub/__pycache__ .pytest_cache"
            " && echo x > __pycache__/app.cpython-312.pyc && echo x > sub/__pycache__/m.pyc && echo x > stray.pyc"
            " && echo x > .pytest_cache/v && git -c user.name=x -c user.email=x@invalid add -f __pycache__"
            " && git -c user.name=x -c user.email=x@invalid commit -qm cache"
        )
        self.assertEqual(work.run(["sh", "-c", edit], timeout_seconds=30).exit_code, 0)
        candidate = self.executor.accept_patch("t1", self.base, collect_patch(work, baseline), "change app")
        self.assertEqual(sorted(candidate.paths), ["app.py"])

    def test_writer_cannot_smuggle_protected_changes_or_history(self) -> None:
        rooms = LocalIsolation()
        work = rooms.open(Role.WORK)
        self.addCleanup(work.close)
        baseline = stage_workspace(work, self.mirror.snapshot(self.base, max_bytes=10**6))
        # The writer commits a protected edit on its own and then hands over a harmless-looking tree.
        tricks = (
            "cd repo && echo 'on: pull_request_target' > .github/ci.yml"
            " && git -c user.name=x -c user.email=x@invalid commit -qam sneaky"
            " && git config core.hooksPath /tmp/evil && echo ok > app.py"
        )
        self.assertEqual(work.run(["sh", "-c", tricks], timeout_seconds=30).exit_code, 0)
        # The patch is taken against the baseline the gate remembers, so the earlier commit is in it.
        with self.assertRaises(PatchRejected) as caught:
            self.executor.accept_patch("t1", self.base, collect_patch(work, baseline), "msg")
        self.assertIs(caught.exception.reason, Reason.PROTECTED_PATH)
        # A writer that destroys the baseline gets an error, not a silently smaller patch.
        work.run(["sh", "-c", "rm -rf repo/.git && cd repo && git init -q"], timeout_seconds=30)
        with self.assertRaises(IsolationError):
            collect_patch(work, baseline)

    def test_stage_workspace_base_patch_keeps_autopilot_base_for_diff_and_restore(self) -> None:
        rooms = LocalIsolation()
        r1_room = rooms.open(Role.WORK)
        self.addCleanup(r1_room.close)
        r1_base = stage_workspace(r1_room, self.mirror.snapshot(self.base, max_bytes=10**6))
        r1_edit = 'cd repo && echo "print(11)" > app.py && echo "extra = 1" > helper.py'
        self.assertEqual(r1_room.run(["sh", "-c", r1_edit], timeout_seconds=30).exit_code, 0)
        r1_cand = self.executor.accept_patch("t1", self.base, collect_patch(r1_room, r1_base), "round 1")

        r2_room = rooms.open(Role.WORK)
        self.addCleanup(r2_room.close)
        prior_patch = self.mirror.patch_between(
            self.mirror.tree_of(self.base), self.mirror.tree_of(r1_cand.head_sha)
        )
        r2_base = stage_workspace(
            r2_room, self.mirror.snapshot(self.base, max_bytes=10**6), base_patch=prior_patch
        )
        cum_diff = r2_room.run(["sh", "-c", "cd repo && git diff autopilot-base"], timeout_seconds=30).stdout.decode()
        self.assertIn("+print(11)", cum_diff)
        self.assertIn("+extra = 1", cum_diff)
        # Restore accidentally edited app.py byte-for-byte from autopilot-base while keeping helper.py updated.
        revert = "cd repo && git checkout autopilot-base -- app.py && echo 'extra = 2' > helper.py"
        self.assertEqual(r2_room.run(["sh", "-c", revert], timeout_seconds=30).exit_code, 0)
        r2_cand = self.executor.accept_patch("t1", r1_cand.head_sha, collect_patch(r2_room, r2_base), "round 2")
        changes = {c.path: c.status for c in self.mirror.changes(self.base, self.mirror.tree_of(r2_cand.head_sha))}
        self.assertEqual(changes, {"helper.py": "A"})

    def test_exec_room_is_exclusive(self) -> None:
        rooms = LocalIsolation()
        first = rooms.open(Role.EXEC)
        with self.assertRaises(Exception):  # noqa: B017
            rooms.open(Role.EXEC)
        first.close()
        rooms.open(Role.EXEC).close()


if __name__ == "__main__":
    unittest.main()
