from __future__ import annotations

import io
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from autopilot.gate.broker import Broker, OutcomeUnknown, Refused, ReviewPolicy
from autopilot.gate.executor import Candidate, PatchRejected, PatchRules, Reason, WriteExecutor, is_protected
from autopilot.gate.mirror import Identity, Mirror
from autopilot.gate.rooms import collect_patch, stage_snapshot, stage_workspace
from autopilot.gate.text import closing_keyword
from autopilot.kernel.interfaces import IsolationError, Role
from autopilot.kernel.ledger import EventKind, IntentStatus, Ledger, Verdict
from autopilot.plugins.fakes import FakeForge
from autopilot.plugins.isolation_local import LocalIsolation

RULES = PatchRules(protected=(".github/**", ".autopilot/**", "*.pem"))
POLICY = ReviewPolicy(required_families=1, writer_family="fam-writer")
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
        self.ledger = Ledger(root / "ledger.db", clock=lambda: 1000.0)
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
        ]
        for sample in samples:
            with self.subTest(sample=sample[:12]):
                (self.work / "conf.txt").write_text(sample + "\n")
                rejected = self.assert_rejected(Reason.SECRET)
                self.assertNotIn(sample, str(rejected))
        (self.work / "conf.txt").write_text("see https://example.com/docs and token: <your token>\n")
        self.executor.accept_patch("t1", self.base, self.patch(), "msg")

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
        self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        self.assertEqual(self.forge.branch_head(REPO, "agent/t1"), candidate.head_sha)
        # High risk needs two families.
        with self.assertRaises(Refused):
            self.broker.push(REPO, "agent/t2", candidate, ReviewPolicy(3, "fam-writer"), generation=1)
        self.assertEqual(self.forge.writes, [f"push {REPO} agent/t1 {candidate.head_sha}"])

    def test_commit_that_skipped_the_patch_gate_is_not_pushed(self) -> None:
        forged = Candidate("t1", self.base, self.base, ("app.py",))
        self.ledger.record_evidence("t1", "review", self.base, Verdict.PASS, family="fam-other")
        with self.assertRaises(Refused):
            self.broker.push(REPO, "agent/t1", forged, POLICY, generation=1)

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

    def published(self) -> tuple[Candidate, int]:
        candidate = self.reviewed()
        self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        pull = self.broker.open_pull_request(
            REPO, "agent/t1", "main", ticket_id="t1", issue=7, title="change app", summary="s", generation=1
        )
        return candidate, pull.number

    def test_merge_needs_all_four_conditions_on_this_head(self) -> None:
        candidate, number = self.published()
        pull = self.forge.pulls[(REPO, number)]
        for kind in ("checks", "test_validity"):
            self.ledger.record_evidence("t1", kind, candidate.head_sha, Verdict.PASS)
        with self.assertRaises(Refused):
            self.broker.merge(REPO, pull, POLICY, ticket_id="t1", generation=1)
        self.ledger.record_evidence("t1", "run_record", "another-head", Verdict.PASS)
        with self.assertRaises(Refused):
            self.broker.merge(REPO, pull, POLICY, ticket_id="t1", generation=1)
        self.ledger.record_evidence("t1", "run_record", candidate.head_sha, Verdict.PASS)
        self.broker.merge(REPO, pull, POLICY, ticket_id="t1", generation=1)
        self.assertTrue(self.forge.pulls[(REPO, number)].merged)

    def test_head_that_moved_after_the_evidence_is_not_merged(self) -> None:
        candidate, number = self.published()
        for kind in ("checks", "test_validity", "run_record"):
            self.ledger.record_evidence("t1", kind, candidate.head_sha, Verdict.PASS)
        stale = self.forge.pulls[(REPO, number)]
        self.forge.push(REPO, "agent/t1", "someone-else", expected_head=candidate.head_sha)
        with self.assertRaises(Refused):
            self.broker.merge(REPO, stale, POLICY, ticket_id="t1", generation=1)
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
            self.broker.merge(REPO, pull, POLICY, ticket_id="t1", generation=1)
        self.assertEqual(set(self.broker.reconcile().values()), {IntentStatus.DONE})
        self.assertEqual(self.ledger.open_intents(), [])

    def test_write_that_did_not_happen_is_closed_and_can_be_issued_again(self) -> None:
        candidate = self.reviewed()
        self.forge.fail_next(after_effect=False)
        with self.assertRaises(OutcomeUnknown):
            self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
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
        self.broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        self.assertEqual(self.forge.branch_head(REPO, "agent/t1"), candidate.head_sha)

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

    def test_exec_room_is_exclusive(self) -> None:
        rooms = LocalIsolation()
        first = rooms.open(Role.EXEC)
        with self.assertRaises(Exception):  # noqa: B017
            rooms.open(Role.EXEC)
        first.close()
        rooms.open(Role.EXEC).close()


if __name__ == "__main__":
    unittest.main()
