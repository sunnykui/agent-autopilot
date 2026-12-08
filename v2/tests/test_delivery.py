"""Delivery from the main branch to verified production, with a real git history and in-memory targets."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from unittest import mock

from autopilot.gate.broker import Broker
from autopilot.gate.delivery import Delivery, DeliveryConfig, Target, repo_id, target_id
from autopilot.gate.features import Feature, FeatureMapError, parse
from autopilot.gate.mirror import Identity, Mirror
from autopilot.gate.verify import Environment, TemplateRefused, check_template
from autopilot.kernel.interfaces import (
    CheckState,
    DeliveryUnavailable,
    Outcome,
    PullRequest,
    TargetVersion,
    VerifyResult,
)
from autopilot.kernel.ledger import EventKind, IntentStatus, Ledger
from autopilot.kernel.states import State
from autopilot.plugins.fakes import FakeBuilder, FakeDelivery, FakeForge, FakeNotifier

REPO = "o/r"
FEATURE = 'name = "{name}"\npaths = ["{path}"]\ndev = "e2e/{name}.py"\nbaseline = {baseline}\nprod = {{ template = "http_expect", path = "/{name}", status = 200, contains = "ok" }}\n'


def git(cwd: Path, *args: str) -> str:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(cwd), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    return subprocess.run(["git", *who, *args], cwd=cwd, env=env, capture_output=True, check=True).stdout.decode().strip()


@dataclass
class StubVerifier:
    """Each feature passes unless listed in ``fail`` / ``unsure`` for that environment. Production answers carry
    the digest the target serves (or ``served`` when set)."""

    delivery: FakeDelivery
    fail: dict[str, set[str]] = field(default_factory=dict)
    unsure: dict[str, set[str]] = field(default_factory=dict)
    served: str | None = None
    runs: list[tuple[str, str, tuple[str, ...]]] = field(default_factory=list)

    def _result(self, env: str, feature: Feature, served: str | None) -> VerifyResult:
        if feature.name in self.fail.get(env, set()):
            return VerifyResult(Outcome.FAIL, served, f"{feature.name} broke")
        if feature.name in self.unsure.get(env, set()):
            return VerifyResult(Outcome.INCONCLUSIVE, served, "cannot tell")
        return VerifyResult(Outcome.PASS, served, "ok")

    def dev(self, features: Sequence[Feature], sha: str, environment: Environment) -> dict[str, VerifyResult]:
        self.runs.append(("dev", sha, tuple(f.name for f in features)))
        return {f.name: self._result("dev", f, None) for f in features}

    def prod(self, features: Sequence[Feature], environment: Environment) -> dict[str, VerifyResult]:
        served = self.served or self.delivery.serving.get("prod")
        self.runs.append(("prod", str(served), tuple(f.name for f in features)))
        return {f.name: self._result("prod", f, served) for f in features if f.prod_template}


@dataclass
class MergingForge(FakeForge):
    """Merging a pull request fast-forwards the source repository's main branch to its head (like a revert)."""

    mirror_dir: Path | None = None

    def merge(self, repo: str, number: int, *, expected_head: str, expected_base: str) -> str:
        super().merge(repo, number, expected_head=expected_head, expected_base=expected_base)
        source = self.sources[repo]
        git(source, "fetch", "-q", str(self.mirror_dir), expected_head)
        git(source, "update-ref", "refs/heads/main", expected_head)
        pull = self.pulls[(repo, number)]
        self.pulls[(repo, number)] = PullRequest(number, pull.head_branch, pull.head_sha, True, pull.base_branch,
                                                 expected_head)
        self.branches[(repo, "main")] = expected_head
        return expected_head


class DeliveryTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.origin = root / "origin"
        self.origin.mkdir()
        git(self.origin, "init", "-q", "-b", "main")
        self.write({
            "a.py": "A = 1\n", "b.py": "B = 1\n", "migrations/.keep": "",
            ".autopilot/features/health.toml": FEATURE.format(name="health", path="app.py", baseline="true"),
            ".autopilot/features/fa.toml": FEATURE.format(name="fa", path="a.py", baseline="false"),
            ".autopilot/features/fb.toml": FEATURE.format(name="fb", path="b.py", baseline="false"),
        })
        self.base = self.commit("base")
        self.now = [1000.0]
        self.ledger = Ledger(root / "ledger.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)
        self.mirror = Mirror.init(root / "mirror.git")
        self.forge = MergingForge(sources={REPO: self.origin}, mirror_dir=self.mirror.git_dir)
        self.targets = FakeDelivery()
        self.verifier = StubVerifier(self.targets)
        self.notifier = FakeNotifier()
        self.builder = FakeBuilder()
        self.broker = Broker(self.forge, self.ledger, settle_seconds=0)
        self.cfg = DeliveryConfig(
            repo=REPO, base_branch="main", builder=self.builder, driver=self.targets, migration_dirs=("migrations",),
            targets=(Target("dev", Environment("dev", "dev", "http://dev"), converge_seconds=60),
                     Target("prod", Environment("prod", "prod", "http://prod", version_header="X-Digest"),
                            converge_seconds=60)),
            inconclusive_retry_seconds=60, inconclusive_limit_seconds=600, settle_seconds=0,
        )
        self.delivery = Delivery(
            ledger=self.ledger, forge=self.forge, broker=self.broker, mirrors=lambda repo: self.mirror,
            verifiers=lambda repo: self.verifier, repos={REPO: self.cfg}, notifier=self.notifier,
            identity=Identity("gate", "g@example.invalid"), clock=lambda: self.now[0],
        )
        self.tickets = 0

    # -- helpers --------------------------------------------------------------

    def write(self, files: dict[str, str]) -> None:
        for name, text in files.items():
            path = self.origin / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)

    def commit(self, message: str) -> str:
        git(self.origin, "add", "-A")
        git(self.origin, "commit", "-q", "-m", message)
        sha = git(self.origin, "rev-parse", "HEAD")
        if hasattr(self, "forge"):
            self.forge.branches[(REPO, "main")] = sha
        return sha

    def merged_ticket(self, files: dict[str, str]) -> tuple[str, str]:
        """A ticket of this gate whose change landed on main (as the ticket flow leaves it)."""
        self.tickets += 1
        ticket = f"{REPO}#{self.tickets}"
        self.ledger.create_ticket(ticket, REPO)
        for state in (State.CLAIMED, State.RUNNING, State.PUBLISHED, State.ENQUEUED, State.MERGED):
            self.ledger.move_ticket(ticket, state, reason="test", slot_limit=5)
        self.write(files)
        sha = self.commit(f"ticket {self.tickets}")
        self.ledger.record(EventKind.FACT, ticket, {"issue": self.tickets, "merge_sha": sha, "pull": 100 + self.tickets})
        return ticket, sha

    def passes(self, count: int = 1, step: float = 1.0) -> None:
        for _ in range(count):
            self.now[0] += step
            self.delivery.run_once()

    def facts(self, target: str) -> dict[str, object]:
        return self.ledger.facts(target_id(REPO, target))

    def state(self, ticket: str) -> State:
        return self.ledger.ticket(ticket).state

    def freezes(self, target: str) -> set[str]:
        freezes = self.facts(target).get("freezes")
        return set(freezes) if isinstance(freezes, dict) else set()

    def deliver_fully(self) -> None:
        self.passes(4)

    # -- the main line ----------------------------------------------------------

    def test_merge_to_verified_production_closes_the_issue(self) -> None:
        ticket, sha = self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.assertEqual(self.targets.targets["dev"], TargetVersion(f"d-{sha}", 1))
        self.assertEqual(self.targets.targets["prod"], TargetVersion(f"d-{sha}", 1))
        self.assertEqual(self.state(ticket), State.CLOSED)
        self.assertIn((REPO, 1), self.forge.closed_issues)
        # Dev ran the whole map; production ran its signed checks (first release: everything).
        self.assertEqual(self.verifier.runs[0], ("dev", sha, ("fa", "fb", "health")))
        self.assertEqual(self.verifier.runs[1][0], "prod")

    def test_landed_names_the_commit_the_first_target_verified_for_acceptance_to_watch(self) -> None:
        self.assertEqual(self.delivery.landed(REPO), "")
        ticket, sha = self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.assertEqual(self.delivery.landed(REPO), sha)
        self.assertEqual(self.delivery.landed("o/unknown"), "")

    def test_a_ticket_whose_failed_acceptance_waits_for_a_slot_is_not_carried_on_to_closed(self) -> None:
        ticket, sha = self.merged_ticket({"a.py": "A = 2\n"})
        self.ledger.record(EventKind.FACT, ticket, {"fix_forward_wait": "the live check failed"})
        self.deliver_fully()
        self.assertEqual(self.state(ticket), State.MERGED)  # the pending fix is not lost to a close
        self.assertNotIn((REPO, 1), self.forge.closed_issues)
        self.ledger.record(EventKind.FACT, ticket, {"fix_forward_wait": ""})
        self.deliver_fully()
        self.assertEqual(self.state(ticket), State.CLOSED)

    def test_production_checks_only_what_changed_plus_the_baseline(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.merged_ticket({"b.py": "B = 2\n"})
        self.verifier.runs.clear()
        self.deliver_fully()
        prod = [run for run in self.verifier.runs if run[0] == "prod"]
        self.assertEqual(prod[-1][2], ("fb", "health"))

    def test_a_deploy_accepted_before_the_gate_crashed_is_verified_not_lost(self) -> None:
        # Drill: the remote accepted the write, the gate never heard back (SPEC §4.3, §9 step 5).
        ticket, sha = self.merged_ticket({"a.py": "A = 2\n"})
        self.targets.crash_after_write = True
        self.passes(1)
        intents = [i for i in self.ledger.unresolved_intents() if i.kind == "deliver"]
        self.assertEqual([i.status for i in intents], [IntentStatus.SENDING])
        self.deliver_fully()
        self.assertEqual(self.ledger.intent(intents[0].op_id).status, IntentStatus.DONE)
        self.assertEqual(self.targets.writes.count(("dev", f"d-{sha}")), 1)  # never sent twice
        self.assertEqual(self.state(ticket), State.CLOSED)

    # -- failures -----------------------------------------------------------------

    def test_a_clear_failure_rolls_back_withdraws_the_ticket_and_gives_it_a_new_attempt(self) -> None:
        first, _ = self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        bad, bad_sha = self.merged_ticket({"b.py": "B = 'broken'\n"})
        self.verifier.fail = {"dev": {"fb"}}
        self.passes(1)
        good = self.facts("dev")["verified"]
        self.assertEqual(self.state(bad), State.ROLLED_BACK)
        self.assertIn(f"d-{bad_sha}", self.facts("dev")["failed"])  # type: ignore[arg-type]
        self.assertIn("withdrawing", self.delivery.merge_hold(REPO))  # merges wait meanwhile (SPEC §6.2)
        self.passes(1)  # rollback converges; the revert is built and pushed
        self.assertEqual(self.targets.targets["dev"].digest, good["digest"])  # type: ignore[index]
        self.assertEqual(self.state(bad), State.REVERTING)
        revert = self.ledger.facts(repo_id(REPO))["revert"]
        assert isinstance(revert, dict)
        self.assertEqual(self.mirror.tree_of(revert["head"]), self.mirror.tree_of(revert["onto"] + "~1"))
        self.forge.checks[(REPO, revert["head"])] = CheckState.PASSED
        self.verifier.fail = {}
        self.passes(3)
        self.assertEqual(self.state(bad), State.RUNNING)
        self.assertEqual(self.delivery.merge_hold(REPO), "")
        facts = self.ledger.facts(bad)
        self.assertEqual((facts["merge_sha"], facts["head"], facts["reverts"]), ("", "", 1))
        self.assertIn("taken back out", str(facts["feedback"]))
        self.assertEqual(self.state(first), State.CLOSED)

    def test_partial_failure_in_production_rolls_back_the_batch_and_promotes_the_rest(self) -> None:
        # Drill: two tickets in one production batch, one of them fails there (SPEC §6.3).
        self.merged_ticket({"app.py": "x = 0\n"})
        self.deliver_fully()
        verified = self.facts("prod")["verified"]
        good, _ = self.merged_ticket({"a.py": "A = 2\n"})
        bad, _ = self.merged_ticket({"b.py": "B = 'broken'\n"})
        self.verifier.fail = {"prod": {"fb"}}
        self.passes(3)
        self.assertIn(self.state(bad), (State.ROLLED_BACK, State.REVERTING))
        self.passes(1)
        self.assertEqual(self.targets.targets["prod"].digest, verified["digest"])  # type: ignore[index]
        self.assertEqual(self.state(good), State.VERIFIED)  # verified on Dev, not closed: production failed
        revert = self.ledger.facts(repo_id(REPO))["revert"]
        assert isinstance(revert, dict)
        self.forge.checks[(REPO, revert["head"])] = CheckState.PASSED
        self.verifier.fail = {}
        self.passes(6)
        self.assertEqual(self.state(good), State.CLOSED)  # promoted on the digest without the failed change
        self.assertEqual(self.state(bad), State.RUNNING)
        prod_sha = self.facts("prod")["verified"]["sha"]  # type: ignore[index]
        self.assertEqual(git(self.origin, "show", f"{prod_sha}:b.py"), "B = 1")

    def test_a_rollback_that_raced_with_someone_else_is_not_written(self) -> None:
        # Drill: someone deploys between the gate's release and its rollback (SPEC §6.3).
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.merged_ticket({"b.py": "B = 2\n"})
        self.targets.stuck.add("dev")  # never converges, so the gate will roll back
        self.passes(1)
        self.now[0] += 61
        self.targets.targets["dev"] = TargetVersion("someone-elses", 9)  # the race
        writes = list(self.targets.writes)
        self.delivery.run_once()
        self.assertEqual(self.targets.writes, writes)  # nothing written over their version
        self.assertEqual(self.targets.targets["dev"], TargetVersion("someone-elses", 9))
        self.assertIn("outside", self.freezes("dev"))
        self.assertTrue(any("frozen" in n.title for n in self.notifier.sent))

    def test_a_version_nobody_wrote_freezes_until_the_owner_adopts_it(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.targets.targets["dev"] = TargetVersion("hotfix", 7)
        self.merged_ticket({"b.py": "B = 2\n"})
        self.passes(2)
        self.assertIn("outside", self.freezes("dev"))
        self.assertNotIn(("dev", "hotfix"), self.targets.writes)
        self.delivery.release(REPO, "dev", "outside", adopt=True)
        self.passes(3)
        self.assertEqual(self.freezes("dev"), set())
        self.assertEqual(self.facts("dev")["verified"]["generation"], 8)  # type: ignore[index]

    def test_adopting_an_unknown_production_version_never_takes_production_backwards(self) -> None:
        # Found in the step-5 drill: after the owner adopted a hand-deployed production version the gate
        # could not place, the next pass "promoted" Dev's last verified version over it, an older one.
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.targets.targets["prod"] = TargetVersion("hotfix", 7)
        self.passes(1)
        self.assertIn("outside", self.freezes("prod"))
        self.delivery.release(REPO, "prod", "outside", adopt=True)
        writes = list(self.targets.writes)
        self.passes(3)
        self.assertEqual(self.targets.writes, writes)  # nothing older is written over the adopted version
        self.assertEqual(self.targets.targets["prod"], TargetVersion("hotfix", 7))
        # What Dev verifies after the adoption is promoted as usual.
        _, sha = self.merged_ticket({"b.py": "B = 2\n"})
        self.deliver_fully()
        self.assertEqual(self.targets.targets["prod"].digest, f"d-{sha}")

    def test_adopting_a_version_the_gate_built_recovers_its_commit(self) -> None:
        _, sha = self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.targets.targets["prod"] = TargetVersion("hotfix", 7)
        self.passes(1)
        self.delivery.release(REPO, "prod", "outside", adopt=True)
        self.assertEqual(self.facts("prod")["known"]["sha"], "")  # type: ignore[index]  # nobody knows what "hotfix" holds
        self.targets.targets["prod"] = TargetVersion(f"d-{sha}", 8)  # someone puts Dev's version back by hand
        self.passes(1)
        self.assertIn("outside", self.freezes("prod"))
        self.delivery.release(REPO, "prod", "outside", adopt=True)
        self.assertEqual(self.facts("prod")["known"]["sha"], sha)  # type: ignore[index]

    # -- found by the step-5 two-family review ----------------------------------

    def test_a_crash_right_after_a_failure_is_recorded_still_rolls_back_and_withdraws(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        good = self.facts("dev")["verified"]
        bad, bad_sha = self.merged_ticket({"b.py": "B = 'broken'\n"})
        self.verifier.fail = {"dev": {"fb"}}
        real = self.delivery._after_failure

        def die(*args: object, **kwargs: object) -> None:
            raise SystemExit("the gate died here")

        self.delivery._after_failure = die  # type: ignore[method-assign]
        with self.assertRaises(SystemExit):
            self.passes(1)
        self.assertEqual(self.facts("dev")["batch"]["phase"], "failed")  # type: ignore[index]
        self.delivery._after_failure = real  # type: ignore[method-assign]
        self.passes(2)
        self.assertEqual(self.targets.targets["dev"].digest, good["digest"])  # type: ignore[index]
        self.assertIn(self.state(bad), (State.ROLLED_BACK, State.REVERTING))
        self.assertIn(f"d-{bad_sha}", self.facts("dev")["failed"])  # type: ignore[arg-type]

    def test_a_revert_that_fails_its_checks_goes_to_the_owner_and_releases_cleanly(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        bad, _ = self.merged_ticket({"b.py": "B = 'broken'\n"})
        self.verifier.fail = {"dev": {"fb"}}
        self.passes(2)
        revert = self.ledger.facts(repo_id(REPO))["revert"]
        assert isinstance(revert, dict)
        self.forge.checks[(REPO, revert["head"])] = CheckState.FAILED
        self.passes(1)
        self.assertEqual(self.state(bad), State.WAITING_HUMAN)
        self.assertIn("unclear", self.freezes("dev"))
        self.assertNotEqual(self.delivery.merge_hold(REPO), "")
        self.delivery.release(REPO, "dev", "unclear")
        self.assertEqual(self.delivery.merge_hold(REPO), "")  # nothing left behind holding merges

    def test_one_target_in_trouble_does_not_stop_the_others(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.targets.stuck.add("prod")
        self.passes(2)  # Dev verified; production written but not serving it yet
        self.assertIsNone(self.facts("prod").get("verified"))
        self.targets.stuck.discard("prod")

        def broken(*args: object, **kwargs: object) -> str:
            raise RuntimeError("builder lost its disk")

        self.builder.build = broken  # type: ignore[method-assign]
        self.merged_ticket({"b.py": "B = 2\n"})  # Dev now needs a build, which fails every pass
        self.passes(3)
        self.assertIsNotNone(self.facts("prod")["verified"])
        self.assertTrue(any("delivery fault" in n.title for n in self.notifier.sent))

    def test_a_write_that_keeps_failing_freezes_and_tells_the_owner(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})

        def refuse(*args: object, **kwargs: object) -> None:
            raise DeliveryUnavailable("permission denied")

        self.targets.write = refuse  # type: ignore[method-assign]
        self.passes(8)
        self.assertIn("write", self.freezes("dev"))
        self.assertIsNone(self.facts("dev").get("batch"))

    def test_a_migration_the_owner_applied_early_is_not_a_dead_end(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.merged_ticket({"a.py": "A = 3\n"})
        self.write({"migrations/0001_add.sql": "ALTER TABLE t ADD c INT;\n"})
        migration = self.commit("owner: migration")
        # The owner applied it right after merging, before the gate released the code before it.
        self.targets.migrations["dev"] = frozenset({"0001_add.sql"})
        self.passes(3)
        self.assertNotIn("migration-ahead", self.freezes("dev"))
        self.assertEqual(self.facts("dev")["verified"]["sha"], migration)  # type: ignore[index]

    def test_production_gets_the_artifact_dev_verified_or_nothing(self) -> None:
        real = self.builder.build

        def rebuild(repo: str, sha: str) -> str:  # a different artifact once Dev has verified the first
            return real(repo, sha) if not self.facts("dev").get("verified") else f"x-{sha}"

        self.builder.build = rebuild  # type: ignore[method-assign]
        self.merged_ticket({"a.py": "A = 2\n"})
        self.passes(3)
        self.assertIn("artifact", self.freezes("prod"))
        self.assertNotIn("prod", [t for t, _ in self.targets.writes])

    def test_production_without_a_signed_baseline_check_is_never_released(self) -> None:
        (self.origin / ".autopilot/features/health.toml").write_text(
            FEATURE.format(name="health", path="app.py", baseline="false")
        )
        self.merged_ticket({"a.py": "A = 2\n"})
        self.passes(4)
        self.assertIsNotNone(self.facts("dev")["verified"])
        self.assertNotIn("prod", [t for t, _ in self.targets.writes])
        self.assertTrue(any("waits for production checks" in n.title for n in self.notifier.sent))

    def test_an_approved_release_applies_only_while_what_was_approved_still_holds(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.targets.targets["dev"] = TargetVersion("hotfix", 7)
        self.passes(1)
        approved = self.delivery.release_subject(REPO, "dev", "outside", adopt=True)
        self.assertTrue(approved.endswith(" hotfix@7"))
        self.targets.targets["dev"] = TargetVersion("hotfix-2", 8)  # it changed again after the owner looked
        with self.assertRaisesRegex(KeyError, "moved since the approval"):
            self.delivery.release(REPO, "dev", "outside", adopt=True, subject=approved)
        self.assertIn("outside", self.freezes("dev"))
        current = self.delivery.release_subject(REPO, "dev", "outside", adopt=True)
        self.delivery.release(REPO, "dev", "outside", adopt=True, subject=current, approval="r2")
        self.assertNotIn("outside", self.freezes("dev"))
        self.assertEqual(self.facts("dev")["known"]["digest"], "hotfix-2")  # type: ignore[index]

    def test_an_approval_for_one_freeze_does_not_lift_the_next_one(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.targets.targets["dev"] = TargetVersion("hotfix", 7)
        self.passes(1)
        approved = self.delivery.release_subject(REPO, "dev", "outside")
        self.delivery.release(REPO, "dev", "outside")  # lifted some other way
        self.targets.targets["dev"] = TargetVersion("hotfix", 9)  # and frozen again, same reason, same main,
        self.passes(1, step=0.25)  # within the same second (found in review)
        self.assertIn("outside", self.freezes("dev"))
        with self.assertRaisesRegex(KeyError, "moved since the approval"):
            self.delivery.release(REPO, "dev", "outside", subject=approved)

    def test_a_crash_while_lifting_a_freeze_leaves_the_approval_to_be_applied_again(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.targets.targets["dev"] = TargetVersion("hotfix", 7)
        self.passes(1)
        approved = self.delivery.release_subject(REPO, "dev", "outside", adopt=True)
        append = self.ledger._append

        def crash(kind, ticket, payload, attempt_id=None):  # type: ignore[no-untyped-def]
            if payload.get("action") == "delivery_release":  # the gate stops as the receipt is written
                raise SystemExit("crash")
            return append(kind, ticket, payload, attempt_id)

        self.ledger._append = crash  # type: ignore[method-assign]
        with self.assertRaises(SystemExit):
            self.delivery.release(REPO, "dev", "outside", adopt=True, subject=approved, approval="r1")
        self.ledger._append = append  # type: ignore[method-assign]
        self.assertIn("outside", self.freezes("dev"))  # never lifted without the receipt
        self.assertNotEqual(self.facts("dev")["known"]["digest"], "hotfix")  # type: ignore[index]  # nor adopted
        released = [e for e in self.ledger.events(kind=EventKind.HUMAN_ACTION)
                    if e.payload.get("action") == "delivery_release"]  # fmt: skip
        self.assertEqual(released, [])  # nothing says it was done: applying it again finishes it
        self.delivery.release(REPO, "dev", "outside", adopt=True, subject=approved, approval="r1")
        self.assertNotIn("outside", self.freezes("dev"))

    def test_adopting_uses_the_one_observation_it_checked(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.targets.targets["dev"] = TargetVersion("hotfix", 7)
        self.passes(1)
        approved = self.delivery.release_subject(REPO, "dev", "outside", adopt=True)
        observe = self.targets.observe
        seen = []

        def changing(target: str):  # type: ignore[no-untyped-def]
            seen.append(target)
            if len(seen) > 1:  # someone deploys again right after the first look
                self.targets.targets["dev"] = TargetVersion("hotfix-3", 10)
            return observe(target)

        self.targets.observe = changing  # type: ignore[method-assign]
        self.delivery.release(REPO, "dev", "outside", adopt=True, subject=approved)
        self.assertEqual(self.facts("dev")["known"]["digest"], "hotfix")  # type: ignore[index]

    def test_every_command_a_freeze_notice_names_exists(self) -> None:
        import re
        import shlex

        from autopilot.__main__ import parser

        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.targets.targets["dev"] = TargetVersion("hotfix", 7)
        self.passes(1)
        body = next(n.body for n in self.notifier.sent if "frozen (outside)" in n.title)
        commands = re.findall(r"autopilot (approve ask [^,]*|approve give [^<]*)", body.replace("<host file>", "h.toml"))
        self.assertEqual(len(commands), 4)  # ask and give, to adopt and to release
        asked = []
        for command in commands:
            args = parser().parse_args(shlex.split(command))
            asked.append((args.action, getattr(args, "what", None)))
        self.assertEqual(sorted(asked), [("ask", "adopt"), ("ask", "release"), ("give", None), ("give", None)])
        self.assertNotIn("delivery adopt", body)

    def test_an_old_owner_request_never_lifts_a_later_freeze(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.targets.targets["dev"] = TargetVersion("hotfix", 7)
        self.passes(1)
        self.delivery.request(REPO, "dev", "outside", adopt=True)
        self.passes(1)
        self.assertNotIn("outside", self.freezes("dev"))
        self.targets.targets["dev"] = TargetVersion("hotfix", 8)  # someone deploys by hand again
        self.passes(2)
        self.assertIn("outside", self.freezes("dev"))  # the earlier request is not applied a second time

    def test_production_is_not_stranded_when_dev_never_verified_the_code_before_a_migration(self) -> None:
        # Found in the step-5 migration drill: Dev went from an adopted version straight to the migration
        # commit, so production had nothing verified before the migration to take, and waited silently.
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.write({"b.py": "B = 9\n"})
        self.commit("someone else's change")
        self.targets.targets["dev"] = TargetVersion("hand-deployed", 7)
        self.passes(1)
        self.delivery.release(REPO, "dev", "outside", adopt=True)
        self.write({"migrations/0001_add.sql": "ALTER TABLE t ADD c INT;\n"})
        migration = self.commit("owner: migration")
        self.targets.migrations["dev"] = frozenset({"0001_add.sql"})
        self.passes(2)
        self.assertEqual(self.facts("dev")["verified"]["sha"], migration)  # type: ignore[index]
        self.passes(2)
        self.assertIn("migration", self.freezes("prod"))  # it moves towards the migration and waits for it
        self.targets.migrations["prod"] = frozenset({"0001_add.sql"})
        self.passes(3)
        self.assertEqual(self.facts("prod")["verified"]["sha"], migration)  # type: ignore[index]

    def test_a_later_target_left_behind_with_nothing_to_do_is_reported(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.targets.targets["prod"] = TargetVersion("hand-deployed", 7)
        self.passes(1)
        self.delivery.release(REPO, "prod", "outside", adopt=True)  # unknown content: waits for a newer one
        self.passes(1)
        self.assertFalse(any("not catching up" in n.title for n in self.notifier.sent))
        self.passes(2, step=4000)
        self.assertTrue(any("not catching up" in n.title for n in self.notifier.sent))

    def test_history_keeps_what_a_later_target_still_needs(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.targets.migrations["dev"] = frozenset({"0001_add.sql"})
        self.write({"migrations/0001_add.sql": "ALTER TABLE t ADD c INT;\n"})
        migration = self.commit("owner: migration")
        with mock.patch("autopilot.gate.delivery.HISTORY", 2):
            for n in range(4):  # Dev moves on while production waits for its migration
                self.merged_ticket({"b.py": f"B = {n + 10}\n"})
                self.passes(2)
            self.assertIn("migration", self.freezes("prod"))
            shas = [v["sha"] for v in self.facts("dev")["history"]]  # type: ignore[attr-defined]
            self.assertIn(migration, shas)
            self.targets.migrations["prod"] = frozenset({"0001_add.sql"})
            self.passes(2)
        prod = [v["sha"] for v in self.facts("prod")["history"]]  # type: ignore[attr-defined]
        self.assertIn(migration, prod)  # production went through the migration commit, as Dev did

    # -- found by the second Codex pass over the fixes -----------------------------

    def crash_once(self, name: str) -> None:
        """The next call of the controller's method ``name`` kills the gate; later calls work."""
        real = getattr(self.delivery, name)

        def die(*args: object, **kwargs: object) -> None:
            setattr(self.delivery, name, real)
            raise SystemExit(f"the gate died in {name}")

        setattr(self.delivery, name, die)

    def test_a_crash_before_charging_a_rollback_that_landed_still_charges_it(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        bad, _ = self.merged_ticket({"b.py": "B = 2\n"})
        self.targets.stuck.add("dev")  # the new version never comes up; the previous one keeps serving
        self.passes(1)
        self.now[0] += 61
        self.crash_once("_charge")
        with self.assertRaises(SystemExit):
            self.passes(1)  # deadline: the rollback lands, then the gate dies before charging
        self.passes(1)
        self.assertIn(self.state(bad), (State.ROLLED_BACK, State.REVERTING))

    def test_merges_wait_while_a_recorded_failure_is_being_handled(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.merged_ticket({"b.py": "B = 'broken'\n"})
        self.verifier.fail = {"dev": {"fb"}}
        self.crash_once("_after_failure")
        with self.assertRaises(SystemExit):
            self.passes(1)
        self.assertIn("failed release", self.delivery.merge_hold(REPO))

    def test_after_adopting_unknown_content_the_old_version_is_no_rollback_point(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        older = self.facts("prod")["verified"]["digest"]  # type: ignore[index]
        self.targets.targets["prod"] = TargetVersion("hand-deployed", 7)
        self.passes(1)
        self.delivery.release(REPO, "prod", "outside", adopt=True)
        self.merged_ticket({"b.py": "B = 'broken'\n"})
        self.verifier.fail = {"prod": {"fb"}}
        self.passes(5)
        self.assertNotIn(("prod", older), self.targets.writes[-1:])  # never back to before the adoption
        self.assertIn("unverified", self.freezes("prod"))

    def test_requests_handled_by_an_earlier_version_are_not_applied_again(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.targets.targets["dev"] = TargetVersion("hand-deployed", 7)
        self.passes(1)
        self.delivery.request(REPO, "dev", "outside", adopt=True)
        handled = [e.payload["id"] for e in self.ledger.events(kind=EventKind.HUMAN_ACTION)]
        # How earlier versions kept it: ids only, no ledger position.
        self.ledger.record(EventKind.FACT, "delivery", {"handled": handled, "handled_seq": None})
        self.passes(1)
        self.assertIn("outside", self.freezes("dev"))

    def test_a_freeze_notice_lost_in_a_crash_is_sent_on_the_next_pass(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.targets.targets["dev"] = TargetVersion("hand-deployed", 7)
        self.crash_once("_freeze_notice")
        with self.assertRaises(SystemExit):
            self.passes(1)
        self.assertFalse(any("frozen" in n.title for n in self.notifier.sent))
        self.passes(1)
        self.assertTrue(any("frozen (outside)" in n.title for n in self.notifier.sent))

    def test_an_owner_request_that_fails_does_not_stop_delivery(self) -> None:
        def broken(*args: object, **kwargs: object) -> str:
            raise RuntimeError("target unreachable")

        self.delivery.request(REPO, "dev", "outside", adopt=True)
        self.delivery.release = broken  # type: ignore[method-assign]
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.assertIsNotNone(self.facts("prod")["verified"])
        self.assertTrue(any("not applied" in n.body for n in self.notifier.sent))

    def test_a_baseline_template_the_room_would_refuse_does_not_count(self) -> None:
        (self.origin / ".autopilot/features/health.toml").write_text(
            FEATURE.format(name="health", path="app.py", baseline="true").replace("http_expect", "no_such")
        )
        self.merged_ticket({"a.py": "A = 2\n"})
        self.passes(4)
        self.assertNotIn("prod", [t for t, _ in self.targets.writes])

    def test_a_target_held_back_by_a_failed_version_is_reported(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.merged_ticket({"b.py": "B = 2\n"})
        self.verifier.unsure = {"prod": {"fb"}}
        self.passes(14, step=60)  # cannot tell for too long: rolled back, nobody charged
        self.verifier.unsure = {}
        self.assertFalse(any("not catching up" in n.title for n in self.notifier.sent))
        self.passes(3, step=2000)
        self.assertTrue(any("not catching up" in n.title for n in self.notifier.sent))

    def test_a_lifted_rollbacks_freeze_does_not_come_back_for_the_same_rollbacks(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.targets.stuck.add("dev")
        for n in range(2):
            if "unclear" in self.freezes("dev"):
                self.delivery.release(REPO, "dev", "unclear")
            self.write({"a.py": f"A = {10 + n}\n"})
            self.commit(f"outside {n}")
            self.passes(1)
            self.now[0] += 61
            if n == 1:
                self.targets.down.add("dev")  # the second rollback is written but has not come up yet
            self.passes(1)
        self.assertIn("rollbacks", self.freezes("dev"))
        self.delivery.release(REPO, "dev", "rollbacks")  # the owner lifts it while the rollback runs
        self.targets.down.discard("dev")
        self.passes(1)  # the rollback lands
        self.assertNotIn("rollbacks", self.freezes("dev"))  # the owner saw those two; they do not count again

    def test_a_release_that_never_comes_up_is_charged_after_the_rollback_works(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        bad, _ = self.merged_ticket({"b.py": "B = 2\n"})
        self.targets.stuck.add("dev")  # the instances keep serving the previous version
        self.passes(1)
        self.assertEqual(self.state(bad), State.MERGED)  # not charged before the deadline
        self.now[0] += 61
        self.passes(1)  # deadline: rollback written, and it converges at once
        self.assertEqual(self.state(bad), State.ROLLED_BACK)

    def test_when_the_previous_version_does_not_come_up_either_nobody_is_charged(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        bad, _ = self.merged_ticket({"b.py": "B = 2\n"})
        self.targets.down.add("dev")
        self.passes(1)
        self.now[0] += 61
        self.passes(1)
        self.now[0] += 61
        self.passes(1)
        self.assertIn("environment", self.freezes("dev"))
        self.assertEqual(self.state(bad), State.MERGED)

    def test_an_unclear_failure_freezes_promotion_and_merging(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.write({"b.py": "B = 'from someone else'\n"})
        self.commit("someone else's change")
        self.verifier.fail = {"dev": {"fb"}}
        self.passes(2)
        self.assertIn("unclear", self.freezes("dev"))
        self.assertIn("frozen", self.delivery.merge_hold(REPO))

    def test_cannot_tell_is_retried_then_treated_as_unverified(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        ticket, sha = self.merged_ticket({"b.py": "B = 2\n"})
        self.verifier.unsure = {"dev": {"fb"}}
        self.passes(1)
        self.assertIsNotNone(self.facts("dev").get("batch"))
        self.passes(12, step=60)
        self.assertIn(f"d-{sha}", self.facts("dev")["failed"])  # type: ignore[arg-type]
        self.assertEqual(self.state(ticket), State.MERGED)  # an observation problem is nobody's fault

    def test_units_still_in_flight_do_not_hold_a_release(self) -> None:
        # v1 hand patch: "any unit running, published or awaiting acceptance blocks promotion" kept production from
        # ever promoting while several units ran in parallel. Only merged, unaccepted changes are in a release.
        path = (State.CLAIMED, State.RUNNING, State.PUBLISHED, State.ENQUEUED)
        for state in (State.RUNNING, State.PUBLISHED, State.ENQUEUED):
            self.tickets += 1
            other = f"{REPO}#{self.tickets}"
            self.ledger.create_ticket(other, REPO)
            for step in path[: path.index(state) + 1]:
                self.ledger.move_ticket(other, step, reason="test", slot_limit=9)
        ticket, sha = self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.assertEqual(self.targets.targets["prod"], TargetVersion(f"d-{sha}", 1))
        self.assertEqual(self.state(ticket), State.CLOSED)

    def test_the_give_up_clock_of_an_unsure_verification_survives_a_restart(self) -> None:
        # v1 hand patch: the attempt count was written before each try so a crash loop could not retry forever.
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        ticket, sha = self.merged_ticket({"b.py": "B = 2\n"})
        self.verifier.unsure = {"dev": {"fb"}}
        self.passes(1)
        self.assertIsNotNone(self.facts("dev").get("batch"))
        for _ in range(12):  # the gate restarts before every pass: a new object over the same ledger
            self.delivery = Delivery(
                ledger=self.ledger, forge=self.forge, broker=self.broker, mirrors=lambda repo: self.mirror,
                verifiers=lambda repo: self.verifier, repos={REPO: self.cfg}, notifier=self.notifier,
                identity=Identity("gate", "g@example.invalid"), clock=lambda: self.now[0],
            )
            self.passes(1, step=60)
        self.assertIn(f"d-{sha}", self.facts("dev")["failed"])  # type: ignore[arg-type]
        self.assertEqual(self.state(ticket), State.MERGED)

    def test_production_must_name_the_version_that_answered(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.verifier.served = "an-old-replica"
        self.passes(2)
        batch = self.facts("prod").get("batch")
        assert isinstance(batch, dict)
        self.assertEqual(batch["phase"], "verify")  # not passed: cannot tell which version answered
        self.assertIsNone(self.facts("prod").get("verified"))

    def test_a_failed_digest_is_not_deployed_again_by_itself(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.write({"b.py": "B = 'x'\n"})
        sha = self.commit("outside change")
        self.verifier.fail = {"dev": {"fb"}}
        self.passes(4)
        self.assertEqual(self.targets.writes.count(("dev", f"d-{sha}")), 1)

    def test_two_rollbacks_in_a_day_freeze_the_target(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.targets.stuck.add("dev")
        for n in range(2):
            self.write({"a.py": f"A = {10 + n}\n"})
            self.commit(f"outside {n}")
            self.passes(1)
            self.now[0] += 61
            self.passes(1)
            self.assertIn("unclear", self.freezes("dev"))  # someone else's change: nobody to charge
            if n == 0:
                self.delivery.release(REPO, "dev", "unclear")
        self.assertIn("rollbacks", self.freezes("dev"))

    # -- migrations (SPEC §6.4) -------------------------------------------------

    def test_a_migration_is_released_on_its_own_after_the_owner_applies_it(self) -> None:
        # Drill: the owner merged and applied a migration by hand; deployment resumes by itself.
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        before, before_sha = self.merged_ticket({"a.py": "A = 3\n"})
        self.write({"migrations/0001_add.sql": "ALTER TABLE t ADD c INT;\n"})
        migration = self.commit("owner: migration")
        after, after_sha = self.merged_ticket({"b.py": "B = 2\n"})
        self.passes(3)
        self.assertEqual(self.facts("dev")["verified"]["sha"], before_sha)  # type: ignore[index]
        self.assertIn("migration", self.freezes("dev"))
        self.assertTrue(any("0001_add.sql" in n.body for n in self.notifier.sent))
        self.assertEqual(self.state(before), State.CLOSED)
        self.targets.migrations["dev"] = frozenset({"0001_add.sql"})
        self.passes(2)
        self.assertEqual(self.facts("dev")["verified"]["sha"], migration)  # type: ignore[index]
        self.assertIn("migration", self.freezes("prod"))  # production waits for its own record
        self.targets.migrations["prod"] = frozenset({"0001_add.sql"})
        self.passes(6)
        self.assertEqual(self.facts("prod")["verified"]["sha"], after_sha)  # type: ignore[index]
        self.assertEqual(self.state(after), State.CLOSED)

    def test_code_older_than_the_database_is_never_rolled_back_to(self) -> None:
        self.merged_ticket({"a.py": "A = 2\n"})
        self.deliver_fully()
        self.write({"migrations/0001_add.sql": "ALTER TABLE t ADD c INT;\n"})
        self.commit("owner: migration")
        self.targets.migrations["dev"] = frozenset({"0001_add.sql"})
        self.targets.stuck.add("dev")
        self.passes(1)
        self.now[0] += 61
        writes = list(self.targets.writes)
        self.passes(1)
        self.assertEqual(self.targets.writes, writes)  # no rollback to code without the migration
        self.assertIn("migration-ahead", self.freezes("dev"))


class FeatureMapTest(unittest.TestCase):
    def test_entries_are_strict_data(self) -> None:
        good = parse("x", FEATURE.format(name="fa", path="a.py", baseline="false").encode())
        self.assertEqual((good.name, good.prod_template, dict(good.prod_params)["path"]), ("fa", "http_expect", "/fa"))
        for broken in (
            'name = "x"\npaths = ["a"]\ndev = "../x.py"\nprod = { evidence = "none" }\n',
            'name = "x"\npaths = ["a"]\ndev = "e.py"\nprod = { evidence = "passive", metric = "m" }\n',
            'name = "x"\npaths = ["a"]\ndev = "e.py"\nprod = { evidence = "none" }\nrun = "rm -rf /"\n',
            'name = "x"\npaths = []\ndev = "e.py"\nprod = { evidence = "none" }\n',
        ):
            with self.assertRaises(FeatureMapError):
                parse("x", broken.encode())

    def test_templates_stay_inside_their_scope(self) -> None:
        env = Environment("prod", "prod", "https://shop.example", path_prefixes=("/api/",), version_header="X-V")
        feature = parse("x", b'name = "x"\npaths = ["a"]\ndev = "e.py"\n'
                             b'prod = { template = "http_expect", path = "/api/health", status = 200, contains = "ok" }\n')
        self.assertEqual(check_template(feature, env)[:2], ("https://shop.example", "/api/health"))
        for path in ("/admin", "//evil.example/x", "/api/../admin", "https://evil.example/", "/api/%2e%2e/admin",
                     "/api/%2fadmin", "/api/./x", "/api/.."):
            bad = parse("x", f'name = "x"\npaths = ["a"]\ndev = "e.py"\nprod = {{ template = "http_expect", '
                             f'path = "{path}", status = 200, contains = "ok" }}\n'.encode())
            with self.assertRaises(TemplateRefused):
                check_template(bad, env)
        anywhere = Environment("prod", "prod", "https://shop.example", path_prefixes=("/",), version_header="X-V")
        for path in ("//evil.example/x", "//evil.example"):  # an authority, whatever the prefixes allow
            bad = parse("x", f'name = "x"\npaths = ["a"]\ndev = "e.py"\nprod = {{ template = "http_expect", '
                             f'path = "{path}", status = 200, contains = "ok" }}\n'.encode())
            with self.assertRaises(TemplateRefused):
                check_template(bad, anywhere)


if __name__ == "__main__":
    unittest.main()
