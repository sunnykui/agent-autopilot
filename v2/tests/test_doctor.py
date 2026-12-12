"""The doctor (SPEC §6.5): clear pass/fail lines with the fix, and merging that waits while something blocks."""

from __future__ import annotations

import json
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path

from autopilot.__main__ import parser
from autopilot.gate.doctor import (
    Doctor,
    RepoSpec,
    environments,
    hidden,
    memory_disk,
    prod_deploys,
    pushes_to,
    read_mounts,
    renews_itself,
)
from autopilot.kernel.interfaces import BranchProtection, ForgeRejected, ForgeTemporaryError
from autopilot.kernel.ledger import EventKind, Ledger
from autopilot.plugins.fakes import FakeNotifier
from autopilot.plugins.forge_github import GitHubForge, Response
from tests.test_forge_github import TOKEN, Stub

REPO = "o/r"
PROD_ON_PUSH = """name: deploy
on:
  push:
    branches: [main]
jobs:
  ship:
    runs-on: ubuntu-latest
    steps:
      - run: kubectl apply -f k8s/prod.yaml
"""
GUARDED = PROD_ON_PUSH.replace("  ship:\n", "  ship:\n    environment: production\n")
DEV_ONLY = PROD_ON_PUSH.replace("prod.yaml", "dev.yaml").replace("name: deploy", "name: dev images")
GOOD = BranchProtection(("ci",), 0, False, True)
OTHERS_APPROVE = BranchProtection(("ci",), 1, False, True)
NO_CHECKS = BranchProtection((), 0, False, False)


class Scan(unittest.TestCase):
    def test_a_push_to_the_base_is_found_in_every_way_a_workflow_can_say_it(self) -> None:
        for text, expected in (
            ("on: push\njobs: {}\n", True),
            ("on: [pull_request, push]\n", True),
            ("on: pull_request\n", False),
            ("on:\n  push:\n", True),
            ("on:\n  push:\n    branches:\n      - main\n      - 'release/**'\n", True),
            ("on:\n  push:\n    branches: [develop]\n", False),
            ("on:\n  push:\n    branches-ignore: [main]\n", False),
            ("on:\n  push:\n    tags: ['v*']\n", False),
            ("on:\n  push:\n    paths: ['src/**']\n", True),
            ("on:\n  pull_request:\n  workflow_dispatch:\n", False),
            ("on:\n  - push\n  - workflow_dispatch\n", True),
            ("on:\n  - \"push\"  # x\n", True),
            ("on:\n  - pull_request\n  - workflow_dispatch\n", False),
        ):
            with self.subTest(text=text):
                self.assertEqual(pushes_to(text, "main"), expected)

    def test_environments_are_read_in_both_spellings(self) -> None:
        self.assertEqual(environments("    environment: production\n"), ["production"])
        self.assertEqual(environments("    environment:\n      name: prod # x\n      url: u\n"), ["prod"])
        self.assertEqual(environments("    environment: ${{ matrix.env }}\n"), [])
        self.assertEqual(environments("    environment:\n      url: u\n      name: production\n    steps:\n"),
                         ["production"])  # the name is not always the first line of the block

    def test_only_production_deployments_on_the_base_are_listed(self) -> None:
        files = {
            "deploy.yml": PROD_ON_PUSH, "dev.yml": DEV_ONLY, "guarded.yml": GUARDED, "ci.yml": "on: push\njobs: {}\n",
        }  # fmt: skip
        found = {d.file: d.environment for d in prod_deploys(files, "main")}
        self.assertEqual(found, {"deploy.yml": "", "guarded.yml": "production"})
        self.assertEqual(prod_deploys({"deploy.yml": PROD_ON_PUSH}, "develop"), [])  # pushes to another branch


TWO_JOBS = """on:
  push:
    branches: [main]
jobs:
  approve:
    environment: production
    runs-on: ubuntu-latest
    steps:
      - run: echo gate
  ship:
    runs-on: ubuntu-latest
    steps:
      - run: kubectl apply -f k8s/prod.yaml
  staging:
    runs-on: ubuntu-latest
    steps:
      - run: kubectl apply -f k8s/staging.yaml
"""


class Jobs(unittest.TestCase):
    def test_one_job_behind_an_environment_does_not_cover_another_job_of_the_file(self) -> None:
        found = [(d.file, d.environment) for d in prod_deploys({"cd.yml": TWO_JOBS}, "main")]
        self.assertEqual(sorted(found), [("cd.yml", ""), ("cd.yml", "production")])

    def test_a_file_whose_every_deploy_job_has_the_environment_is_one_deploy(self) -> None:
        found = [(d.file, d.environment) for d in prod_deploys({"g.yml": GUARDED}, "main")]
        self.assertEqual(found, [("g.yml", "production")])


class RepoChecks(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.now = [1_000_000.0]
        self.ledger = Ledger(self.root / "l.db", clock=lambda: self.now[0])
        self.addCleanup(self.ledger.close)
        self.notifier = FakeNotifier()
        self.rules: BranchProtection | Exception = GOOD
        self.files: Mapping[str, str] = {}
        self.guarded: bool | Exception = True
        self.spec = RepoSpec(REPO, "main")
        self.doctor = Doctor(
            self.ledger, lambda: [self.spec], self.notifier, protection=self.protection,
            environment_protected=self.environment, workflows=self.workflows, clock=lambda: self.now[0],
        )  # fmt: skip

    def protection(self, repo: str, branch: str) -> BranchProtection:
        if isinstance(self.rules, Exception):
            raise self.rules
        return self.rules

    def environment(self, repo: str, name: str) -> bool:
        if isinstance(self.guarded, Exception):
            raise self.guarded
        return self.guarded

    def workflows(self, repo: str, branch: str) -> Mapping[str, str]:
        return self.files

    def lines(self) -> str:
        found = self.doctor.repo_findings(self.spec)
        assert found is not None
        return "\n".join(f.line() for f in found)


class RepoFindings(RepoChecks):
    def test_a_clean_repository_passes_everything(self) -> None:
        text = self.lines()
        self.assertNotIn("FAIL", text)
        self.assertIn("PASS  o/r: main requires status checks", text)
        self.assertIn("merge queue is off", text)
        self.assertIn("no workflow deploys production", text)

    def test_no_required_checks_blocks_and_says_how_to_fix_it(self) -> None:
        self.rules = NO_CHECKS
        text = self.lines()
        self.assertIn("FAIL  o/r: main requires status checks", text)
        self.assertIn("fix: in the repository's branch protection or ruleset for main, require the CI checks", text)

    def test_reviews_are_checked_only_when_the_policy_asks_for_them(self) -> None:
        self.assertNotIn("review", self.lines())
        self.spec = RepoSpec(REPO, "main", reviews_required=2)
        self.assertIn("WARN  o/r: main requires 2 approving review(s)", self.lines())

    def test_a_base_that_wants_someone_elses_approval_blocks_unless_the_owner_merges_or_allows_admin(self) -> None:
        self.rules = OTHERS_APPROVE  # the gate shares the owner's account: nobody else approves, merging gets 405
        self.assertIn("FAIL  o/r: main requires approving reviews", self.lines())
        self.spec = RepoSpec(REPO, "main", owner_merges=True)
        self.assertNotIn("FAIL", self.lines())
        self.spec = RepoSpec(REPO, "main", admin_merge=True)
        self.assertNotIn("FAIL", self.lines())
        self.spec = RepoSpec(REPO, "main", gate_merges=False)
        self.assertIn("WARN  o/r: main requires approving reviews", self.lines())

    def test_missing_status_checks_is_warn_when_owner_merges(self) -> None:
        self.rules = BranchProtection((), 0, False, False)
        self.spec = RepoSpec(REPO, "main", gate_merges=True, owner_merges=True)
        lines = self.lines()
        self.assertIn("WARN  o/r: main requires status checks", lines)
        self.assertNotIn("FAIL  o/r: main requires status checks", lines)

    def test_a_merge_queue_is_reported(self) -> None:
        self.rules = BranchProtection(("ci",), 0, True, True)
        self.assertIn("merge queue is on", self.lines())

    def test_production_deployed_on_every_push_without_approval_blocks(self) -> None:
        self.files = {"deploy.yml": PROD_ON_PUSH}
        text = self.lines()
        self.assertIn("FAIL  o/r: deploy.yml deploys production on every push to main", text)
        self.assertIn("fix: make deploy.yml deploy only through a GitHub environment", text)

    def test_a_protected_environment_is_fine_an_unprotected_one_blocks_an_unknown_one_warns(self) -> None:
        self.files = {"deploy.yml": GUARDED}
        self.assertIn("PASS  o/r: deploy.yml deploys through the protected environment 'production'", self.lines())
        self.guarded = False
        self.assertIn("FAIL  o/r: deploy.yml deploys production when main is pushed", self.lines())
        self.guarded = ForgeRejected("no")  # cannot be verified: a production deploy nobody can vouch for blocks
        text = self.lines()
        self.assertIn("FAIL  o/r: deploy.yml deploys production when main is pushed", text)
        self.assertIn("could not be checked", text)

    def test_a_token_that_cannot_read_the_rules_is_a_blocking_finding_with_the_fix(self) -> None:
        self.rules = ForgeRejected("GET /branches/main/protection: 403")
        self.assertIn("FAIL  o/r: the rules of main can be read", self.lines())

    def test_a_code_host_that_does_not_answer_means_not_checked(self) -> None:
        self.rules = ForgeTemporaryError("down")
        self.assertIsNone(self.doctor.repo_findings(self.spec))

    def test_the_option_that_turns_blocking_off_leaves_warnings_only(self) -> None:
        self.spec = RepoSpec(REPO, "main", gate_merges=False)
        self.rules = NO_CHECKS
        self.files = {"deploy.yml": PROD_ON_PUSH}
        text = self.lines()
        self.assertNotIn("FAIL", text)
        self.assertEqual(text.count("WARN"), 2)


class Unreadable(RepoChecks):
    def test_a_look_that_blows_up_is_said_in_the_report_not_a_traceback(self) -> None:
        def broken(repo: str, branch: str) -> Mapping[str, str]:
            raise RuntimeError("too large")

        self.doctor.workflows = broken
        lines, clean = self.doctor.report()
        self.assertFalse(clean)
        self.assertIn("FAIL  could not be checked: RuntimeError: too large", "\n".join(lines))
        self.assertIn("not checked yet", self.doctor.blocked(REPO))  # and the stored verdict stays "none"

    def test_only_the_files_github_runs_are_read(self) -> None:
        from autopilot.wiring import direct_workflows

        entries = {".github/workflows/deploy.yml": "a", ".github/workflows/archive/deploy.yml": "b",
                   ".github/workflows/notes.md": "c", ".github/workflows/ci.yaml": "d"}  # fmt: skip
        self.assertEqual(sorted(direct_workflows(entries)),
                         [".github/workflows/ci.yaml", ".github/workflows/deploy.yml"])


class Verdict(RepoChecks):
    def test_none_yet_waits_for_the_first_look_and_the_first_pass_looks(self) -> None:
        self.assertIn("not checked yet", self.doctor.blocked(REPO))  # no verdict is not a clean verdict
        self.spec = RepoSpec(REPO, "main", gate_merges=False)
        self.assertEqual(self.doctor.blocked(REPO), "")  # a repository the doctor does not gate is never held
        self.spec = RepoSpec(REPO, "main")
        self.assertEqual(self.doctor.blocked("o/unknown"), "")
        self.rules = NO_CHECKS
        notes = self.doctor.run_once()
        self.assertEqual(len(notes), 1)
        self.assertIn("o/r: main requires status checks", self.doctor.blocked(REPO))
        self.assertTrue(self.notifier.sent[-1].urgent)
        self.assertIn("require the CI checks", self.notifier.sent[-1].body)

    def test_the_verdict_is_looked_at_again_only_after_a_day(self) -> None:
        self.rules = NO_CHECKS
        self.doctor.run_once()
        self.rules = GOOD
        self.now[0] += 3600
        self.assertEqual(self.doctor.run_once(), [])
        self.assertNotEqual(self.doctor.blocked(REPO), "")  # still the old verdict
        self.now[0] += 24 * 3600
        self.assertEqual(len(self.doctor.run_once()), 1)
        self.assertEqual(self.doctor.blocked(REPO), "")
        self.assertFalse(self.notifier.sent[-1].urgent)  # told it is fixed

    def test_a_start_looks_again_at_once_with_force(self) -> None:
        self.rules = NO_CHECKS
        self.doctor.run_once()
        self.rules = GOOD
        self.assertEqual(len(self.doctor.run_once(force=True)), 1)
        self.assertEqual(self.doctor.blocked(REPO), "")

    def test_a_look_that_fails_keeps_the_previous_verdict(self) -> None:
        self.rules = NO_CHECKS
        self.doctor.run_once()
        before = self.doctor.blocked(REPO)
        self.rules = ForgeTemporaryError("down")
        self.now[0] += 48 * 3600
        self.assertEqual(self.doctor.run_once(), [])
        self.assertEqual(self.doctor.blocked(REPO), before)
        self.rules = RuntimeError("boom")  # any failure to evaluate, not only the code host's
        self.assertEqual(self.doctor.run_once(), [])
        self.assertEqual(self.doctor.blocked(REPO), before)

    def test_an_unreadable_verdict_waits_too(self) -> None:
        self.ledger.record(EventKind.FACT, f"doctor:{REPO}", {"doctor": "garbage"})
        self.assertIn("not checked yet", self.doctor.blocked(REPO))

    def test_a_repository_that_stays_unchecked_is_told_to_the_owner_once(self) -> None:
        self.rules = RuntimeError("fetch failed")
        for _ in range(5):
            self.doctor.run_once()
        urgent = [n for n in self.notifier.sent if n.urgent]
        self.assertEqual(len(urgent), 1)
        self.assertIn("could not check", urgent[0].body)
        self.rules = GOOD
        self.doctor.run_once()
        self.assertEqual(self.doctor.blocked(REPO), "")

    def test_an_environment_lookup_that_fails_keeps_the_previous_blocking_verdict(self) -> None:
        self.files = {"deploy.yml": GUARDED}
        self.guarded = False
        self.doctor.run_once()
        before = self.doctor.blocked(REPO)
        self.assertIn("environment", before)
        self.guarded = ForgeTemporaryError("503")
        self.now[0] += 48 * 3600
        self.assertEqual(self.doctor.run_once(), [])
        self.assertEqual(self.doctor.blocked(REPO), before)

    def test_the_report_exit_status_follows_blocking_findings(self) -> None:
        _, clean = self.doctor.report()
        self.assertTrue(clean)
        self.rules = NO_CHECKS
        lines, clean = self.doctor.report()
        self.assertFalse(clean)
        self.assertIn("o/r:", lines)


class HostChecks(unittest.TestCase):
    def doctor(self, **given: object) -> Doctor:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ledger = Ledger(Path(tmp.name) / "l.db")
        self.addCleanup(ledger.close)
        return Doctor(ledger, lambda: [], FakeNotifier(), **given)  # type: ignore[arg-type]

    def text(self, doctor: Doctor) -> str:
        return "\n".join(f.line() for f in doctor.host_findings())

    def test_missing_programs_and_logins_are_named_with_the_fix(self) -> None:
        doctor = self.doctor(
            programs=("claude", "codex"), which=lambda name: "/bin/claude" if name == "claude" else None,
            logins={"claude": "claude", "codex": "codex"},
            login_problem=lambda login: "" if login == "claude" else "the login has expired",
        )  # fmt: skip
        text = self.text(doctor)
        self.assertIn("PASS  agent program 'claude'", text)
        self.assertIn("WARN  agent program 'codex' is on this host's PATH", text)
        self.assertIn("fix: install codex for the gate's user", text)
        self.assertIn("PASS  login 'claude' for agent 'claude'", text)
        self.assertIn("WARN  login 'codex' for agent 'codex' is present and not expired", text)
        self.assertIn("the login has expired; then run install/sync_logins.py", text)

    def test_the_token_file_must_be_readable_and_not_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            token = Path(tmp) / "token"
            self.assertIn("WARN  the code host token file", self.text(self.doctor(token_file=token)))
            token.write_text("\n")
            self.assertIn("WARN", self.text(self.doctor(token_file=token)))
            token.write_text("abc\n")
            self.assertIn("PASS  the code host token file", self.text(self.doctor(token_file=token)))

    def test_work_dirs_on_a_memory_disk_or_under_a_hidden_folder_fail(self) -> None:
        mounts = [("/", "ext4"), ("/mnt/fast", "tmpfs"), ("/mnt/fast/sub", "tmpfs"), ("/data", "ext4")]
        doctor = self.doctor(
            paths={
                "rooms": Path("/tmp/ap2/rooms"), "mirrors": Path("/data/ap2/mirrors"),
                "scratch": Path("/mnt/fast/x"), "cache": Path("/home/u/.cache/ap2"), "ok": Path("/srv/ap2"),
            },
            mounts=lambda: mounts,
        )  # fmt: skip
        text = self.text(doctor)
        self.assertIn("WARN  rooms (/tmp/ap2/rooms) is not on a memory disk", text)
        self.assertIn("WARN  scratch (/mnt/fast/x) is not on a memory disk", text)
        self.assertIn("WARN  cache (/home/u/.cache/ap2) is not under a hidden folder", text)
        self.assertIn("PASS  mirrors (/data/ap2/mirrors) is on disk", text)
        self.assertIn("PASS  ok (/srv/ap2) is on disk", text)

    def test_the_host_is_looked_at_once_a_day_and_a_login_expiring_within_two_weeks_is_recorded(self) -> None:
        now = [1_000_000.0]
        expiry = {"claude": now[0] + 5 * 86400 + 60, "codex": now[0] + 30 * 86400}
        doctor = self.doctor(
            programs=("claude",), which=lambda name: None, logins={"claude": "claude", "codex": "codex"},
            login_expires=lambda login: expiry.get(login), clock=lambda: now[0],
        )  # fmt: skip
        doctor.run_once(force=True)
        found = doctor.ledger.facts("doctor:host")["doctor"]
        self.assertEqual(found["at"], now[0])  # type: ignore[index]
        self.assertEqual(found["problems"], [  # type: ignore[index]
            "agent program 'claude' is on this host's PATH",
            "login 'claude' for agent 'claude' expires in 5 days",
        ])  # fmt: skip
        events = len(doctor.ledger.events())
        now[0] += 3600
        doctor.run_once()
        self.assertEqual(len(doctor.ledger.events()), events)  # not again within the day
        now[0] += 86400
        doctor.run_once()
        self.assertEqual(len(doctor.ledger.events()), events + 1)

    def test_a_program_missing_from_the_path_is_no_problem_when_its_agent_ran_this_week(self) -> None:
        now = [1_000_000.0]
        doctor = self.doctor(programs=("claude", "codex"), which=lambda name: None, clock=lambda: now[0])
        # The launcher starts agents as another user: the agent ran, so the gate user's PATH proves nothing.
        doctor.ledger.record(EventKind.COST, f"{REPO}#7", {"agent": "claude-fable", "stage": "analysis", "usd": 1.0})
        doctor.run_once(force=True)
        self.assertEqual(doctor.ledger.facts("doctor:host")["doctor"]["problems"],  # type: ignore[index]
                         ["agent program 'codex' is on this host's PATH"])  # fmt: skip

    def test_a_login_that_renews_itself_is_not_warned_about_however_short_its_access_token(self) -> None:
        now = [1_000_000.0]
        # An hour and ten days left on the access tokens the sync copies every few minutes: no warning. The long-lived
        # token that cannot renew itself is warned about two weeks ahead.
        expiry = {"agy": now[0] + 3600, "codex": now[0] + 10 * 86400, "claude": now[0] + 12 * 86400}
        doctor = self.doctor(
            logins={"agy": "agy", "codex": "codex", "claude": "claude"},
            login_expires=lambda login: expiry.get(login), login_renews=lambda login: login != "claude",
            clock=lambda: now[0],
        )  # fmt: skip
        doctor.run_once(force=True)
        self.assertEqual(doctor.ledger.facts("doctor:host")["doctor"]["problems"],  # type: ignore[index]
                         ["login 'claude' for agent 'claude' expires in 12 days"])  # fmt: skip

    def test_a_login_that_renews_itself_and_has_run_out_is_still_reported(self) -> None:
        now = [1_000_000.0]
        doctor = self.doctor(
            logins={"agy": "agy"}, login_expires=lambda login: now[0] - 60, login_renews=lambda login: True,
            login_problem=lambda login: "the login has expired", clock=lambda: now[0],
        )  # fmt: skip
        doctor.run_once(force=True)
        self.assertEqual(doctor.ledger.facts("doctor:host")["doctor"]["problems"],  # type: ignore[index]
                         ["login 'agy' for agent 'agy' is present and not expired"])  # fmt: skip

    def test_a_seed_with_a_refresh_token_entry_renews_itself_and_a_long_lived_token_does_not(self) -> None:
        self.assertTrue(renews_itself({"tokens": {"access_token": "a", "refresh_token": ""}}))
        self.assertTrue(renews_itself({"token": {"access_token": "a", "refresh_token": "", "expiry": "x"}}))
        self.assertTrue(renews_itself([{"refreshToken": ""}]))
        self.assertFalse(renews_itself({"claudeAiOauth": {"accessToken": "a", "expiresAt": 1, "scopes": []}}))
        self.assertFalse(renews_itself("refresh_token"))

    def test_a_host_look_that_raises_keeps_the_repositories_checked(self) -> None:
        def broken() -> list[tuple[str, str]]:
            raise OSError("no /proc")

        doctor = self.doctor(paths={"x": Path("/srv/x")}, mounts=broken)
        self.assertEqual(doctor.run_once(force=True), [])
        self.assertEqual(doctor.ledger.facts("doctor:host"), {})

    def test_memory_and_hidden_helpers(self) -> None:
        self.assertTrue(memory_disk(Path("/dev/shm/x"), []))
        self.assertTrue(memory_disk(Path("/var/tmp"), []))
        self.assertFalse(memory_disk(Path("/tmpfoo/x"), []))
        self.assertFalse(memory_disk(Path("/data/x"), [("/", "tmpfs"), ("/data", "xfs")]))  # the longest mount wins
        self.assertTrue(hidden(Path("/a/.b/c")))
        self.assertFalse(hidden(Path("/a/b.c/d")))

    def test_the_mount_table_is_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            table = Path(tmp) / "mountinfo"
            table.write_text("22 1 0:20 / /dev/shm rw,nosuid - tmpfs tmpfs rw\n30 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
            self.assertEqual(read_mounts(table), [("/dev/shm", "tmpfs"), ("/", "ext4")])
            self.assertEqual(read_mounts(Path(tmp) / "none"), [])

    def test_room_cli_versions_matching_drifted_and_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            status = Path(tmp) / "cli-versions.json"
            now = 1_700_000_000.0
            status.write_text(json.dumps({
                "checked_at": int(now - 120),
                "user": "ubuntu",
                "clis": {
                    "claude": {"user": "2.1.101", "rooms": "2.1.101"},
                    "codex": {"user": "0.177.3", "rooms": "0.174.0"},
                    "agy": {"user": "1.5.29", "rooms": "1.5.29"},
                    "unused": {"user": "none", "rooms": "none"},
                },
            }), encoding="utf-8")
            doctor = self.doctor(cli_versions=status, clock=lambda: now)
            lines = self.text(doctor)
            self.assertIn("PASS  room CLI 'claude' matches host user version (2.1.101)", lines)
            self.assertIn("PASS  room CLI 'agy' matches host user version (1.5.29)", lines)
            self.assertIn("WARN  room CLI 'codex' matches host user version (rooms=0.174.0, user=0.177.3)", lines)
            self.assertNotIn("unused", lines)
            # Stale sync (> 1h) warns loudly
            stale_doctor = self.doctor(cli_versions=status, clock=lambda: now + 7200)
            self.assertIn("WARN  room CLI version sync ran recently", self.text(stale_doctor))
            # Corrupt/unreadable file warns cleanly without crashing
            status.write_text("{not-json", encoding="utf-8")
            self.assertIn("WARN  room CLI versions file", self.text(doctor))


class Cli(unittest.TestCase):
    def test_the_commands_exist(self) -> None:
        args = parser().parse_args(["doctor", "--config", "host.toml"])
        self.assertEqual((args.command, args.config), ("doctor", Path("host.toml")))
        args = parser().parse_args(["approve", "ask", "--config", "h.toml", "brake-stop", "o/r"])
        self.assertEqual((args.what, args.repo), ("brake-stop", "o/r"))
        parser().parse_args(["brake", "--config", "h.toml"])


class GitHubReads(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.token = Path(tmp.name) / "token"
        self.token.write_text(TOKEN)

    def forge(self, routes: Mapping[tuple[str, str], Response]) -> GitHubForge:
        return GitHubForge(self.token, lambda repo: Path("/nonexistent"), transport=Stub(routes))

    def test_classic_protection_and_rulesets_are_combined(self) -> None:
        forge = self.forge({
            ("GET", "/repos/o/r/branches/main/protection"): Response(200, {
                "required_status_checks": {"contexts": ["old"], "checks": [{"context": "ci"}]},
                "required_pull_request_reviews": {"required_approving_review_count": 1}}, {}),
            ("GET", "/repos/o/r/rules/branches/main"): Response(200, [
                {"type": "merge_queue", "parameters": {}},
                {"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "lint"}]}},
                {"type": "pull_request", "parameters": {"required_approving_review_count": 2}}], {}),
        })  # fmt: skip
        self.assertEqual(forge.branch_protection("o/r", "main"), BranchProtection(("ci", "lint", "old"), 2, True, True))

    def test_an_unprotected_branch_and_unreadable_rules(self) -> None:
        self.assertEqual(self.forge({}).branch_protection("o/r", "main"), BranchProtection())
        forge = self.forge({("GET", "/repos/o/r/branches/main/protection"): Response(403, {"message": "x"}, {})})
        with self.assertRaises(ForgeRejected):
            forge.branch_protection("o/r", "main")

    def test_an_environment_is_protected_only_with_required_reviewers(self) -> None:
        reviewers = {"protection_rules": [{"type": "required_reviewers"}]}
        timer = {"protection_rules": [{"type": "wait_timer"}]}
        forge = self.forge({
            ("GET", "/repos/o/r/environments/production"): Response(200, reviewers, {}),
            ("GET", "/repos/o/r/environments/staging"): Response(200, timer, {}),
        })  # fmt: skip
        self.assertTrue(forge.environment_protected("o/r", "production"))
        self.assertFalse(forge.environment_protected("o/r", "staging"))
        self.assertFalse(forge.environment_protected("o/r", "missing"))


class Wiring(unittest.TestCase):
    """The host file builds a gate whose merges wait for the brake and the doctor, and whose doctor sees the host."""

    def test_the_host_file_wires_the_brake_the_doctor_and_the_merge_stop(self) -> None:
        from autopilot import wiring

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "token").write_text("t\n")
            (root / "state").mkdir()
            host = root / "host.toml"
            host.write_text(f"""
[gate]
ledger = "{root}/state/ledger.db"
mirrors = "{root}/state/mirrors"
forge = {{ plugin = "autopilot.plugins.forge_github:GitHubForge", token_file = "{root}/token" }}
isolation = {{ plugin = "autopilot.plugins.isolation_local:LocalIsolation" }}
notifier = {{ plugin = "autopilot.plugins.notify_log:LogNotifier", path = "{root}/state/notices.log" }}
deps_cache = "{root}/deps"
[gate.doctor]
paths = {{ rooms = "{root}/rooms" }}
[team]
writer = "claude"
[agents.claude]
family = "anthropic"
write = ["claude", "-p"]
read_only = ["claude", "-p"]
output = "json"
final_text = "result"
[repos."o/r".options]
"intake.assignee" = "me"
[repos."o/r".doctor]
reviews = 1
[repos."o/r".tests]
python = false
projects = [{{ dir = "web", tool = "vitest", command = "v", install = ["ci"], cache_inputs = ["lock.json"] }}]
[repos."o/r".acceptance]
command = "accept"
e2e_specs = ["web/e2e/**/*.spec.ts"]
""")
            gate = wiring.build(host)
            self.addCleanup(gate.ledger.close)
            assert gate.brake is not None and gate.doctor is not None
            (spec,) = gate.doctor.repos()
            self.assertEqual((spec.repo, spec.base_branch, spec.reviews_required, spec.gate_merges),
                             ("o/r", "main", 1, True))  # fmt: skip
            self.assertEqual(gate.doctor.programs, ("claude",))
            self.assertEqual(gate.flow.checkers("o/r").rules.deps_cache, f"{root}/deps")  # the one the launcher uses
            self.assertEqual(gate.flow.checkers("o/r").rules.live_specs, ("web/e2e/**/*.spec.ts",))  # run at acceptance
            # A checker is built per use: base-side test results are kept in one cache all of them share.
            self.assertIs(gate.flow.checkers("o/r").results, gate.flow.checkers("o/r").results)
            self.assertEqual(gate.doctor.deps_cache, root / "deps")
            self.assertIn("WARN  the dependency cache folder", "\n".join(f.line() for f in gate.doctor.host_findings()))
            self.assertEqual(set(gate.doctor.paths), {"ledger folder", "mirrors", "notices", "rooms"})
            self.assertIn("not checked yet", gate.flow.merge_hold("o/r"))  # no verdict yet: merging waits
            gate.ledger.record(EventKind.FACT, "doctor:o/r", {"doctor": {"at": 1.0, "blocking": []}})
            self.assertEqual(gate.flow.merge_hold("o/r"), "")
            gate.brake.hold("o/r", "stop", "a")
            self.assertIn("owner holds merging stopped", gate.flow.merge_hold("o/r"))
            self.assertIn("owner holds merging stopped", gate.flow.broker.merge_stop("o/r"))
            gate.brake.hold("o/r", "", "b")
            blocking = {"doctor": {"at": 1.0, "blocking": ["o/r: main requires status checks"]}}
            gate.ledger.record(EventKind.FACT, "doctor:o/r", blocking)  # a blocking verdict holds merging too
            self.assertIn("doctor: o/r: main requires status checks", gate.flow.broker.merge_stop("o/r"))


if __name__ == "__main__":
    unittest.main()
