"""Shadow run: v2's decisions next to v1's on the same issues and pull requests, reading only (SPEC §8)."""

from __future__ import annotations

import json
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from autopilot.gate.flow import HOLD_LABEL, RepoConfig
from autopilot.kernel.interfaces import ChangedFile, ForgeRejected, Issue
from autopilot.kernel.options import HIGH_RISK_DIRS
from autopilot.shadow import (
    AUTO,
    OWNER_FIRST,
    OWNER_MERGES,
    V1_RISK_DIRS,
    ShadowError,
    V1Project,
    WriteRefused,
    failed_pass,
    get_only,
    github_reader,
    read_settings,
    run_once,
    summary,
    to_repo_config,
    v1_scan,
    v2_disposition,
)

AT = 1_796_637_600.0  # 2026-12-07 10:00 UTC
MONEY = "api/x/credits.service.ts"


def changed(path: str, patch: str | None = "@@\n+x\n", previous: str = "") -> ChangedFile:
    return ChangedFile(path, previous, patch)


class Reader:
    def __init__(self, issues: Sequence[Issue] = (), files: dict[int, tuple[ChangedFile, ...]] | None = None) -> None:
        self.list = list(issues)
        self.files = files or {}
        self.file_calls: list[int] = []
        self.holders: dict[int, bool | Exception] = {}

    def issues(self, repo: str, *, assignee: str) -> Sequence[Issue]:
        return [i for i in self.list if assignee in i.assignees]

    def held(self, repo: str, number: int, label: str) -> bool:
        answer = self.holders.get(number, True)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def pull_files(self, repo: str, number: int) -> tuple[ChangedFile, ...]:
        self.file_calls.append(number)
        if number not in self.files:
            raise ForgeRejected(f"GET /repos/{repo}/pulls/{number}/files: not found or not visible to the token")
        return self.files[number]


def issue(number: int, *labels: str) -> Issue:
    return Issue(number, f"t{number}", "", frozenset(labels), frozenset({"me"}), "me")


class ShadowTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.v1 = self.root / "v1.json"
        self.out = self.root / "out"
        self.state: dict[str, Any] = {
            "version": 1,
            "projects": [
                {"name": "app", "kind": "issue", "enabled": True},
                {"name": "chores", "kind": "routine", "enabled": True},
            ],
            "units": [],
            "workflows": {},
        }
        self.units([("o/app", 7, "paused", None, None, None)])
        extra = {"high_risk_paths": ["api/modules/egress"], "auto_merge_pr": True}
        self.workflow("app", {"repos": ["o/app"], "assignee": "me", "trust_tier": "T4", "extra": extra})

    def units(self, rows: list[tuple[object, ...]], *, fresh: bool = False) -> None:
        columns = ("repo", "issue_number", "status", "pr_number", "risk_classes_json", "merged_at")
        if fresh:
            self.state["units"] = []
        self.state["units"] += [dict(zip(columns, row, strict=True)) for row in rows]
        self.v1.write_text(json.dumps(self.state))

    def workflow(self, name: str, data: dict[str, object]) -> None:
        self.state["workflows"][name] = f"---\n{json.dumps(data)}\n---\nbody\n"
        self.v1.write_text(json.dumps(self.state))

    def gate(
        self, files: tuple[ChangedFile, ...], risk: object = None, settings: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        self.units([("o/app", 40, "done", 400, json.dumps(risk) if risk is not None else None, None)], fresh=True)
        record = run_once(self.v1, self.out, Reader(files={400: files}), settings=settings, clock=lambda: AT)
        (decision,) = [d for d in record["decisions"] if d["kind"] == "gate"]
        return dict(decision)

    def test_the_forge_it_is_given_can_only_read(self) -> None:
        sent: list[str] = []

        def inner(method: str, url: str, headers: object, data: object) -> str:
            sent.append(method)
            return "ok"

        send = get_only(inner)
        self.assertEqual(send("GET", "https://x/a", {}, None), "ok")
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            with self.assertRaises(WriteRefused):
                send(method, "https://x/a", {}, b"{}")
        self.assertEqual(sent, ["GET"])
        token = self.root / "token"
        token.write_text("t" * 40)
        reached: list[str] = []

        def github(method: str, url: str, headers: object, data: object) -> object:
            from autopilot.plugins.forge_github import Response

            reached.append(method)
            head = {"number": 1, "head": {"ref": "b", "sha": "a" * 40}, "base": {"ref": "main"}, "state": "open"}
            return Response(200, head, {})

        forge = github_reader(token, github)
        with self.assertRaises(WriteRefused):
            forge.comment("o/r", 1, "hello")
        with self.assertRaises(WriteRefused):
            forge.merge("o/r", 1, expected_head="a" * 40, expected_base="main")
        self.assertEqual(set(reached), {"GET"})

    def test_v2_built_in_high_risk_directories_cover_v1s(self) -> None:
        # Shadow pass of 2026-12-06: without these, three v1 "money" pull requests (credits/) got one family.
        self.assertEqual(sorted(set(V1_RISK_DIRS) - set(HIGH_RISK_DIRS)), [])

    def test_the_port_of_v1s_scan(self) -> None:
        self.assertEqual(v1_scan(["a/credits/x.ts", "docs/credits/y.md"], {}, {}), {"money": ["a/credits/x.ts"]})
        self.assertIn("access_control", v1_scan(["src/auth.service.ts", "x/a.guard.ts"], {}, {}))
        self.assertIn("prod_change", v1_scan(["apps/jp-prod/values.yaml"], {}, {}))
        lines = {"db/run.sql": ["DROP TABLE users;"], "test/x.sql": ["DROP TABLE t"]}
        found = v1_scan(["db/run.sql", "test/x.sql"], lines, {})
        self.assertEqual(found, {"destructive_data": ["db/run.sql: DROP TABLE/DATABASE/SCHEMA"]})
        self.assertIn("money", v1_scan(["lib/fees.ts"], {}, {"ask_before_paths": {"money": ["lib/fees*"]}}))

    def test_v1_settings_become_v2_settings_that_guard_at_least_as_much(self) -> None:
        cfg = to_repo_config(V1Project("p", "o/r", "me", "dev", ("agent:auto",), (), ("apps/jp-prod/**",)))
        self.assertEqual((cfg.require_label, cfg.base_branch, cfg.assignee), ("agent:auto", "dev", "me"))
        self.assertIn("jp-prod", cfg.high_risk_dirs)
        self.assertIn("migrations", cfg.high_risk_dirs)
        with self.assertRaises(ShadowError):
            to_repo_config(V1Project("p", "o/r", "me", "main", ("a", "b"), (), ()))
        more = to_repo_config(V1Project("p", "o/r", "me", "main", (), (), ()), {"o/r": {"migration_dirs": ["db/m"]}})
        self.assertEqual(more.migration_dirs, ("db/m",))

    def test_v1_label_defaults_are_v1s(self) -> None:
        self.workflow("app", {"repos": ["o/app"], "assignee": "me", "extra": {"require_labels": ["go"]}})
        reader = Reader([issue(1, "go", "agent:blocked"), issue(2), issue(3, "Go", "Agent:Blocked")])
        record = run_once(self.v1, self.out, reader, clock=lambda: AT)
        by = {d["ticket"]: d for d in record["decisions"]}
        self.assertEqual(by["o/app#1"]["v1"]["why"], "skip label agent:blocked")  # v1's default skip list
        self.assertEqual(by["o/app#2"]["v1"]["why"], "missing label go")  # extra.require_labels fallback
        self.assertEqual(by["o/app#3"]["v1"]["why"], "skip label agent:blocked")  # v1 ignores case

    def test_a_project_without_a_plain_assignee_cannot_be_compared(self) -> None:
        self.workflow("app", {"repos": ["o/app"], "assignee": "@me"})
        record = run_once(self.v1, self.out, Reader(), clock=lambda: AT)
        self.assertIn("is not a login", record["errors"][0])

    def test_intake_differences_carry_a_reason_or_are_unexplained(self) -> None:
        reader = Reader([issue(1), issue(2, "agent:blocked"), issue(3, HOLD_LABEL), issue(5, HOLD_LABEL), issue(7)])
        reader.holders[5] = ForgeRejected("events: 404")
        record = run_once(self.v1, self.out, reader, clock=lambda: AT)
        by = {d["ticket"]: d for d in record["decisions"]}
        self.assertTrue(by["o/app#1"]["agree"])
        self.assertTrue(by["o/app#2"]["agree"])  # v1's skip label is a v2 hold label
        self.assertIn("v2's own label", by["o/app#3"]["explained"])
        self.assertIn("carries v1's work over", by["o/app#7"]["explained"])
        self.assertEqual(record["errors"], ["o/app#5 (hold label): events: 404"])  # held, and the pass says why
        reader.holders[2] = False  # a skip label from someone without write access: v2 does not count it
        again = run_once(self.v1, self.out, reader, clock=lambda: AT + 60)
        self.assertIn("write access", {d["ticket"]: d for d in again["decisions"]}["o/app#2"]["explained"])

    def test_v2_leaves_an_irreversible_line_to_the_owner_but_not_a_style_class(self) -> None:
        cfg = RepoConfig("o/app", assignee="me")
        who, _, why = v2_disposition(["db/reset.sql"], cfg, {"db/reset.sql": ["TRUNCATE users;"]})
        self.assertEqual((who, why), (OWNER_MERGES, ["irreversible: db/reset.sql: TRUNCATE"]))
        who, _, _ = v2_disposition(["web/a.tsx"], cfg, {"web/a.tsx": ['<p className="truncate">']})
        self.assertEqual(who, AUTO)

    def test_who_merges_is_compared_not_just_the_risk(self) -> None:
        both = self.gate((changed("src/a.ts"),))
        self.assertEqual((both["v1"]["who"], both["v2"]["who"], both["agree"]), (AUTO, AUTO, True))

    def test_where_v1_never_merges_by_itself_v2_merging_is_not_explained(self) -> None:
        self.workflow("app", {"repos": ["o/app"], "assignee": "me", "trust_tier": "T1"})
        owner = self.gate((changed("src/a.ts"),))
        self.assertEqual((owner["v1"]["who"], owner["v2"]["who"], owner["explained"]), (OWNER_MERGES, AUTO, ""))
        self.assertIn("no_auto_merge", owner["v1"]["why"][0])

    def test_a_v1_draft_for_risk_is_explained_only_when_v2_reviews_with_two_families(self) -> None:
        guarded = self.gate((changed("api/guards/a.ts"),), {"access_control": ["api/guards/a.ts"]})
        self.assertEqual((guarded["v1"]["who"], guarded["v2"]["families"], guarded["agree"]), (OWNER_MERGES, 2, False))
        self.assertIn("SPEC §5.1", guarded["explained"])

    def test_a_content_reason_is_not_explained_by_v2s_directory_rule(self) -> None:
        # v1 reads a lower-case "truncate" as SQL, v2 does not: a high-risk directory does not explain it.
        style = self.gate((changed("api/auth/row.tsx", '@@\n+<p className="truncate text-sm">\n'),))
        self.assertEqual((style["v2"]["families"], style["agree"], style["explained"]), (2, False, ""))
        drop = self.gate((changed("api/auth/job.ts", "@@\n+await sql`DROP TABLE users`\n"),))
        self.assertEqual((drop["v2"]["who"], drop["agree"]), (OWNER_MERGES, True))  # v2's own scan

    def test_v1s_size_limit_on_merging_by_itself(self) -> None:
        big = self.gate(tuple(changed(f"src/f{n}.ts") for n in range(26)))
        self.assertEqual((big["v1"]["who"], big["v2"]["families"]), (OWNER_MERGES, 2))
        self.assertIn("size_limit: 26 files", big["v1"]["why"][0])
        self.assertIn("v2 merges after two review families", big["explained"])
        mixed = self.gate((changed("pyproject.toml"), *(changed(f"src/f{n}.ts") for n in range(25))))
        self.assertIn("v2 merges after two review families", mixed["explained"])  # a risky file among them
        both = self.gate(tuple(changed(f"src/f{n}.ts", "@@\n" + "+x\n" * 50) for n in range(26)))
        self.assertEqual(both["explained"], "")  # v1 also stopped on lines, which v2 does not count
        files = (changed("26 files"), *(changed(f"src/f{n}.ts") for n in range(25)))
        named = self.gate(files, {"privacy": ["26 files"]})
        self.assertEqual(named["explained"], "")  # a file named like the count is not a risky path to v2
        long = self.gate((changed("src/a.ts", "@@\n" + "+x\n" * 1201),))  # v2 counts files, not lines
        self.assertEqual((long["v1"]["who"], long["v2"]["families"], long["explained"]), (OWNER_MERGES, 1, ""))

    def test_a_guard_v2_would_lose_is_unexplained(self) -> None:
        lost = self.gate((changed("api/x/fees.ts"),), {"money": ["api/x/fees.ts"], "review_degraded": ["x"]})
        self.assertEqual((lost["v2"]["families"], lost["agree"], lost["explained"]), (1, False, ""))

    def test_a_draft_only_for_an_unsettled_review_says_so(self) -> None:
        unsettled = self.gate((changed("src/a.ts"),), {"review_unresolved": ["src/a.ts:1 wrong"]})
        self.assertEqual((unsettled["v1"]["who"], unsettled["agree"]), (OWNER_MERGES, False))
        self.assertIn("did not settle", unsettled["explained"])

    def test_a_difference_checked_by_hand_is_explained_only_while_v1s_reasons_are_the_same(self) -> None:
        css = (changed("web/row.tsx", '@@\n+<span className="block truncate text-xs">\n'),)
        flagged = self.gate(css)
        self.assertEqual((flagged["v1"]["who"], flagged["explained"]), (OWNER_MERGES, ""))
        reason = "v1 read the CSS class 'truncate' as SQL TRUNCATE"
        accepted = {"o/app": {"accepted": {"400": {"reason": reason, "v1_why": flagged["v1"]["why"]}}}}
        self.assertEqual(self.gate(css, settings=accepted)["explained"], f"checked by hand: {reason}")
        other = {"o/app": {"accepted": {"401": {"reason": reason, "v1_why": flagged["v1"]["why"]}}}}
        self.assertEqual(self.gate(css, settings=other)["explained"], "")
        worse = (*css, changed("db/run.ts", "@@\n+await sql`DROP TABLE users`\n"))
        self.assertEqual(self.gate(worse, settings=accepted)["explained"], "")  # a new reason on the same pull

    def test_v1s_owner_first_paths_need_v2_to_wait_too(self) -> None:
        migration = (changed("api/prisma/migrations/1/migration.sql"),)
        missed = self.gate(migration)
        self.assertEqual((missed["v1"]["who"], missed["v2"]["who"], missed["explained"]), (OWNER_FIRST, AUTO, ""))
        met = self.gate(migration, settings={"o/app": {"migration_dirs": ["api/prisma/migrations"]}})
        self.assertEqual((met["v2"]["who"], met["agree"]), (OWNER_MERGES, False))
        self.assertIn("the owner merges it", met["explained"])
        secret = self.gate((changed("config/.env.prod"),))
        self.assertEqual((secret["v1"]["who"], secret["v1"]["why"], secret["explained"]),
                         (OWNER_FIRST, ["secret_change: config/.env.prod"], ""))  # fmt: skip

    def test_v1s_content_scan_is_replayed_and_what_cannot_be_is_unknown(self) -> None:
        dropped = self.gate((changed("src/job.ts", "@@\n+await db.$executeRaw`TRUNCATE TABLE users`\n"),))
        self.assertEqual((dropped["v1"]["who"], dropped["v1"]["source"]), (OWNER_MERGES, "recomputed"))
        self.assertEqual(dropped["explained"], "")  # v2 has no content scan: a lowered guard, shown as such
        plus = self.gate((changed("src/job.ts", "@@\n++await sql`DROP TABLE x`\n"),))
        self.assertEqual(plus["v1"]["who"], OWNER_MERGES)  # an added line that itself starts with "+"
        moved = self.gate((changed("README", previous=".github/ci.yml"),))
        self.assertEqual(moved["v2"]["who"], OWNER_FIRST)  # moving a file out of a rule path is a rule change
        for files in ((changed("src/big.ts", None),), (changed("src/b.ts", previous="src/a.ts"),),
                      (changed("package.json"),)):  # fmt: skip
            unknown = self.gate(files)
            self.assertEqual((unknown["v1"]["who"], unknown["agree"], unknown["explained"]), (None, False, ""))

    def test_one_unreadable_pull_request_does_not_blind_the_rest(self) -> None:
        self.units([("o/app", 40, "done", 400, None, None), ("o/app", 41, "done", 410, None, None)])
        record = run_once(self.v1, self.out, Reader(files={410: (changed("src/a.ts"),)}), clock=lambda: AT)
        self.assertEqual([d["pull"] for d in record["decisions"] if d["kind"] == "gate"], [410])
        self.assertEqual(len(record["errors"]), 1)
        self.assertIn("o/app#400 (files)", record["errors"][0])

    def test_only_merged_pull_requests_are_read_once(self) -> None:
        self.units([("o/app", 40, "done", 400, None, "x"), ("o/app", 41, "done", 410, None, None)])
        reader = Reader(files={400: (changed("a.ts"),), 410: (changed("b.ts"),)})
        run_once(self.v1, self.out, reader, clock=lambda: AT)
        run_once(self.v1, self.out, reader, clock=lambda: AT + 3600)
        self.assertEqual(sorted(reader.file_calls), [400, 410, 410])

    def test_only_complete_passes_count_as_observed_days(self) -> None:
        self.units([("o/app", 40, "done", 400, json.dumps({"money": ["api/x/fees.ts"]}), None)])
        run_once(self.v1, self.out, Reader(files={400: (changed("api/x/fees.ts"),)}), clock=lambda: AT)
        run_once(self.v1, self.out, Reader(), clock=lambda: AT + 86_400)  # next day: the pull request cannot be read
        self.state["projects"] = []
        self.v1.write_text(json.dumps(self.state))
        run_once(self.v1, self.out, Reader(), clock=lambda: AT + 2 * 86_400)  # nothing to compare is not a day
        lines = summary(self.out)
        self.assertIn("2026-12-07: 1 passes (0 incomplete)", lines[0])
        self.assertIn("2026-12-08: 1 passes, none complete", lines[1])
        self.assertIn("2026-12-09: 1 passes, none complete: v1 has no enabled issue projects", lines[2])
        self.assertIn("days observed (a complete pass): 1; the switch needs at least 7", lines)
        self.assertIn("unexplained differences in the latest complete pass: 1", lines)
        self.assertTrue(any(x.startswith("- gate o/app#40 pull 400:") and "fees.ts" in x for x in lines))
        self.units([("o/app", 40, "done", 400, json.dumps({"money": ["api/guards/fees.ts"]}), None)], fresh=True)
        self.state["projects"] = [{"name": "app", "kind": "issue", "enabled": True}]
        self.v1.write_text(json.dumps(self.state))
        reader = Reader(files={400: (changed("api/guards/fees.ts"),)})
        run_once(self.v1, self.out, reader, clock=lambda: AT + 3 * 86_400)
        lines = summary(self.out)
        self.assertIn("unexplained differences in the latest complete pass: 0", lines)
        self.assertIn("seen earlier, gone from the latest complete pass: 1", lines)
        self.units(
            [
                ("o/app", 40, "done", 400, json.dumps({"money": ["api/guards/fees.ts"]}), None),
                ("o/app", 41, "done", 410, json.dumps({"money": ["api/x/fees.ts"]}), None),
            ],
            fresh=True,
        )
        reader = Reader(files={410: (changed("api/x/fees.ts"),)})  # 400 cannot be read: an incomplete pass
        run_once(self.v1, self.out, reader, clock=lambda: AT + 3 * 86_400 + 3600)
        lines = summary(self.out)
        self.assertIn("unexplained differences in the latest complete pass: 0", lines)
        self.assertIn("seen after the latest complete pass, not yet confirmed by one: 1", lines)
        self.assertTrue(any(x.startswith("- gate o/app#41 pull 410:") for x in lines))

    def test_a_pass_that_cannot_start_is_recorded(self) -> None:
        self.v1.unlink()
        record = run_once(self.v1, self.out, Reader(), clock=lambda: AT)
        self.assertIn("v1 snapshot", record["errors"][0])
        failed_pass(self.out, "reading v1's state failed", clock=lambda: AT + 1)
        self.assertIn("2 passes, none complete: reading v1's state failed", summary(self.out)[0])

    def test_the_command_records_a_pass_whose_settings_are_wrong(self) -> None:
        from autopilot.__main__ import main

        bad = self.root / "s.toml"
        bad.write_text("[nope]\n")
        token = self.root / "token"
        token.write_text("t" * 40)
        code = main(["shadow", "run", "--v1", str(self.v1), "--out", str(self.out), "--token-file", str(token),
                     "--settings", str(bad)])  # fmt: skip
        self.assertEqual(code, 1)
        self.assertIn("none complete: ShadowError", summary(self.out)[0])

    def test_settings_are_checked(self) -> None:
        bad = self.root / "s.toml"
        for text in (
            '[repos."o/r"]\nmigration_dir = ["x"]\n',
            '[repos."o/r".accepted]\n"12" = "a reason without the v1 reasons it answers"\n',
            '[repos."o/r".accepted."12"]\nreason = " "\nv1_why = ["x"]\n',
        ):
            bad.write_text(text)
            with self.assertRaises(ShadowError):
                read_settings(bad)


class CopyTest(unittest.TestCase):
    """install/shadow_copy.py: v1's state as one JSON document, read as v1's user."""

    def test_snapshot(self) -> None:
        import importlib.util
        import sqlite3

        source = Path(__file__).parents[1] / "install" / "shadow_copy.py"
        spec = importlib.util.spec_from_file_location("shadow_copy", source)
        assert spec and spec.loader
        copy = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(copy)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = sqlite3.connect(root / "a.db")
            db.execute("create table projects (project_id, kind, enabled)")
            columns = "repo, issue_number, status, pr_number, risk_classes_json, merged_at, x"
            db.execute(f"create table work_units ({columns})")
            db.execute("insert into projects values ('app', 'issue', 1)")
            db.execute("insert into work_units values ('o/app', 1, 'done', 2, null, null, 'ignored')")
            db.commit()
            db.close()
            (root / "p" / "app").mkdir(parents=True)
            (root / "p" / "app" / "WORKFLOW.md").write_text("---\n{}\n---\n")
            (root / "p" / "linked").mkdir()
            (root / "p" / "linked" / "WORKFLOW.md").symlink_to(root / "a.db")
            with self.assertRaises(OSError):  # never read through a symbolic link
                copy.snapshot(str(root / "a.db"), str(root / "p"))
            (root / "p" / "linked" / "WORKFLOW.md").unlink()
            data = copy.snapshot(str(root / "a.db"), str(root / "p"))
            self.assertEqual(data["units"], [{"repo": "o/app", "issue_number": 1, "status": "done", "pr_number": 2,
                                              "risk_classes_json": None, "merged_at": None}])  # fmt: skip
            self.assertEqual(sorted(data["workflows"]), ["app"])
            self.assertEqual(data["projects"], [{"name": "app", "kind": "issue", "enabled": True}])


if __name__ == "__main__":
    unittest.main()
