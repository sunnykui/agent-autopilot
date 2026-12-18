from __future__ import annotations

import unittest

from autopilot.gate.flow import MAX_BASE_SYNCS, _scope_tokens, _scopes_conflict


class ScopeTokensTest(unittest.TestCase):
    def test_extracts_conventional_scope_and_paths(self) -> None:
        a = _scope_tokens("refactor(knowledge-client): 拆分 features/mindpop/components/Sheets.tsx", "")
        b = _scope_tokens("fix(knowledge-client): 修复 features/mindpop 无障碍", "")
        c = _scope_tokens("fix(knowledge-backend): 公开搜索接口限流", "涉及 apps/knowledge/backend/src/gameplay")
        self.assertTrue(a & b)
        self.assertFalse(a & c)
        self.assertIn("scope:knowledge-client", a)
        self.assertIn("path:features/mindpop", a)
        self.assertIn("path:apps/knowledge/backend", c)

    def test_issues_naming_different_files_of_one_module_do_not_block_each_other(self) -> None:
        css = "apps/knowledge/client/src/features/gameplay/styles/"
        a = _scope_tokens(
            "refactor(knowledge-client): [1/6] 迁移 skins-and-sheets.css", f"范围: {css}skins-and-sheets.css"
        )
        b = _scope_tokens(
            "refactor(knowledge-client): [2/6] 迁移 feedback-and-dock.css", f"范围: {css}feedback-and-dock.css"
        )
        c = _scope_tokens("refactor(knowledge-client): 重做 skins-and-sheets 的弹层", f"改 {css}skins-and-sheets.css")
        d = _scope_tokens("refactor(knowledge-client): 整体调整客户端", "不点名具体文件")
        self.assertFalse(_scopes_conflict(a, [b]))
        self.assertTrue(_scopes_conflict(a, [c]))
        self.assertTrue(_scopes_conflict(a, [d]))  # one names no file: the coarse scope decides
        self.assertTrue(_scopes_conflict(d, [a]))
        self.assertFalse(_scopes_conflict(a, []))

    def test_too_many_named_files_means_a_broad_issue(self) -> None:
        body = " ".join(f"apps/knowledge/client/src/f{i}.ts" for i in range(12))
        tokens = _scope_tokens("refactor(knowledge-client): 大改", body)
        self.assertFalse(any(t.startswith("file:") for t in tokens))

    def test_empty_scope_never_blocks(self) -> None:
        self.assertEqual(_scope_tokens("Fix typo", "general doc fix"), frozenset())

    def test_shared_i18n_and_openapi_hotspots_serialize_within_same_module_only(self) -> None:
        ui_a = _scope_tokens(
            "feat(web-client): 新增充值弹窗多语言文案",
            "修改 apps/web/src/features/billing/TopupModal.tsx 与 locales/zh-CN.json",
        )
        ui_b = _scope_tokens(
            "fix(web-client): 修正个人页 i18n 翻译缺失",
            "修改 apps/web/src/features/profile/ProfileCard.tsx",
        )
        ui_plain = _scope_tokens(
            "fix(web-client): 修正按钮间距",
            "修改 apps/web/src/features/header/NavButton.tsx",
        )
        api_i18n = _scope_tokens(
            "feat(api-server): 错误码国际化映射",
            "修改 apps/api/src/errors/i18n_codes.py",
        )
        self.assertIn("hotspot:i18n", ui_a)
        self.assertIn("hotspot:i18n", ui_b)
        self.assertTrue(_scopes_conflict(ui_a, [ui_b]))  # different .tsx files, shared locale hotspot in web-client
        self.assertFalse(_scopes_conflict(ui_a, [ui_plain]))  # plain UI file without i18n runs in parallel
        self.assertFalse(_scopes_conflict(ui_a, [api_i18n]))  # different module runs in parallel

    def test_logins_example_proactively_renews_agy_before_writer_expiry_window(self) -> None:
        import json
        from pathlib import Path

        cfg = json.loads((Path(__file__).resolve().parent.parent / "install" / "logins.example.json").read_text())
        self.assertGreaterEqual(int(cfg["logins"]["agy"]["renew"]["below_seconds"]), 1800)

    def test_max_base_syncs_bumped(self) -> None:
        self.assertGreaterEqual(MAX_BASE_SYNCS, 5)



class VerifyOnlyProjectTest(unittest.TestCase):
    def test_parse_verify_only_project_and_writer_note(self) -> None:
        from autopilot.gate import jsprojects

        python, projects = jsprojects.parse(
            {
                "python": False,
                "projects": [
                    {
                        "dir": ".",
                        "tool": "none",
                        "node": "22",
                        "install": ["pnpm install --frozen-lockfile"],
                        "cache_inputs": ["package.json", "pnpm-lock.yaml"],
                        "verify": "pnpm typecheck",
                    }
                ],
            },
            "tests",
        )
        self.assertFalse(python)
        self.assertEqual(len(projects), 1)
        self.assertEqual(projects[0].tool, "none")
        self.assertEqual(projects[0].command, "")
        note = jsprojects.writer_note([{"dir": ".", "tool": "none", "path": "", "verify": "pnpm typecheck"}])
        self.assertIn("pnpm typecheck", note)
        self.assertNotIn("jest", note)
        self.assertNotIn("vitest", note)


    def test_work_deps_stages_monorepo_node_modules_and_excludes_all(self) -> None:
        import json
        import os
        import subprocess
        import sys
        import tempfile
        from pathlib import Path

        from autopilot.gate import jsprojects

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            (repo / ".git" / "info").mkdir(parents=True)
            (repo / "package.json").write_text("{}")
            (repo / "apps" / "api").mkdir(parents=True)
            cache = base / "cache"
            (cache / "node_modules" / ".pnpm" / "pkg").mkdir(parents=True)
            (cache / "node_modules" / ".pnpm" / "pkg" / "index.js").write_text("ok")
            (cache / "apps" / "api" / "node_modules").mkdir(parents=True)
            os.symlink("../../../node_modules/.pnpm/pkg", cache / "apps" / "api" / "node_modules" / "pkg")
            (cache / ".gate-deps-manifest.json").write_text(
                json.dumps(["node_modules", "apps/api/node_modules"])
            )
            spec = [{"dir": ".", "cache": str(cache)}]
            done = subprocess.run(
                [sys.executable, "-I", "-c", jsprojects.WORK_DEPS, str(repo), json.dumps(spec)],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(done.stdout.strip(), "ready .")
            self.assertTrue((repo / "node_modules" / ".pnpm" / "pkg" / "index.js").is_file())
            self.assertEqual((repo / "apps" / "api" / "node_modules" / "pkg" / "index.js").read_text(), "ok")
            excl = (repo / ".git" / "info" / "exclude").read_text().splitlines()
            self.assertIn("/node_modules/", excl)
            self.assertIn("/apps/api/node_modules/", excl)

    def test_fit_diff_for_prompt_caps_large_diff_with_file_stat(self) -> None:
        from autopilot.gate.review import _fit_diff_for_prompt

        small = "diff --git a/a.ts b/a.ts\n+hello\n"
        self.assertEqual(_fit_diff_for_prompt(small, limit=1000), small)

        big = (
            "diff --git a/src/a.ts b/src/a.ts\n"
            + ("-old line\n" * 500)
            + "diff --git a/src/b.ts b/src/b.ts\n"
            + ("+new line\n" * 500)
        )
        capped = _fit_diff_for_prompt(big, limit=2000)
        self.assertLessEqual(len(capped), 2200)
        self.assertIn("src/a.ts (+0/-500)", capped)
        self.assertIn("src/b.ts (+500/-0)", capped)
        self.assertIn("diff truncated", capped)

    def test_verify_only_repo_runs_condition4_verify_without_telling_writer_to_add_tests(self) -> None:
        import subprocess
        import tempfile
        from pathlib import Path

        from autopilot.gate import jsprojects
        from autopilot.gate.mirror import Mirror
        from autopilot.gate.testcheck import TestChecker, TestRules
        from autopilot.kernel.ledger import Ledger, Verdict
        from autopilot.plugins.isolation_local import LocalIsolation

        def git(cwd: Path, *args: str) -> str:
            return subprocess.check_output(["git", *args], cwd=cwd, text=True).strip()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            remote = root / "remote"
            remote.mkdir()
            git(remote, "init", "-q")
            (remote / "a.ts").write_text("export const x = 1;\n")
            (remote / "package.json").write_text("{}\n")
            git(remote, "add", "-A")
            git(remote, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "base")
            base = git(remote, "rev-parse", "HEAD")

            (remote / "a.ts").write_text("export const x = 2;\n")
            git(remote, "add", "-A")
            git(remote, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "cand")
            head = git(remote, "rev-parse", "HEAD")

            subprocess.run(["git", "clone", "-q", "--bare", str(remote), str(root / "mirror.git")], check=True)
            mirror = Mirror(root / "mirror.git")
            ledger = Ledger(root / "l.db")
            self.addCleanup(ledger.close)
            ledger.create_ticket("o/r#1", "o/r")
            ledger.create_ticket("o/r#2", "o/r")

            rules_ok = TestRules(
                python=False,
                required=False,
                projects=jsprojects.parse(
                    {"python": False, "projects": [{"dir": ".", "tool": "none", "verify": "test -f a.ts"}]}, "t"
                )[1],
            )
            checker_ok = TestChecker(mirror, ledger, LocalIsolation(), rules=rules_ok)
            self.assertEqual(checker_ok.run_record("o/r#1", base, head), Verdict.PASS)

            rules_fail = TestRules(
                python=False,
                required=False,
                projects=jsprojects.parse(
                    {"python": False, "projects": [{"dir": ".", "tool": "none", "verify": "grep -q 'x = 1' a.ts"}]},
                    "t",
                )[1],
            )
            checker_fail = TestChecker(mirror, ledger, LocalIsolation(), rules=rules_fail)
            verdict, inherited = checker_fail.run_record_judged("o/r#2", base, head)
            self.assertEqual((verdict, inherited), (Verdict.FAIL, False))

    def test_verify_passes_autopilot_changed_files_in_gitless_exec_room(self) -> None:
        import subprocess
        import tempfile
        from pathlib import Path

        from autopilot.gate import jsprojects
        from autopilot.gate.mirror import Mirror
        from autopilot.gate.testcheck import TestChecker, TestRules
        from autopilot.kernel.ledger import Ledger, Verdict
        from autopilot.plugins.isolation_local import LocalIsolation

        def git(cwd: Path, *args: str) -> str:
            return subprocess.check_output(["git", *args], cwd=cwd, text=True).strip()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            remote = root / "remote"
            remote.mkdir()
            git(remote, "init", "-q")
            (remote / "package.json").write_text("{}\n")
            (remote / "src").mkdir()
            (remote / "src" / "a.ts").write_text("export const x = 1;\n")
            (remote / "src" / "untouched.ts").write_text("export const u = 1;\n")
            git(remote, "add", "-A")
            git(remote, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "base")
            base = git(remote, "rev-parse", "HEAD")

            (remote / "src" / "a.ts").write_text("export const x = 2;\n")
            (remote / "src" / "b.ts").write_text("export const y = 3;\n")
            git(remote, "add", "-A")
            git(remote, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "cand")
            head = git(remote, "rev-parse", "HEAD")

            subprocess.run(["git", "clone", "-q", "--bare", str(remote), str(root / "mirror.git")], check=True)
            mirror = Mirror(root / "mirror.git")
            ledger = Ledger(root / "l.db")
            self.addCleanup(ledger.close)
            ledger.create_ticket("o/r#3", "o/r")

            verify_cmd = (
                "python3 -c \"import os; "
                "assert not os.path.isdir('.git'); "
                "files = sorted(os.environ.get('AUTOPILOT_CHANGED_FILES', '').splitlines()); "
                "assert files == ['src/a.ts', 'src/b.ts'], files\""
            )
            rules = TestRules(
                python=False,
                required=False,
                projects=jsprojects.parse(
                    {"python": False, "projects": [{"dir": ".", "tool": "none", "verify": verify_cmd}]}, "t"
                )[1],
            )
            checker = TestChecker(mirror, ledger, LocalIsolation(), rules=rules)
            self.assertEqual(checker.run_record_judged("o/r#3", base, head), (Verdict.PASS, False))


class ReviewSchemaAndFailoverTest(unittest.TestCase):
    def test_rubrics_note_precedes_final_schema_and_includes_checklist_keys(self) -> None:
        import json
        import subprocess
        import tempfile
        from pathlib import Path

        from autopilot.gate.checklist import BLOCK, Entry
        from autopilot.gate.mirror import Mirror
        from autopilot.gate.review import Outcome, Reviewer
        from autopilot.kernel.ledger import Ledger
        from autopilot.plugins.isolation_local import LocalIsolation
        from tests.test_flow import ScriptedReviewer

        def git(cwd: Path, *args: str) -> str:
            return subprocess.check_output(["git", *args], cwd=cwd, text=True).strip()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            remote = root / "remote"
            remote.mkdir()
            git(remote, "init", "-q")
            (remote / ".github" / "review-rubrics").mkdir(parents=True)
            (remote / ".github" / "ai-review.md").write_text("# Rubrics\n")
            (remote / "a.py").write_text("x = 1\n")
            git(remote, "add", "-A")
            git(remote, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "base")
            base = git(remote, "rev-parse", "HEAD")

            (remote / "a.py").write_text("x = 2\n")
            git(remote, "add", "-A")
            git(remote, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "cand")
            head = git(remote, "rev-parse", "HEAD")

            subprocess.run(["git", "clone", "-q", "--bare", str(remote), str(root / "mirror.git")], check=True)
            mirror = Mirror(root / "mirror.git")
            ledger = Ledger(root / "l.db")
            self.addCleanup(ledger.close)
            ledger.create_ticket("o/r#10", "o/r")

            entry = Entry(
                id="bdb8b606adb0",
                repo="o/r",
                category="security",
                scope="",
                examples=(),
                sources=("o/r#1", "o/r#2"),
                status=BLOCK,
                question="Can any input or caller gain access it should not?",
            )
            valid_json = json.dumps(
                {
                    "verdict": "pass",
                    "findings": [],
                    "checklist": {"bdb8b606adb0": {"problem": False, "note": "checked auth guards"}},
                }
            )
            agent = ScriptedReviewer("google", [valid_json], name="agy-neon")
            reviewer = Reviewer(mirror, ledger, LocalIsolation(), timeout_seconds=30, rubrics=(".github/ai-review.md",))
            res = reviewer.review(agent, "o/r#10", base, head, "Fix x", "Issue body", checklist=(entry,))
            self.assertIs(res.outcome, Outcome.PASSED)

            sent = agent.seen[0].instructions
            rubrics_pos = sent.index("Repository review rubrics:")
            checklist_pos = sent.index("Checklist questions for this change")
            schema_pos = sent.index("End your answer with exactly one JSON object and nothing after it")
            self.assertTrue(rubrics_pos < checklist_pos < schema_pos)
            tail = sent[schema_pos:]
            self.assertIn('"checklist": {"bdb8b606adb0": {"problem": true | false, "note": "..."}}', tail)

    def test_reviewer_fault_fails_over_to_stand_in_in_parallel_and_serial_modes(self) -> None:
        from autopilot.gate.flow import Step
        from autopilot.kernel.states import State
        from tests.test_flow import PASS, FlowTest, ScriptedReviewer

        for parallel in (True, False):
            with self.subTest(parallel=parallel):
                harness = FlowTest("test_issue_to_merge")
                harness.setUp()
                try:
                    # High-risk file (.github/ci.yml is protected, so touch auth/guard.py or require 2 review_families)
                    broken_google = ScriptedReviewer("google", ["no json here", "still no json"], name="agy-neon")
                    standin_google = ScriptedReviewer("google", [PASS], name="agy-carbon")
                    healthy_openai = ScriptedReviewer("openai", [PASS], name="codex")
                    harness.review_agent = broken_google
                    flow = harness.flow(review_families=2, review_parallel=parallel)
                    flow.review_agents = (broken_google, healthy_openai, standin_google)

                    self.assertEqual(flow.run_once(), [("o/r#1", Step.PUBLISHED)])
                    self.assertIs(harness.ledger.ticket("o/r#1").state, State.PUBLISHED)
                    self.assertEqual(len(broken_google.seen), 2)  # initial try + 1 retry
                    self.assertEqual(len(standin_google.seen), 1)  # immediate failover to same-family stand-in
                    self.assertEqual(len(healthy_openai.seen), 1)
                    self.assertEqual(harness.ledger.facts("o/r#1").get("reviewer_faults", 0), 0)
                finally:
                    harness.doCleanups()

    def test_reviewer_fault_without_stand_in_still_triggers_graduated_wait(self) -> None:
        from autopilot.gate.flow import Step
        from autopilot.kernel.states import State
        from tests.test_flow import PASS, FlowTest, ScriptedReviewer

        for parallel in (True, False):
            with self.subTest(parallel=parallel):
                harness = FlowTest("test_issue_to_merge")
                harness.setUp()
                try:
                    broken_google = ScriptedReviewer("google", ["no json", "still no json"], name="agy-neon")
                    healthy_openai = ScriptedReviewer("openai", [PASS], name="codex")
                    flow = harness.flow(review_families=2, review_parallel=parallel)
                    flow.review_agents = (broken_google, healthy_openai)

                    self.assertEqual(flow.run_once(), [("o/r#1", Step.WAITING)])
                    self.assertIs(harness.ledger.ticket("o/r#1").state, State.WAITING_RESOURCE)
                    self.assertEqual(harness.ledger.facts("o/r#1").get("reviewer_faults"), 1)
                finally:
                    harness.doCleanups()



class TwoXSpeedupFeaturesTest(unittest.TestCase):
    def test_conflict_free_base_advance_keeps_rework_only_and_strips_unrelated_main_commits(self) -> None:
        import json

        from autopilot.gate.review import Finding, Outcome, Prior
        from autopilot.kernel.ledger import Verdict
        from tests.test_flow import FlowTest, ScriptedReviewer, git

        harness = FlowTest("test_issue_to_merge")
        harness.setUp()
        try:
            (harness.origin / "app.py").write_text("x = 1\n")
            (harness.origin / "unrelated.py").write_text("u = 1\n")
            git(harness.origin, "add", "-A")
            git(harness.origin, "commit", "-q", "-m", "init files")
            base1 = git(harness.origin, "rev-parse", "HEAD")

            git(harness.origin, "checkout", "-q", "-b", "cand1", base1)
            (harness.origin / "app.py").write_text("x = 2\n")
            git(harness.origin, "commit", "-qam", "round 1")
            head1 = git(harness.origin, "rev-parse", "HEAD")

            git(harness.origin, "checkout", "-q", "main")
            (harness.origin / "unrelated.py").write_text("u = 999_OTHER_TICKET\n")
            git(harness.origin, "commit", "-qam", "other ticket on main")
            base2 = git(harness.origin, "rev-parse", "HEAD")

            git(harness.origin, "checkout", "-q", "-b", "cand2", base2)
            (harness.origin / "app.py").write_text("x = 3\n")
            git(harness.origin, "commit", "-qam", "round 2 on base2")
            head2 = git(harness.origin, "rev-parse", "HEAD")

            git(harness.origin, "checkout", "-q", "main")
            (harness.origin / "app.py").write_text("x = 500\n")
            git(harness.origin, "commit", "-qam", "main touched app.py")
            base3 = git(harness.origin, "rev-parse", "HEAD")
            git(harness.origin, "checkout", "-q", "-b", "cand3", base3)
            (harness.origin / "app.py").write_text("x = 501\n")
            git(harness.origin, "commit", "-qam", "round 3 on base3")
            head3 = git(harness.origin, "rev-parse", "HEAD")

            for ref in (base1, head1, base2, head2, base3, head3):
                git(harness.origin, "push", "-q", str(harness.mirror.git_dir), f"{ref}:refs/keep/{ref[:12]}")

            flow = harness.flow()
            harness.ledger.create_ticket("o/r#77", "o/r")
            finding_dict = {"severity": "high", "path": "app.py", "message": "use 3", "category": "correctness"}
            harness.ledger.record_evidence(
                "o/r#77", "review", head1, Verdict.FAIL, family="google",
                detail={"base": base1, "findings": [finding_dict]},
            )

            self.assertFalse(flow._rework_only("o/r#77", head1, "google", base2))
            self.assertEqual(flow._rework_since_base("o/r#77", head1, "google", base2, head2), base1)
            self.assertTrue(flow._rework_only("o/r#77", head1, "google", base2, head2))
            self.assertFalse(flow._rework_only("o/r#77", head1, "google", base3, head3))

            agent = ScriptedReviewer("google", [json.dumps({"verdict": "pass", "findings": []})], name="agy-neon")
            prior = Prior("google", Finding("high", "app.py", "use 3", "correctness"))
            res = harness.reviewer.review(
                agent, "o/r#77", base2, head2, "Fix x", "Body",
                previous=(prior,), since=head1, since_base=base1, rework_only=True,
            )
            self.assertIs(res.outcome, Outcome.PASSED)
            prompt_sent = " ".join(agent.seen[0].instructions.split())
            self.assertIn("only what the writer changed since the last round", prompt_sent)
            self.assertIn("+x = 3", agent.seen[0].instructions)
            self.assertNotIn("999_OTHER_TICKET", agent.seen[0].instructions)
        finally:
            harness.doCleanups()

    def test_writer_verify_sets_verified_clean_only_when_untouched_cache_inputs(self) -> None:
        import subprocess
        import tempfile
        from pathlib import Path

        from autopilot.gate import jsprojects
        from autopilot.gate.mirror import Mirror
        from autopilot.gate.rooms import stage_workspace
        from autopilot.gate.testcheck import TestChecker, TestRules
        from autopilot.kernel.interfaces import Role
        from autopilot.kernel.ledger import Ledger
        from autopilot.plugins.isolation_local import LocalIsolation

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            remote = root / "remote"
            remote.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=remote, check=True)
            (remote / "package.json").write_text("{}\n")
            (remote / "a.ts").write_text("export const a = 1;\n")
            subprocess.run(["git", "add", "-A"], cwd=remote, check=True)
            git_commit = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "b"]
            subprocess.run(git_commit, cwd=remote, check=True)
            base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=remote, text=True).strip()
            subprocess.run(["git", "clone", "-q", "--bare", str(remote), str(root / "m.git")], check=True)
            mirror = Mirror(root / "m.git")
            ledger = Ledger(root / "l.db")
            self.addCleanup(ledger.close)
            _, projects = jsprojects.parse(
                {
                    "python": False,
                    "projects": [
                        {
                            "dir": ".",
                            "tool": "none",
                            "install": ["true"],
                            "cache_inputs": ["package.json"],
                            "verify": "grep -q 'a = 2' a.ts",
                        }
                    ],
                },
                "t",
            )
            rules = TestRules(python=False, required=False, projects=projects)
            checker = TestChecker(mirror, ledger, LocalIsolation(), rules=rules)
            room = LocalIsolation().open(Role.WORK)
            self.addCleanup(room.close)
            baseline = stage_workspace(room, mirror.snapshot(mirror.tree_of(base), max_bytes=1_000_000))
            room.run(["sh", "-c", "printf 'export const a = 2;\n' > repo/a.ts"], timeout_seconds=10)
            patch = room.run(["git", "-C", "repo", "diff", baseline], timeout_seconds=10).stdout

            self.assertEqual(checker.writer_verify(room, ["."], patch, baseline), "")
            self.assertTrue(checker.last_writer_verified_clean)

            room.run(["sh", "-c", "echo updated > repo/package.json"], timeout_seconds=10)
            patch_pkg = room.run(["git", "-C", "repo", "diff", baseline], timeout_seconds=10).stdout
            self.assertEqual(checker.writer_verify(room, ["."], patch_pkg, baseline), "")
            self.assertFalse(checker.last_writer_verified_clean)

    def test_writer_rubric_hint_and_finding_context_hint(self) -> None:
        import dataclasses

        from tests.test_flow import REPO, FlowTest, git

        harness = FlowTest("test_issue_to_merge")
        harness.setUp()
        try:
            rub_dir = harness.origin / ".github" / "review-rubrics"
            rub_dir.mkdir(parents=True)
            (rub_dir / "README.md").write_text("skip readme\n")
            (rub_dir / "_common.md").write_text("skip common\n")
            (rub_dir / "correctness.md").write_text("Rule C1: no JSX-returning stateful hook\n")
            (rub_dir / "economy-data.md").write_text("Rule E1: ledger mutations must be idempotent\n")
            (rub_dir / "security-auth.md").write_text("Rule S1: verify session role in transaction\n")
            src_lines = [f"line_{i} = {i}" for i in range(1, 51)]
            (harness.origin / "apps" / "economy").mkdir(parents=True)
            (harness.origin / "apps" / "economy" / "wallet.ts").write_text("\n".join(src_lines) + "\n")
            git(harness.origin, "add", "-A")
            git(harness.origin, "commit", "-q", "-m", "add rubrics and wallet")
            commit = git(harness.origin, "rev-parse", "HEAD")
            git(harness.origin, "push", "-q", str(harness.mirror.git_dir), f"{commit}:refs/heads/main")

            flow = harness.flow()
            # The rubrics are the repository's declaration (option context.rubrics); the analysis narrows them to
            # the ones that apply. No file name or business word is wired into the gate.
            cfg = dataclasses.replace(flow.repos[REPO], context_rubrics=(".github/review-rubrics/*.md",))
            declared = flow._rubric_paths(cfg, harness.mirror, commit)
            self.assertIn(".github/review-rubrics/security-auth.md", declared)
            chosen = flow._rubric_paths(cfg, harness.mirror, commit, [".github/review-rubrics/correctness.md",
                                                                      ".github/review-rubrics/economy-data.md"])
            digest = flow._writer_rubric_hint(harness.mirror, commit, chosen)
            self.assertIn("correctness.md", digest)
            self.assertIn("economy-data.md", digest)
            self.assertNotIn("security-auth.md", digest)
            self.assertNotIn("skip readme", digest)
            undeclared = flow._rubric_paths(flow.repos[REPO], harness.mirror, commit)
            self.assertEqual(undeclared, [])

            ctx = flow._finding_context_hint(
                harness.mirror,
                commit,
                ["[high] apps/economy/wallet.ts:30: non-idempotent credit write"],
            )
            self.assertIn("apps/economy/wallet.ts:15-45", ctx)
            self.assertIn("  30: line_30 = 30", ctx)
            self.assertNotIn("line_1 = 1", ctx)
        finally:
            harness.doCleanups()


if __name__ == "__main__":
    unittest.main()
