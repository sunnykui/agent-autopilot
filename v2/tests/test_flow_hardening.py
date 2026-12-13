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

if __name__ == "__main__":
    unittest.main()
