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
        a = _scope_tokens("refactor(knowledge-client): [1/6] 迁移 skins-and-sheets.css", f"范围: {css}skins-and-sheets.css")
        b = _scope_tokens("refactor(knowledge-client): [2/6] 迁移 feedback-and-dock.css", f"范围: {css}feedback-and-dock.css")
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
        import json, os, subprocess, sys, tempfile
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

if __name__ == "__main__":
    unittest.main()
