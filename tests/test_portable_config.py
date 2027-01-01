"""Offline tests for the portable agent configuration toolkit under ``config/``."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "install") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "install"))

import app_drift  # noqa: E402

from config.scripts import (  # noqa: E402
    config_checks,
    context_policy,
    frontmatter,
    installation,
    manifest,
    sync,
    transaction_receipt,
    validate_source,
    validate_task_state,
)

CONFIG_ROOT = REPO_ROOT / "config"


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _make_synthetic_config_repo(root: Path, *, include_host_local: bool = True) -> Path:
    """Create a self-contained synthetic config repo with fictional hosts and skills."""
    _write(root / "shared/context/core.md", "# Shared Core\n\n- Keep changes minimal and verified.\n")
    for client in ("codex", "claude", "pi", "antigravity"):
        _write(root / f"clients/{client}/adapter.md", f"## {client} adapter\n\n- Load {client} rules.\n")
    _write(root / "clients/claude/AGENTS.md", "# Static Claude AGENTS\n")
    _write(
        root / "clients/claude/settings.policy.json",
        json.dumps({"clearSkillOverrides": ["obsolete-skill"], "skillOverrides": {"alpha-skill": "enabled"}}) + "\n",
    )
    _write(
        root / "clients/antigravity/rules/workspace-check.md",
        "---\ntrigger: always_on\ndescription: Verify workspace state.\n---\n\n# Check\n",
    )
    _write(root / "clients/claude/rules/common/style.md", "# Common Style\n")
    _write(
        root / "clients/claude/rules/python/typing.md",
        "---\npaths:\n  - \"**/*.py\"\n---\n\nSee [style](../common/style.md).\n",
    )
    (root / "clients/cursor/rules").mkdir(parents=True, exist_ok=True)
    _write(root / "shared/playbook/references/workflow.md", "# Workflow\n")

    _write(
        root / "shared/skills/alpha-skill/SKILL.md",
        "---\nname: alpha-skill\ndescription: Shared alpha skill.\n---\n\n# Alpha\n",
    )
    _write(
        root / "shared/skills/beta-skill/SKILL.md",
        "---\nname: beta-skill\ndescription: Shared beta skill.\n---\n\n# Beta\n",
    )
    _write(
        root / "shared/skills/retired-skill/SKILL.md",
        "---\nname: retired-skill\ndescription: Retired skill.\n---\n\n# Retired\n",
    )
    if include_host_local:
        _write(
            root / "shared/skills/local-only-skill/SKILL.md",
            "---\nname: local-only-skill\ndescription: Workstation-only skill.\n---\n\n# Local Only\n",
        )
    _write(
        root / "clients/codex/skills/codex-custom/SKILL.md",
        "---\nname: codex-custom\ndescription: Codex-specific skill.\n---\n\n# Codex Custom\n",
    )
    _write(
        root / "clients/codex/skills/codex-dup/SKILL.md",
        "---\nname: codex-dup\ndescription: Excluded Codex duplicate.\n---\n\n# Codex Dup\n",
    )

    claude_shared = ["alpha-skill", "beta-skill"]
    if include_host_local:
        claude_shared.append("local-only-skill")
    _write(
        root / "manifests/skill-routing.json",
        json.dumps(
            {
                "schema_version": 1,
                "claude_shared": claude_shared,
                "codex_excluded": ["codex-dup"],
                "codex_disabled_sources": ["shared/skills/beta-skill/SKILL.md"],
                "retired_links": [],
            },
            indent=2,
        )
        + "\n",
    )
    host_local: dict[str, object] = (
        {
            "local-only-skill": {
                "hosts": ["workstation-a"],
                "repo_path": "shared/skills/local-only-skill",
            }
        }
        if include_host_local
        else {}
    )
    _write(
        root / "manifests/host-policy.json",
        json.dumps(
            {
                "schema_version": 1,
                "hosts": {
                    "workstation-a": {
                        "hostnames": ["workstation-a.example.invalid"],
                        "platforms": ["Darwin"],
                    },
                    "worker-b": {
                        "hostnames": ["worker-b.example.invalid"],
                    },
                },
                "clients": {
                    "zcode": {
                        "via_agents_hosts": ["workstation-a"],
                    }
                },
                "skills": {
                    "host_local": host_local,
                    "external_owned_prefixes": ["vendor-"],
                    "external_owned": {
                        "alpha-skill": {"owner": "external-app"},
                    },
                    "retired": {
                        "retired-skill": {"reason": "retired in synthetic test"},
                    },
                },
            },
            indent=2,
        )
        + "\n",
    )
    sync.render_contexts(root, dry=False, transaction=None)
    manifest.write_manifest(root / "manifests/installed-skills.json", root)
    return root


class RepositorySourceIntegrityTest(unittest.TestCase):
    def test_shipped_config_passes_offline_source_and_manifest_validation(self) -> None:
        self.assertEqual(validate_source.check(CONFIG_ROOT), [])
        self.assertEqual(manifest.main(["--root", str(CONFIG_ROOT), "--check"]), 0)

    def test_engineering_app_install_excludes_portable_config_tree(self) -> None:
        installed_map = app_drift.files_of(REPO_ROOT)
        self.assertTrue(installed_map)
        self.assertFalse(any(rel.startswith("config/") for rel in installed_map))

    def test_frontmatter_parser_handles_scalars_blocks_lists_and_rejects_malformed(self) -> None:
        doc = (
            "---\n"
            "name: sample-skill\n"
            "description: >-\n"
            "  First line of folded\n"
            "  description text.\n"
            "paths:\n"
            "  - \"**/*.py\"\n"
            "  - 'tests/*.py'\n"
            "enabled: true\n"
            "schema_version: 1\n"
            "---\n\n# Body\n"
        )
        meta, body = frontmatter.split_frontmatter(doc)
        self.assertEqual(meta["name"], "sample-skill")
        self.assertEqual(meta["description"], "First line of folded description text.")
        self.assertEqual(meta["paths"], ["**/*.py", "tests/*.py"])
        self.assertIs(meta["enabled"], True)
        self.assertEqual(meta["schema_version"], 1)
        self.assertIn("# Body", body)

        with self.assertRaises(frontmatter.FrontmatterError):
            frontmatter.split_frontmatter("---\n\tbad: tab\n---\n")
        with self.assertRaises(frontmatter.FrontmatterError):
            frontmatter.split_frontmatter("---\nname: \"unterminated\n---\n")


class PortableSyncLifecycleTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name).resolve()
        self.repo = _make_synthetic_config_repo(self.base / "repo")
        self.home = self.base / "home"
        self.home.mkdir()
        _write(
            self.home / ".claude/settings.json",
            json.dumps({"model": "keep-user-model", "skillOverrides": {"obsolete-skill": "disabled"}}, indent=2) + "\n",
        )
        _write(
            self.home / ".codex/config.toml",
            'model = "keep-codex-model"\n\n[features]\nkeep_flag = true\n',
        )
        (self.home / ".config/opencode").mkdir(parents=True)
        (self.home / ".zcode").mkdir(parents=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_dry_run_apply_idempotent_rerun_and_receipt_rollback(self) -> None:
        # 1. Dry-run makes zero filesystem mutations.
        before_claude = (self.home / ".claude/settings.json").read_text(encoding="utf-8")
        before_codex = (self.home / ".codex/config.toml").read_text(encoding="utf-8")
        receipt = sync.apply(repo_root=self.repo, home=self.home, dry=True, host="workstation-a")
        self.assertIsNone(receipt)
        self.assertFalse((self.repo / ".generated").exists())
        self.assertFalse((self.home / ".agents/skills").exists())
        self.assertEqual((self.home / ".claude/settings.json").read_text(encoding="utf-8"), before_claude)
        self.assertEqual((self.home / ".codex/config.toml").read_text(encoding="utf-8"), before_codex)

        # 2. Real simulated install into isolated HOME.
        receipt = sync.apply(repo_root=self.repo, home=self.home, dry=False, host="workstation-a")
        self.assertIsNotNone(receipt)
        assert receipt is not None
        self.assertEqual(stat.S_IMODE(receipt.stat().st_mode), 0o600)
        self.assertEqual(installation.installed_issues(self.repo, self.home, host="workstation-a"), [])
        self.assertEqual(context_policy.issues(self.repo, self.home), [])
        self.assertTrue((self.home / ".agents/skills/local-only-skill").is_symlink())
        self.assertFalse((self.home / ".agents/skills/retired-skill").exists())
        self.assertTrue((self.home / ".codex/skills/codex-custom").is_symlink())
        self.assertFalse((self.home / ".codex/skills/codex-dup").exists())
        # Host workstation-a uses .agents for zcode, so .zcode/skills is not populated.
        self.assertFalse((self.home / ".zcode/skills").exists())
        # Settings updated narrowly without touching user's model choices.
        claude_after = json.loads((self.home / ".claude/settings.json").read_text(encoding="utf-8"))
        self.assertEqual(claude_after["model"], "keep-user-model")
        self.assertEqual(claude_after["skillOverrides"], {"alpha-skill": "enabled"})
        codex_after = (self.home / ".codex/config.toml").read_text(encoding="utf-8")
        self.assertIn('model = "keep-codex-model"', codex_after)
        self.assertIn(context_policy.MANAGED_TAG, codex_after)

        # 3. Idempotent second run reuses .generated/current and preserves config bytes.
        first_stage = os.readlink(self.repo / ".generated/current")
        second_receipt = sync.apply(repo_root=self.repo, home=self.home, dry=False, host="workstation-a")
        self.assertIsNotNone(second_receipt)
        self.assertEqual(os.readlink(self.repo / ".generated/current"), first_stage)
        self.assertEqual((self.home / ".codex/config.toml").read_text(encoding="utf-8"), codex_after)

        # 4. Rollback preview & apply from first receipt restores pre-install state cleanly.
        preview = transaction_receipt.restore(receipt, apply=False)
        self.assertEqual(preview["mode"], "preview")
        self.assertEqual(preview["backup_integrity"], "verified")
        applied = transaction_receipt.restore(receipt, apply=True)
        self.assertEqual(applied["mode"], "apply")
        self.assertEqual((self.home / ".claude/settings.json").read_text(encoding="utf-8"), before_claude)
        self.assertEqual((self.home / ".codex/config.toml").read_text(encoding="utf-8"), before_codex)
        self.assertFalse((self.home / ".agents/skills").exists())
        self.assertFalse((self.repo / ".generated/current").exists())

    def test_mid_apply_interruption_rolls_back_atomically(self) -> None:
        before_claude = (self.home / ".claude/settings.json").read_text(encoding="utf-8")
        with (
            mock.patch.object(sync, "apply_owned_entries", side_effect=RuntimeError("simulated crash")),
            self.assertRaisesRegex(RuntimeError, "simulated crash"),
        ):
            sync.apply(repo_root=self.repo, home=self.home, dry=False, host="workstation-a")
        self.assertEqual((self.home / ".claude/settings.json").read_text(encoding="utf-8"), before_claude)
        self.assertFalse((self.home / ".agents/skills").exists())
        self.assertFalse((self.repo / ".generated/current").exists())

    def test_unknown_host_excludes_host_local_skills_and_installs_shared(self) -> None:
        detected = installation.detect_host(self.repo, hostname="mystery-box.example.invalid", system="Linux")
        self.assertIsNone(detected)
        receipt = sync.apply(repo_root=self.repo, home=self.home, dry=False, host=None)
        with mock.patch.object(installation, "detect_host", return_value=None):
            # Re-verify with explicit unknown host detection.
            sources = installation.skill_sources(self.repo, "shared")
            self.assertIn("alpha-skill", sources)
            self.assertIn("beta-skill", sources)
            self.assertNotIn("local-only-skill", sources)
            self.assertNotIn("retired-skill", sources)
        self.assertIsNotNone(receipt)

    def test_external_owned_and_unmanaged_user_files_are_preserved(self) -> None:
        # Unmanaged user skill & Codex .system directory
        user_skill = _write(self.home / ".claude/skills/my-private-tool/SKILL.md", "# Private\n")
        codex_sys = _write(self.home / ".codex/skills/.system/README.md", "# System\n")
        # User-authored unowned optional context file
        user_opencode = _write(self.home / ".config/opencode/AGENTS.md", "# Custom OpenCode rules\n")
        # External app-owned skill declared in host-policy.json (alpha-skill)
        external_app_dir = self.base / "external-app/alpha-skill"
        _write(external_app_dir / "SKILL.md", "---\nname: alpha-skill\ndescription: External.\n---\n")
        (self.home / ".agents/skills").mkdir(parents=True)
        ext_link = self.home / ".agents/skills/alpha-skill"
        ext_link.symlink_to(external_app_dir, target_is_directory=True)

        sync.apply(repo_root=self.repo, home=self.home, dry=False, host="worker-b")

        self.assertTrue(user_skill.is_file())
        self.assertTrue(codex_sys.is_file())
        self.assertEqual(user_opencode.read_text(encoding="utf-8"), "# Custom OpenCode rules\n")
        self.assertTrue(ext_link.is_symlink())
        self.assertEqual(ext_link.resolve(), external_app_dir.resolve())
        self.assertEqual(installation.installed_issues(self.repo, self.home, host="worker-b"), [])

        # Broken external-owned symlink fails closed instead of being overwritten.
        (external_app_dir / "SKILL.md").unlink()
        with self.assertRaisesRegex(RuntimeError, "INSTALLED EXTERNAL BROKEN"):
            sync.apply(repo_root=self.repo, home=self.home, dry=False, host="worker-b")

    def test_conflict_refusals_and_symlink_escape_guards(self) -> None:
        # 1. Unowned regular directory colliding with managed skill name refuses install.
        _write(self.home / ".claude/skills/beta-skill/SKILL.md", "# User fork\n")
        with self.assertRaisesRegex(RuntimeError, "Refusing unowned skill at managed name"):
            sync.apply(repo_root=self.repo, home=self.home, dry=False, host="worker-b")
        sync.remove_path(self.home / ".claude/skills/beta-skill")

        # 2. Skill parent symlink escaping HOME is rejected.
        outside = self.base / "outside"
        outside.mkdir()
        (self.home / ".cursor").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, "Refusing unowned skill parent"):
            sync.apply(repo_root=self.repo, home=self.home, dry=False, host="worker-b")
        (self.home / ".cursor").unlink()

        # 3. Source skill symlink escaping config root is rejected.
        secret_outside = _write(outside / "leak.txt", "secret")
        escape_link = self.repo / "shared/skills/beta-skill/escape.txt"
        escape_link.symlink_to(secret_outside)
        with self.assertRaisesRegex(ValueError, "escapes configuration root"):
            installation.skill_sources(self.repo, "shared")
        escape_link.unlink()

        # 4. Path traversal in routing manifest is rejected.
        with self.assertRaisesRegex(ValueError, "without traversal"):
            context_policy.relative_subpath("../escape/SKILL.md")

        # 5. Conflicting explicit Codex enablement refuses install.
        beta_skill_md = (self.repo / "shared/skills/beta-skill/SKILL.md").resolve()
        _write(
            self.home / ".codex/config.toml",
            f'[[skills.config]]\npath = "{beta_skill_md}"\nenabled = true\n',
        )
        with self.assertRaisesRegex(ValueError, "conflicts with routing policy"):
            sync.apply(repo_root=self.repo, home=self.home, dry=False, host="worker-b")
        _write(self.home / ".codex/config.toml", 'model = "keep-codex-model"\n')

        # 6. Post-install drift refuses rollback; tampered backup refuses rollback; escaping backup path refused.
        receipt = sync.apply(repo_root=self.repo, home=self.home, dry=False, host="worker-b")
        assert receipt is not None
        _write(self.home / ".claude/settings.json", '{"model": "edited-after-sync"}\n')
        with self.assertRaisesRegex(RuntimeError, "Changed since installation"):
            transaction_receipt.restore(receipt, apply=True)

        # Tampered backup path in receipt outside transaction folder is rejected.
        data = json.loads(receipt.read_text(encoding="utf-8"))
        data["expected_after"] = {}
        data["moved"] = [[str(outside / "fake"), str(self.home / "fake")]]
        data["created"] = []
        data["replaced_links"] = []
        data["copied"] = []
        data["external_moves"] = []
        data["generated_stages"] = []
        data["backup_fingerprints"] = {str(outside / "fake"): {"sha256": "0" * 64, "mode": 0o600}}
        data["expected_after"] = {str(self.home / "fake"): None}
        bad_receipt = receipt.parent / "bad-transaction.json"
        bad_receipt.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises((ValueError, RuntimeError)):
            transaction_receipt.restore(bad_receipt, apply=False)


class AuxScriptsAndChecksTest(unittest.TestCase):
    def test_config_checks_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exe = _write(root / "runner.sh", "#!/bin/sh\nexit 0\n")
            exe.chmod(0o755)
            self.assertIsNone(config_checks.executable_issue({"type": "stdio", "command": str(exe)}))
            non_exe = _write(root / "plain.txt", "hi")
            self.assertIn("not executable", config_checks.executable_issue({"command": str(non_exe)}) or "")
            self.assertIn("unresolved variable", config_checks.executable_issue({"command": "$HOME/bin/x"}) or "")

            agents = root / "agents"
            _write(agents / "good.md", "---\nname: reviewer\ndescription: Checks PRs.\n---\nBody\n")
            _write(agents / "bad.md", "no frontmatter here\n")
            issues = config_checks.agent_frontmatter_issues(agents)
            self.assertEqual(len(issues), 1)
            self.assertIn("bad.md", issues[0])

            mp_issues = config_checks.marketplace_issues(
                {"official": {"autoUpdate": False}},
                {"official": {"autoUpdate": True}, "unknown": {"autoUpdate": False}},
            )
            self.assertEqual(len(mp_issues), 2)

    def test_validate_task_state_on_template_and_invalid_state(self) -> None:
        template = CONFIG_ROOT / "shared/templates/task-state.md"
        self.assertEqual(validate_task_state.validate(template), [])
        with tempfile.TemporaryDirectory() as tmp:
            bad = _write(Path(tmp) / "state.md", "---\nschema_version: 2\nstate: bogus\n---\n# Facts\n")
            errors = validate_task_state.validate(bad)
            self.assertTrue(any("schema_version must be 1" in e for e in errors))
            self.assertTrue(any("state must be one of" in e for e in errors))
            self.assertTrue(any("missing section: Blockers" in e for e in errors))

    def test_inspect_checkout_and_worktree_bootstrap_scripts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "demo-repo"
            repo.mkdir()
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Example",
                "GIT_AUTHOR_EMAIL": "example@example.invalid",
                "GIT_COMMITTER_NAME": "Example",
                "GIT_COMMITTER_EMAIL": "example@example.invalid",
            }
            subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
            subprocess.run(
                ["git", "remote", "add", "origin", "https://github.com/example/demo-repo.git"],
                cwd=repo,
                check=True,
                capture_output=True,
            )
            _write(repo / "AGENTS.md", "# Demo\n")
            subprocess.run(["git", "add", "AGENTS.md"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=repo, env=env, check=True, capture_output=True)
            sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, text=True, capture_output=True, check=True
            ).stdout.strip()

            inspect_script = CONFIG_ROOT / "shared/skills/task-state/scripts/inspect_checkout.py"
            proc = subprocess.run(
                [sys.executable, "-IB", str(inspect_script), "--cwd", str(repo), "--target", sha],
                text=True,
                capture_output=True,
                check=True,
            )
            report = json.loads(proc.stdout)
            self.assertEqual(report["state"], "aligned")
            self.assertEqual(report["head"]["commit"], sha)
            self.assertEqual(report["head"]["instructions"], 1)

            wt_script = CONFIG_ROOT / "shared/skills/worktree-bootstrap/scripts/check_worktree.py"
            _write(repo / "pyproject.toml", "[project]\nname='demo'\n")
            wt_proc = subprocess.run([sys.executable, "-IB", str(wt_script), str(repo)], text=True, capture_output=True)
            self.assertEqual(wt_proc.returncode, 1)
            wt_data = json.loads(wt_proc.stdout)
            self.assertFalse(wt_data["ready"])
            (repo / ".venv").mkdir()
            wt_ok = subprocess.run([sys.executable, "-IB", str(wt_script), str(repo)], text=True, capture_output=True)
            self.assertEqual(wt_ok.returncode, 0)
            self.assertTrue(json.loads(wt_ok.stdout)["ready"])


if __name__ == "__main__":
    unittest.main()
