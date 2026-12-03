import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "skills" / "agent-autopilot" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def _init_repo(repo_dir: Path, files: dict[str, str] | None = None) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(repo_dir), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "dev@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Dev"], check=True, capture_output=True)
    seed = files or {
        "src/calc.py": "def add(a, b):\n    return a - b\n",
        "src/other.py": "def mul(a, b):\n    return a * b\n",
    }
    for rel, content in seed.items():
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "init"], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


class TestEvolutionAndOssReadiness(unittest.TestCase):
    def _make_workflow(self, repo_main: Path, **overrides):
        from ap_core.models import WorkflowConfig

        extra = {
            "direct_writer": True,
            "human_gate": "high_risk_only",
            "pr_followup_enabled": True,
            "auto_merge_pr": True,
            **(overrides.pop("extra", {}) or {}),
        }
        kw = dict(
            project_id="evo-proj",
            kind="issue",
            enabled=True,
            repos=("org/evo",),
            workspace_path=str(repo_main),
            authorized_base_ref="main",
            branch_prefix="agent/",
            trust_tier="T2",
            writer_family="claude",
            referee_families=("codex",),
            verify_cmd="python3 -c \"import pathlib, sys; sys.exit(0 if 'a + b' in pathlib.Path('src/calc.py').read_text() else 1)\"",
            write_scope=("src/**",),
            extra=extra,
        )
        kw.update(overrides)
        return WorkflowConfig(**kw)

    def _setup_db_project(self, db, cfg, base: Path):
        db.upsert_project(cfg)
        db.ensure_lease_slots(cfg.project_id, ["s1"], base / "locks")

    def test_writer_timeout_salvages_passing_worktree_directly_to_review(self) -> None:
        """When writer hits 2400s timeout AFTER completing valid edits that pass verify_cmd, salvage & review immediately."""
        from ap_core.chef_loop import ModelTurnResult, execute_chef_issue_pipeline
        from ap_core.db import AutopilotDB
        from ap_core.git_gate import ensure_managed_bare_repo
        from ap_core.github_flow import FakeGitHubTransport

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo_main = base / "repo"
            base_sha = _init_repo(repo_main)
            mg = ensure_managed_bare_repo(repo_main, base / "managed.git")
            db = AutopilotDB(base / "autopilot.db")
            try:
                cfg = self._make_workflow(repo_main)
                self._setup_db_project(db, cfg, base)
                db.ensure_work_unit(unit_key="org/evo#1", project_id=cfg.project_id, repo="org/evo", issue_number=1)
                ce = db.claim_and_reserve(
                    unit_key="org/evo#1",
                    cfg=cfg,
                    slot_keys=["s1"],
                    worker_unit_name="w1.service",
                    expected_cgroup_dir="/cg/1",
                    base_sha=base_sha,
                    authorized_head_ref="agent/issue-1",
                    bound_gh_login="autopilot-bot",
                    ephemeral_token_file="/tmp/tok",
                )

                class _TimeoutWriterRunner:
                    def run_scout(self, **kw):
                        raise AssertionError("direct_writer skips scout")

                    def run_writer(self, **kw):
                        wt = Path(kw["worktree"])
                        (wt / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
                        return ModelTurnResult(
                            raw_stdout="",
                            raw_stderr="error: claude model turn timed out after 2400s\n",
                            exit_code=124,
                            status="timeout",
                            protocol_decoded=True,
                        )

                    def run_referee(self, **kw):
                        verdict = json.dumps({
                            "round_index": 1,
                            "verdict": "APPROVE",
                            "defect_count": 0,
                            "three_col_defects": [],
                            "uncertainties": [],
                        })
                        return ModelTurnResult(raw_stdout=verdict, outbox_verdict_json=verdict, protocol_decoded=True)

                gh = FakeGitHubTransport()
                res = execute_chef_issue_pipeline(
                    db=db,
                    cfg=cfg,
                    unit_key="org/evo#1",
                    repo="org/evo",
                    issue_summary="#1 Fix add",
                    claim_epoch=ce,
                    managed_gitdir=mg,
                    worktree_dir=base / "wt1",
                    repo_main=repo_main,
                    run_dir=base / "run1",
                    advisory_dir=base / "adv",
                    model_runner=_TimeoutWriterRunner(),
                    gh_transport=gh,
                    hmac_secret=b"secret-1",
                )
                self.assertEqual(res["status"], "published")
            finally:
                db.close()

    def test_writer_quota_salvages_partial_worktree_for_next_claim_resume(self) -> None:
        """When writer hits quota mid-edit, salvage in-scope partial candidate so fallback writer resumes instead of starting blind."""
        from ap_core.chef_loop import ModelTurnResult, QuotaExhaustedError, execute_chef_issue_pipeline
        from ap_core.db import AutopilotDB
        from ap_core.git_gate import ensure_managed_bare_repo
        from ap_core.github_flow import FakeGitHubTransport

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo_main = base / "repo"
            base_sha = _init_repo(repo_main)
            mg = ensure_managed_bare_repo(repo_main, base / "managed.git")
            db = AutopilotDB(base / "autopilot.db")
            try:
                cfg = self._make_workflow(repo_main, extra={"writer_fallback_families": ["agy"]})
                self._setup_db_project(db, cfg, base)
                db.ensure_work_unit(unit_key="org/evo#2", project_id=cfg.project_id, repo="org/evo", issue_number=2)
                ce1 = db.claim_and_reserve(
                    unit_key="org/evo#2",
                    cfg=cfg,
                    slot_keys=["s1"],
                    worker_unit_name="w1.service",
                    expected_cgroup_dir="/cg/1",
                    base_sha=base_sha,
                    authorized_head_ref="agent/issue-2",
                    bound_gh_login="autopilot-bot",
                    ephemeral_token_file="/tmp/tok",
                )

                class _QuotaMidEditRunner:
                    def run_scout(self, **kw):
                        raise AssertionError("skip")

                    def run_writer(self, **kw):
                        wt = Path(kw["worktree"])
                        (wt / "src" / "calc.py").write_text("def add(a, b):\n    # partial WIP\n    return a - b\n", encoding="utf-8")
                        return ModelTurnResult(
                            raw_stdout="",
                            raw_stderr="You've hit your limit · resets 11pm (UTC)\n",
                            exit_code=1,
                            status="error",
                        )

                    def run_referee(self, **kw):
                        raise AssertionError("should not reach referee")

                (base / "state").mkdir(parents=True, exist_ok=True)
                with mock.patch("ap_core.chef_loop.default_state_root", return_value=base / "state"):
                    with self.assertRaises(QuotaExhaustedError):
                        execute_chef_issue_pipeline(
                            db=db,
                            cfg=cfg,
                            unit_key="org/evo#2",
                            repo="org/evo",
                            issue_summary="#2 Partial quota",
                            claim_epoch=ce1,
                            managed_gitdir=mg,
                            worktree_dir=base / "wt2a",
                            repo_main=repo_main,
                            run_dir=base / "run2a",
                            advisory_dir=base / "adv",
                            model_runner=_QuotaMidEditRunner(),
                            gh_transport=FakeGitHubTransport(),
                            hmac_secret=b"secret-2",
                        )
                saved_sha = str(db.get_unit("org/evo#2")["current_candidate_sha"] or "")
                self.assertTrue(saved_sha, "Partial worktree edits must be salvaged into current_candidate_sha")
                db.record_claim_outcome(ce1, "quota")
                db.finish_reclaim_leases_free(ce1, cleanup_rc=0, unit_terminated=True, worktree_clean=True)
                with db.immediate_tx():
                    db._conn.execute("UPDATE work_units SET waiting_until = NULL WHERE unit_key = 'org/evo#2'")

                cfg_fb = self._make_workflow(repo_main, writer_family="agy", referee_families=("codex",))
                db.upsert_project(cfg_fb)
                ce2 = db.claim_and_reserve(
                    unit_key="org/evo#2",
                    cfg=cfg_fb,
                    slot_keys=["s1"],
                    worker_unit_name="w2.service",
                    expected_cgroup_dir="/cg/2",
                    base_sha=base_sha,
                    authorized_head_ref="agent/issue-2",
                    bound_gh_login="autopilot-bot",
                    ephemeral_token_file="/tmp/tok",
                )
                seen_wt: dict[str, str] = {}

                class _FallbackResumeRunner:
                    def run_scout(self, **kw):
                        raise AssertionError("skip")

                    def run_writer(self, **kw):
                        wt = Path(kw["worktree"])
                        seen_wt["calc"] = (wt / "src" / "calc.py").read_text(encoding="utf-8")
                        seen_wt["prompt"] = str(kw["prompt"])
                        (wt / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
                        return ModelTurnResult(raw_stdout="completed partial WIP", protocol_decoded=True)

                    def run_referee(self, **kw):
                        v = json.dumps({
                            "round_index": 1, "verdict": "APPROVE", "defect_count": 0,
                            "three_col_defects": [], "uncertainties": [],
                        })
                        return ModelTurnResult(raw_stdout=v, outbox_verdict_json=v, protocol_decoded=True)

                res2 = execute_chef_issue_pipeline(
                    db=db,
                    cfg=cfg_fb,
                    unit_key="org/evo#2",
                    repo="org/evo",
                    issue_summary="#2 Partial quota",
                    claim_epoch=ce2,
                    managed_gitdir=mg,
                    worktree_dir=base / "wt2b",
                    repo_main=repo_main,
                    run_dir=base / "run2b",
                    advisory_dir=base / "adv",
                    model_runner=_FallbackResumeRunner(),
                    gh_transport=FakeGitHubTransport(),
                    hmac_secret=b"secret-2b",
                )
                self.assertEqual(res2["status"], "published")
                self.assertIn("# partial WIP", seen_wt["calc"])
            finally:
                db.close()

    def test_round2_delta_scoped_review_demotes_untouched_line_nitpicks(self) -> None:
        """Round 2 referee receives delta_from_prev_round.diff and cannot block on untouched-file non-HIGH nitpicks."""
        from ap_core.chef_loop import ModelTurnResult, execute_chef_issue_pipeline
        from ap_core.db import AutopilotDB
        from ap_core.git_gate import ensure_managed_bare_repo
        from ap_core.github_flow import FakeGitHubTransport

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo_main = base / "repo"
            base_sha = _init_repo(repo_main)
            mg = ensure_managed_bare_repo(repo_main, base / "managed.git")
            db = AutopilotDB(base / "autopilot.db")
            try:
                cfg = self._make_workflow(repo_main)
                self._setup_db_project(db, cfg, base)
                db.ensure_work_unit(unit_key="org/evo#3", project_id=cfg.project_id, repo="org/evo", issue_number=3)
                ce = db.claim_and_reserve(
                    unit_key="org/evo#3",
                    cfg=cfg,
                    slot_keys=["s1"],
                    worker_unit_name="w1.service",
                    expected_cgroup_dir="/cg/1",
                    base_sha=base_sha,
                    authorized_head_ref="agent/issue-3",
                    bound_gh_login="autopilot-bot",
                    ephemeral_token_file="/tmp/tok",
                )
                r2_bundle_files: list[str] = []

                class _MovingGoalpostRunner:
                    def __init__(self):
                        self.w = 0
                        self.r = 0

                    def run_scout(self, **kw):
                        raise AssertionError("skip")

                    def run_writer(self, **kw):
                        self.w += 1
                        wt = Path(kw["worktree"])
                        if self.w == 1:
                            (wt / "src" / "calc.py").write_text("def add(a, b):\n    return a + b  # r1\n", encoding="utf-8")
                            (wt / "src" / "other.py").write_text("def mul(a, b):\n    return a * b  # touched in r1 only\n", encoding="utf-8")
                        else:
                            (wt / "src" / "calc.py").write_text("def add(a, b):\n    return (a + b)  # r2 fixed\n", encoding="utf-8")
                        return ModelTurnResult(raw_stdout=f"w{self.w}", protocol_decoded=True)

                    def run_referee(self, **kw):
                        self.r += 1
                        rb = Path(kw["review_bundle_dir"])
                        if self.r == 1:
                            v = json.dumps({
                                "round_index": 1,
                                "verdict": "REVISE",
                                "defect_count": 1,
                                "three_col_defects": [{"location": "src/calc.py:2", "failure_case": "missing parens", "minimal_fix": "wrap a + b"}],
                                "uncertainties": [],
                            })
                        else:
                            r2_bundle_files.extend(sorted(p.name for p in rb.iterdir()))
                            v = json.dumps({
                                "round_index": 2,
                                "verdict": "REVISE",
                                "defect_count": 1,
                                "three_col_defects": [{"location": "src/other.py:2", "failure_case": "could add type hint", "minimal_fix": "annotate mul"}],
                                "uncertainties": [],
                            })
                        return ModelTurnResult(raw_stdout=v, outbox_verdict_json=v, protocol_decoded=True)

                runner = _MovingGoalpostRunner()
                res = execute_chef_issue_pipeline(
                    db=db,
                    cfg=cfg,
                    unit_key="org/evo#3",
                    repo="org/evo",
                    issue_summary="#3 Goalposts",
                    claim_epoch=ce,
                    managed_gitdir=mg,
                    worktree_dir=base / "wt3",
                    repo_main=repo_main,
                    run_dir=base / "run3",
                    advisory_dir=base / "adv",
                    model_runner=runner,
                    gh_transport=FakeGitHubTransport(),
                    hmac_secret=b"secret-3",
                )
                self.assertEqual(res["status"], "published")
                self.assertEqual(runner.w, 2, "Should approve on Round 2 without spinning Round 3")
                self.assertIn("delta_from_prev_round.diff", r2_bundle_files)
            finally:
                db.close()

    def test_followup_single_round_minor_nit_does_not_lock_pr_in_draft(self) -> None:
        """On PR follow-up with max_followup_review_rounds=1, a non-HIGH remark must NOT lock the PR in Draft via review_unresolved."""
        from ap_core.chef_loop import ModelTurnResult, execute_chef_issue_pipeline
        from ap_core.db import AutopilotDB
        from ap_core.git_gate import ensure_managed_bare_repo
        from ap_core.github_flow import FakeGitHubTransport
        from ap_core.models import PrSnapshot

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo_main = base / "repo"
            base_sha = _init_repo(repo_main)
            mg = ensure_managed_bare_repo(repo_main, base / "managed.git")
            db = AutopilotDB(base / "autopilot.db")
            try:
                cfg = self._make_workflow(repo_main, extra={"max_followup_review_rounds": 1})
                self._setup_db_project(db, cfg, base)
                db.ensure_work_unit(unit_key="org/evo#4", project_id=cfg.project_id, repo="org/evo", issue_number=4)
                gh = FakeGitHubTransport()
                gh.prs["PR_node_4"] = PrSnapshot(
                    pr_id="PR_node_4",
                    number=40,
                    state="OPEN",
                    is_draft=True,
                    head_ref_name="agent/issue-4",
                    base_ref_name="main",
                    head_ref_oid=base_sha,
                    mergeable="MERGEABLE",
                    merge_state_status="CLEAN",
                    review_decision="",
                    checks_state="FAILURE",
                )
                gh.branches[("org/evo", "agent/issue-4")] = base_sha
                with db.immediate_tx():
                    db._conn.execute(
                        "UPDATE work_units SET pr_id = 'PR_node_4', pr_number = 40, last_confirmed_head_oid = ?, pr_feedback_text = 'CI failed: mock missing' WHERE unit_key = 'org/evo#4'",
                        (base_sha,),
                    )
                ce = db.claim_and_reserve(
                    unit_key="org/evo#4",
                    cfg=cfg,
                    slot_keys=["s1"],
                    worker_unit_name="w1.service",
                    expected_cgroup_dir="/cg/1",
                    base_sha=base_sha,
                    authorized_head_ref="agent/issue-4",
                    bound_gh_login="autopilot-bot",
                    ephemeral_token_file="/tmp/tok",
                )

                class _NitRefereeRunner:
                    def run_scout(self, **kw):
                        raise AssertionError("skip")

                    def run_writer(self, **kw):
                        wt = Path(kw["worktree"])
                        (wt / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
                        return ModelTurnResult(raw_stdout="fixed CI mock", protocol_decoded=True)

                    def run_referee(self, **kw):
                        v = json.dumps({
                            "round_index": 1,
                            "verdict": "REVISE",
                            "defect_count": 1,
                            "three_col_defects": [{"location": "src/calc.py:1", "failure_case": "minor naming nit", "minimal_fix": "rename var"}],
                            "uncertainties": [],
                        })
                        return ModelTurnResult(raw_stdout=v, outbox_verdict_json=v, protocol_decoded=True)

                res = execute_chef_issue_pipeline(
                    db=db,
                    cfg=cfg,
                    unit_key="org/evo#4",
                    repo="org/evo",
                    issue_summary="#4 Followup CI fix",
                    claim_epoch=ce,
                    managed_gitdir=mg,
                    worktree_dir=base / "wt4",
                    repo_main=repo_main,
                    run_dir=base / "run4",
                    advisory_dir=base / "adv",
                    model_runner=_NitRefereeRunner(),
                    gh_transport=gh,
                    hmac_secret=b"secret-4",
                )
                self.assertEqual(res["status"], "published")
                rc_json = json.loads(db.get_unit("org/evo#4")["risk_classes_json"] or "{}")
                self.assertNotIn("review_unresolved", rc_json)
                self.assertFalse(gh.prs["PR_node_4"].is_draft, "Follow-up PR should be marked Ready once minor nit is demoted")
            finally:
                db.close()

    def test_behind_base_syncs_only_head_of_queue_pr_with_zero_llm_tokens_and_zero_budget_burn(self) -> None:
        """Multiple BEHIND PRs: reconcile syncs at most 1 per tick without consuming pr_followup_cycles, and chef_loop rebases with 0 LLM turns."""
        from ap_core.chef_loop import execute_chef_issue_pipeline
        from ap_core.db import AutopilotDB
        from ap_core.git_gate import ensure_managed_bare_repo
        from ap_core.github_flow import FakeGitHubTransport, reconcile_published_prs_for_project
        from ap_core.models import PrSnapshot

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo_main = base / "repo"
            base_sha_1 = _init_repo(repo_main)
            mg = ensure_managed_bare_repo(repo_main, base / "managed.git")
            db = AutopilotDB(base / "autopilot.db")
            try:
                cfg = self._make_workflow(repo_main, trust_tier="T3")
                self._setup_db_project(db, cfg, base)
                wt_seed = base / "seed_wt"
                subprocess.run(["git", "--git-dir", str(mg), "worktree", "add", "--detach", str(wt_seed), base_sha_1], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(wt_seed), "config", "user.email", "bot@local"], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(wt_seed), "config", "user.name", "bot"], check=True, capture_output=True)
                (wt_seed / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
                subprocess.run(["git", "-C", str(wt_seed), "add", "."], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(wt_seed), "commit", "-m", "cand1"], check=True, capture_output=True)
                cand1 = subprocess.run(["git", "-C", str(wt_seed), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
                subprocess.run(["git", "--git-dir", str(mg), "worktree", "remove", "--force", str(wt_seed)], check=True, capture_output=True)

                (repo_main / "src" / "unrelated.py").write_text("X = 1\n", encoding="utf-8")
                subprocess.run(["git", "-C", str(repo_main), "add", "."], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(repo_main), "commit", "-m", "advance main"], check=True, capture_output=True)
                base_sha_2 = subprocess.run(["git", "-C", str(repo_main), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
                ensure_managed_bare_repo(repo_main, mg)

                gh = FakeGitHubTransport()
                snaps_map = {}
                for idx in (10, 11, 12):
                    uk = f"org/evo#{idx}"
                    db.ensure_work_unit(unit_key=uk, project_id=cfg.project_id, repo="org/evo", issue_number=idx)
                    # Seed prior claim + approved review_attempt for cand1 (fast sync strictly requires prior approval!)
                    ce_seed = db.claim_and_reserve(
                        unit_key=uk,
                        cfg=cfg,
                        slot_keys=["s1"],
                        worker_unit_name=f"w-seed-{idx}.service",
                        expected_cgroup_dir=f"/cg/seed-{idx}",
                        base_sha=base_sha_1,
                        authorized_head_ref=f"agent/issue-{idx}",
                        bound_gh_login="autopilot-bot",
                        ephemeral_token_file="/tmp/tok",
                    )
                    db.set_current_candidate(unit_key=uk, candidate_sha=cand1, claim_epoch=ce_seed)
                    db.record_clean_rebase_approval(unit_key=uk, claim_epoch=ce_seed, candidate_sha=cand1)
                    db.record_claim_outcome(ce_seed, "succeeded")
                    db.finish_reclaim_leases_free(ce_seed, cleanup_rc=0, unit_terminated=True, worktree_clean=True)
                    with db.immediate_tx():
                        db._conn.execute(
                            """
                            UPDATE work_units
                            SET status = 'published', pr_id = ?, pr_number = ?, current_candidate_sha = ?,
                                last_confirmed_head_oid = ?, pr_followup_cycles = 2
                            WHERE unit_key = ?
                            """,
                            (f"PR_{idx}", idx, cand1, cand1, uk),
                        )
                    snap_obj = PrSnapshot(
                        pr_id=f"PR_{idx}",
                        number=idx,
                        state="OPEN",
                        is_draft=False,
                        head_ref_name=f"agent/issue-{idx}",
                        base_ref_name="main",
                        head_ref_oid=cand1,
                        mergeable="MERGEABLE",
                        merge_state_status="BEHIND",
                        review_decision="",
                        checks_state="SUCCESS",
                    )
                    gh.prs[f"PR_{idx}"] = snap_obj
                    gh.branches[("org/evo", f"agent/issue-{idx}")] = cand1
                    snaps_map[uk] = snap_obj

                disp_ep = db.bump_dispatcher_epoch()
                rec = reconcile_published_prs_for_project(
                    db=db,
                    cfg=cfg,
                    transport=gh,
                    dispatcher_epoch=disp_ep,
                    dispatcher_lock_held=True,
                    snapshots_by_unit=snaps_map,
                    managed_gitdir_by_repo={"org/evo": (mg, base_sha_2)},
                )
                self.assertEqual(len(rec["requeued_units"]), 1, "Must sync at most 1 BEHIND PR per reconcile tick!")
                head_uk = rec["requeued_units"][0]
                self.assertEqual(int(db.get_unit(head_uk)["pr_followup_cycles"]), 2)

                # A second reconcile tick while head_uk is queued MUST NOT sync PR_11 or PR_12 (prevents cross-tick O(N^2) stampede!)
                disp_ep2 = db.bump_dispatcher_epoch()
                rec2 = reconcile_published_prs_for_project(
                    db=db,
                    cfg=cfg,
                    transport=gh,
                    dispatcher_epoch=disp_ep2,
                    dispatcher_lock_held=True,
                    snapshots_by_unit=snaps_map,
                    managed_gitdir_by_repo={"org/evo": (mg, base_sha_2)},
                )
                self.assertEqual(rec2["requeued_units"], [])

                ce = db.claim_and_reserve(
                    unit_key=head_uk,
                    cfg=cfg,
                    slot_keys=["s1"],
                    worker_unit_name="w1.service",
                    expected_cgroup_dir="/cg/1",
                    base_sha=base_sha_2,
                    authorized_head_ref="agent/issue-10",
                    bound_gh_login="autopilot-bot",
                    ephemeral_token_file="/tmp/tok",
                )

                class _ZeroLlmRunner:
                    def run_scout(self, **kw):
                        raise AssertionError("Zero-token behind_base rebase must not call Scout!")

                    def run_writer(self, **kw):
                        raise AssertionError("Zero-token behind_base rebase must not call Writer!")

                    def run_referee(self, **kw):
                        raise AssertionError("Zero-token behind_base rebase must not call Referee!")

                res = execute_chef_issue_pipeline(
                    db=db,
                    cfg=cfg,
                    unit_key=head_uk,
                    repo="org/evo",
                    issue_summary="#10 Rebase behind main",
                    claim_epoch=ce,
                    managed_gitdir=mg,
                    worktree_dir=base / "wt10",
                    repo_main=repo_main,
                    run_dir=base / "run10",
                    advisory_dir=base / "adv",
                    model_runner=_ZeroLlmRunner(),
                    gh_transport=gh,
                    hmac_secret=b"secret-10",
                )
                self.assertEqual(res["status"], "published")
                self.assertNotEqual(res["candidate_sha"], cand1)
            finally:
                db.close()

    def test_host_mode_git_hooks_neutralized(self) -> None:
        """_safe_git_env must force core.hooksPath=/dev/null so malicious .git/config hooks never fire on scheduler git ops."""
        from ap_core.git_gate import _safe_git_env

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "r"
            _init_repo(repo)
            marker = Path(td) / "pwned"
            hooks = Path(td) / "evil-hooks"
            hooks.mkdir()
            hook_script = hooks / "post-checkout"
            hook_script.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
            hook_script.chmod(0o755)
            subprocess.run(["git", "-C", str(repo), "config", "core.hooksPath", str(hooks)], check=True)
            env = _safe_git_env(git_dir=repo / ".git", work_tree=repo)
            subprocess.run(["git", "checkout", "-f", "HEAD"], env=env, cwd=str(repo), check=True, capture_output=True)
            self.assertFalse(marker.exists(), "Repo core.hooksPath executed despite _safe_git_env!")

    def test_dream_corroborated_hotspots_and_timeout_auto_tuning_and_diagnosis(self) -> None:
        """Uncorroborated referee remarks must not create learned_high_risk hotspots; repeated timeouts trigger tune_writer_timeout; diagnosis checks multi-line tails."""
        from ap_core import diagnosis
        from ap_core.db import AutopilotDB
        from ap_core.dream import apply_evolution_experiment, run_dream_consolidation
        from ap_core.models import parse_workflow_file

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            croot = base / "cfg"
            sroot = base / "state"
            repo_main = base / "repo"
            _init_repo(repo_main)
            wf_dir = croot / "projects" / "evo-proj"
            wf_dir.mkdir(parents=True)
            wf_path = wf_dir / "WORKFLOW.md"
            wf_path.write_text(
                "---\n" + json.dumps({
                    "project_id": "evo-proj",
                    "kind": "issue",
                    "enabled": True,
                    "repos": ["org/evo"],
                    "workspace_path": str(repo_main),
                    "authorized_base_ref": "main",
                    "branch_prefix": "agent/",
                    "trust_tier": "T2",
                    "writer_family": "claude",
                    "referee_families": ["codex"],
                    "verify_cmd": "true",
                    "write_scope": ["src/**"],
                    "extra": {"execution_isolation": "host"},
                }, indent=2) + "\n---\n",
                encoding="utf-8",
            )
            wf_path.chmod(0o600)
            cfg = parse_workflow_file(wf_path)
            db = AutopilotDB(sroot / "autopilot.db")
            try:
                self._setup_db_project(db, cfg, base)
                db.record_pitfall(project_id="evo-proj", target_area="src/ui", symptom="nit 1", rule_text="rule 1", corroborated=False)
                db.record_pitfall(project_id="evo-proj", target_area="src/ui", symptom="nit 1", rule_text="rule 1", corroborated=False)
                db.record_pitfall(project_id="evo-proj", target_area="src/auth", symptom="fail 1", rule_text="rule auth", corroborated=True)
                db.record_pitfall(project_id="evo-proj", target_area="src/auth", symptom="fail 1", rule_text="rule auth", corroborated=True)

                for idx in (1, 2):
                    db.record_turn_usage(
                        turn_id=f"t-to-{idx}", claim_epoch=idx, unit_key=f"org/evo#{idx}", project_id="evo-proj",
                        role="writer", family="claude", model="claude-sonnet-4-6", status="timeout",
                        input_tokens=100, output_tokens=50, cache_read_tokens=0, cache_write_tokens=0,
                        thinking_tokens=0, cost_usd=0.1, cost_known=True, usage_known=True, duration_ms=2400000,
                    )

                with mock.patch("ap_core.dream.default_config_root", return_value=croot):
                    res = run_dream_consolidation(db, state_root=sroot, workflows=[cfg], host_cli_families={"claude", "codex"})
                self.assertEqual(res["learned_risk_areas"].get("evo-proj"), ["src/auth"])
                exps = db.list_evolution_experiments()
                to_exps = [e for e in exps if e["action_kind"] == "tune_writer_timeout"]
                self.assertEqual(len(to_exps), 1)
                if to_exps[0]["state"] == "proposed":
                    apply_evolution_experiment(db, to_exps[0]["exp_id"], config_root=croot)
                updated_wf = parse_workflow_file(wf_path)
                self.assertGreater(int(updated_wf.extra.get("writer_timeout_sec") or 0), 2400)

                diag = diagnosis.classify("Error: authentication_error: OAuth token expired\nError: Command exited with code 1")
                self.assertEqual(diag.cls, "login")
            finally:
                db.close()

    def test_oss_single_vendor_fallback_env_apikey_login_and_smart_onboard(self) -> None:
        """Single-subscription user with OPENAI_API_KEY + lockfile-less npm repo onboards cleanly and publishes Draft PR via clean-room same-family review."""
        from ap_core import preflight
        from ap_core.chef_loop import ModelTurnResult, execute_chef_issue_pipeline
        from ap_core.db import AutopilotDB
        from ap_core.git_gate import ensure_managed_bare_repo
        from ap_core.github_flow import FakeGitHubTransport
        from ap_core.models import parse_workflow_file
        from ap_core.onboard import _infer_repo_defaults, onboard_project

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            fake_home = base / "home"
            fake_home.mkdir()
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test-key"}, clear=False):
                with mock.patch("ap_core.preflight.find_family_binary", side_effect=lambda f, h=None: "/usr/bin/codex" if f == "codex" else ""):
                    ok, reason = preflight.family_usable("codex", fake_home, self_refreshing=True)
                    self.assertTrue(ok, reason)

                    npm_repo = base / "npm_repo"
                    _init_repo(npm_repo, {
                        "package.json": json.dumps({"name": "demo", "scripts": {"test": "node -e 'process.exit(0)'"}}),
                        "src/calc.py": "def add(a, b):\n    return a - b\n",
                    })
                    vcmd, scopes, _ = _infer_repo_defaults(npm_repo)
                    self.assertTrue(vcmd.startswith("npm "), f"Expected npm for lockfile-less repo, got {vcmd!r}")

                    croot = base / "cfg"
                    sroot = base / "state"
                    ob = onboard_project(
                        project_id="oss-demo",
                        kind="issue",
                        workspace_path=npm_repo,
                        repos=["ext/oss-demo"],
                        trust_tier="T2",
                        writer_family="codex",
                        verify_cmd="python3 -c \"import pathlib, sys; sys.exit(0 if 'a + b' in pathlib.Path('src/calc.py').read_text() else 1)\"",
                        write_scope=["src/**"],
                        config_root=croot,
                        state_root=sroot,
                    )
                    cfg = parse_workflow_file(Path(ob["workflow_path"]))
                    self.assertEqual(cfg.writer_family, "codex")
                    self.assertEqual(cfg.referee_families, ("codex",))
                    self.assertTrue(cfg.extra.get("allow_single_family_referee"))

                    base_sha = subprocess.run(["git", "-C", str(npm_repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
                    mg = ensure_managed_bare_repo(npm_repo, base / "mg.git")
                    db = AutopilotDB(sroot / "autopilot.db")
                    try:
                        self._setup_db_project(db, cfg, base)
                        db.ensure_work_unit(unit_key="ext/oss-demo#1", project_id="oss-demo", repo="ext/oss-demo", issue_number=1)
                        ce = db.claim_and_reserve(
                            unit_key="ext/oss-demo#1",
                            cfg=cfg,
                            slot_keys=["s1"],
                            worker_unit_name="w1",
                            expected_cgroup_dir="host-process-group",
                            base_sha=base_sha,
                            authorized_head_ref="agent/issue-1",
                            bound_gh_login="autopilot-bot",
                            ephemeral_token_file="/tmp/tok",
                        )

                        class _SingleVendorRunner:
                            def run_scout(self, **kw):
                                return ModelTurnResult(raw_stdout=json.dumps({
                                    "root_cause": "minus instead of plus",
                                    "target_area": "src",
                                    "exemplar_files": ["src/calc.py"],
                                    "dod_check": cfg.verify_cmd,
                                    "ui_verify_needed": False,
                                    "uncertainties": [],
                                }), protocol_decoded=True)

                            def run_writer(self, **kw):
                                (Path(kw["worktree"]) / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
                                return ModelTurnResult(raw_stdout=json.dumps({
                                    "summary_le_300_chars": "fix: add (Refs #1)",
                                    "changed_files": ["src/calc.py"],
                                    "executed_checks": [cfg.verify_cmd],
                                    "uncertainties": [],
                                }), protocol_decoded=True)

                            def run_referee(self, **kw):
                                v = json.dumps({
                                    "round_index": 1, "verdict": "APPROVE", "defect_count": 0,
                                    "three_col_defects": [], "uncertainties": [],
                                })
                                return ModelTurnResult(raw_stdout=v, outbox_verdict_json=v, protocol_decoded=True)

                        gh = FakeGitHubTransport()
                        res = execute_chef_issue_pipeline(
                            db=db,
                            cfg=cfg,
                            unit_key="ext/oss-demo#1",
                            repo="ext/oss-demo",
                            issue_summary="#1 Fix add",
                            claim_epoch=ce,
                            managed_gitdir=mg,
                            worktree_dir=base / "wt-oss",
                            repo_main=npm_repo,
                            run_dir=base / "run-oss",
                            advisory_dir=base / "adv-oss",
                            model_runner=_SingleVendorRunner(),
                            gh_transport=gh,
                            hmac_secret=b"oss-sec",
                        )
                        self.assertEqual(res["status"], "published")
                        rc_json = json.loads(db.get_unit("ext/oss-demo#1")["risk_classes_json"] or "{}")
                        self.assertIn("single_family_review", rc_json)
                        self.assertFalse(any(op[0] == "mark_pr_ready" for op in gh.sent_ops_log))
                    finally:
                        db.close()

    def test_host_timeout_with_prior_stdout_and_setsid_grandchild_returns_fast_without_typeerror(self) -> None:
        """Host mode timeout after partial stdout + detached setsid grandchild must return status='timeout' promptly (no hang, no TypeError)."""
        import time as _time
        import agent_autopilot as ap_cli

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            run_d = base / "run"
            run_d.mkdir()
            wt = base / "wt"
            wt.mkdir()
            fake_claude = base / "fake-claude"
            fake_claude.write_text(
                "#!/usr/bin/env bash\n"
                'printf \'{"type":"result","result":"partial","usage":{"input_tokens":7,"output_tokens":3}}\\n\'\n'
                "python3 -c 'import os, time; pid = os.fork(); (os.setsid() or time.sleep(25)) if pid == 0 else None'\n"
                "sleep 10\n",
                encoding="utf-8",
            )
            fake_claude.chmod(0o755)
            runner = ap_cli.LiveSandboxedModelRunner(
                {"claude_cli": fake_claude}, base / "cache", isolation="host", writer_timeout_sec=1
            )
            runner.writer_timeout_sec = 2
            t0 = _time.monotonic()
            res = runner.run_writer(
                family="claude",
                model="claude-sonnet-4-6",
                worktree=wt,
                prompt="do work",
                run_dir=run_d,
            )
            elapsed = _time.monotonic() - t0
            self.assertEqual(res.status, "timeout")
            self.assertEqual(res.exit_code, 124)
            self.assertEqual(res.input_tokens, 7)
            self.assertLess(elapsed, 8.0, f"setsid grandchild held pipe open for {elapsed:.1f}s!")

    def test_real_functional_defect_is_never_demoted_on_capped_followup(self) -> None:
        """Unlabelled functional defect (e.g. Chinese '重试会重复扣款') on max_followup_review_rounds=1 must keep PR in Draft with review_unresolved."""
        from ap_core.chef_loop import ModelTurnResult, execute_chef_issue_pipeline
        from ap_core.db import AutopilotDB
        from ap_core.git_gate import ensure_managed_bare_repo
        from ap_core.github_flow import FakeGitHubTransport
        from ap_core.models import PrSnapshot

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo_main = base / "repo"
            base_sha = _init_repo(repo_main)
            mg = ensure_managed_bare_repo(repo_main, base / "managed.git")
            db = AutopilotDB(base / "autopilot.db")
            try:
                cfg = self._make_workflow(repo_main, extra={"max_followup_review_rounds": 1})
                self._setup_db_project(db, cfg, base)
                db.ensure_work_unit(unit_key="org/evo#41", project_id=cfg.project_id, repo="org/evo", issue_number=41)
                gh = FakeGitHubTransport()
                gh.prs["PR_node_41"] = PrSnapshot(
                    pr_id="PR_node_41",
                    number=41,
                    state="OPEN",
                    is_draft=True,
                    head_ref_name="agent/issue-41",
                    base_ref_name="main",
                    head_ref_oid=base_sha,
                    mergeable="MERGEABLE",
                    merge_state_status="CLEAN",
                    review_decision="",
                    checks_state="FAILURE",
                )
                gh.branches[("org/evo", "agent/issue-41")] = base_sha
                with db.immediate_tx():
                    db._conn.execute(
                        "UPDATE work_units SET pr_id = 'PR_node_41', pr_number = 41, last_confirmed_head_oid = ?, pr_feedback_text = 'CI failed' WHERE unit_key = 'org/evo#41'",
                        (base_sha,),
                    )
                ce = db.claim_and_reserve(
                    unit_key="org/evo#41",
                    cfg=cfg,
                    slot_keys=["s1"],
                    worker_unit_name="w41.service",
                    expected_cgroup_dir="/cg/41",
                    base_sha=base_sha,
                    authorized_head_ref="agent/issue-41",
                    bound_gh_login="autopilot-bot",
                    ephemeral_token_file="/tmp/tok",
                )

                class _FunctionalBugRefereeRunner:
                    def run_scout(self, **kw):
                        raise AssertionError("skip")

                    def run_writer(self, **kw):
                        (Path(kw["worktree"]) / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
                        return ModelTurnResult(raw_stdout="fix", protocol_decoded=True)

                    def run_referee(self, **kw):
                        v = json.dumps({
                            "round_index": 1,
                            "verdict": "REVISE",
                            "defect_count": 1,
                            "three_col_defects": [{"location": "src/calc.py:2", "failure_case": "重试会重复扣款", "minimal_fix": "加幂等键"}],
                            "uncertainties": [],
                        })
                        return ModelTurnResult(raw_stdout=v, outbox_verdict_json=v, protocol_decoded=True)

                res = execute_chef_issue_pipeline(
                    db=db,
                    cfg=cfg,
                    unit_key="org/evo#41",
                    repo="org/evo",
                    issue_summary="#41 Billing retry",
                    claim_epoch=ce,
                    managed_gitdir=mg,
                    worktree_dir=base / "wt41",
                    repo_main=repo_main,
                    run_dir=base / "run41",
                    advisory_dir=base / "adv",
                    model_runner=_FunctionalBugRefereeRunner(),
                    gh_transport=gh,
                    hmac_secret=b"secret-41",
                )
                self.assertEqual(res["status"], "published")
                rc_json = json.loads(db.get_unit("org/evo#41")["risk_classes_json"] or "{}")
                self.assertIn("review_unresolved", rc_json)
                self.assertTrue(gh.prs["PR_node_41"].is_draft, "Functional bug must NEVER be marked Ready!")
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
