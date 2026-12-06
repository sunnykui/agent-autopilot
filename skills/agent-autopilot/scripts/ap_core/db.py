"""SQLite state store exclusively owning leases, shared-PR unit scope checks, one-shot SendGrant, and op reconciliation."""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import math
import sqlite3
import sys
import threading
import uuid
from pathlib import Path
from typing import Any, Iterator

from .failure_policy import DEFAULT_MAX_STREAK, WAITABLE_FAILURE_CLASSES, WAITABLE_MAX_STREAK, waitable_backoff_sec
from .host_guard import HEAVY_UNIT_KINDS, count_global_heavy_claims, load_global_limits
from .models import (
    ACTION_TYPES,
    CANDIDATE_BOUND_WORKER_ACTIONS,
    EXTERNAL_OP_STATUSES,
    PENDING_OP_STATUSES,
    POLICY_MANIFEST,
    SUPERVISOR_ADMIN_ACTIONS,
    VALID_MODEL_FAMILIES,
    AutopilotError,
    PrSnapshot,
    ScopeConflictError,
    ScopeResolution,
    SendGrant,
    WorkflowConfig,
    ensure_sealed_tokens_dir,
    ensure_secure_dir,
    now_iso,
    now_utc,
    open_dir_nofollow,
    resolve_cross_family_referee,
    resolve_cross_family_referees,
)

_CODEX_DISPATCH_SCRIPTS = Path(__file__).resolve().parents[3] / "codex-dispatch" / "scripts"
if str(_CODEX_DISPATCH_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_CODEX_DISPATCH_SCRIPTS))
import codex_dispatch as _cd  # type: ignore[import-not-found]  # noqa: E402

OPERATOR_RESOLVABLE_TERMINAL_STATUSES: frozenset[str] = frozenset(
    {
        "succeeded_verified",
        "not_executed",
        "merged_before_revoke",
        "diverged_needs_human",
    }
)

# Written when a human gives a unit another go; `lifetime_review_attempts` counts reviews after the newest one.
REVIEW_BUDGET_RESET_EVENT = "review_budget_reset"
ZERO_TOKEN_REBASE_RAW_PATH = "zero-token-clean-rebase"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta_counters (
    name TEXT PRIMARY KEY,
    val INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    project_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    max_in_progress INTEGER NOT NULL DEFAULT 1,
    current_step_idx INTEGER NOT NULL DEFAULT 0,
    clean_matured_runs INTEGER NOT NULL DEFAULT 0,
    token_file TEXT NOT NULL DEFAULT '',
    token_mode TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS leases (
    slot_key TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('free', 'active', 'reclaiming')),
    claim_epoch INTEGER,
    unit_key TEXT,
    worker_unit_name TEXT,
    expected_cgroup_dir TEXT,
    flock_path TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS work_units (
    unit_key TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    repo TEXT NOT NULL DEFAULT '',
    issue_number INTEGER,
    status TEXT NOT NULL DEFAULT 'queued',
    terminal_state TEXT,
    pause_reason_kind TEXT,
    current_candidate_sha TEXT,
    last_confirmed_head_oid TEXT,
    pr_id TEXT,
    pr_number INTEGER,
    veto_pending INTEGER NOT NULL DEFAULT 0,
    veto_remote_sync_pending INTEGER NOT NULL DEFAULT 0,
    scope_quarantined INTEGER NOT NULL DEFAULT 0,
    review_rounds_used INTEGER NOT NULL DEFAULT 0,
    waiting_until TEXT,
    failure_streak INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    approved_protected_paths_json TEXT NOT NULL DEFAULT '[]',
    blocked_protected_paths_json TEXT,
    current_review_attempt_id TEXT,
    current_approved_attempt_id TEXT,
    pr_followup_cycles INTEGER NOT NULL DEFAULT 0,
    pr_feedback_text TEXT,
    pr_feedback_watermark TEXT,
    published_at TEXT,
    merged_at TEXT,
    merged_head_oid TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_work_units_pr_id ON work_units(pr_id) WHERE pr_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_work_units_project ON work_units(project_id, status);

CREATE TABLE IF NOT EXISTS run_claims (
    claim_epoch INTEGER PRIMARY KEY,
    unit_key TEXT NOT NULL,
    project_id TEXT NOT NULL,
    repo TEXT NOT NULL DEFAULT '',
    slot_vector_json TEXT NOT NULL,
    worker_unit_name TEXT NOT NULL,
    expected_cgroup_dir TEXT NOT NULL,
    cleanup_unit_name TEXT,
    cleanup_cgroup_dir TEXT,
    base_sha TEXT NOT NULL,
    authorized_base_ref TEXT NOT NULL,
    authorized_head_ref TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    effective_tier TEXT NOT NULL,
    frozen_write_scope_json TEXT NOT NULL,
    frozen_merge_paths_json TEXT NOT NULL,
    frozen_approved_protected_paths_json TEXT NOT NULL DEFAULT '[]',
    frozen_writer_family TEXT NOT NULL DEFAULT '',
    frozen_referee_families_json TEXT NOT NULL DEFAULT '[]',
    merge_method TEXT NOT NULL,
    unit_kind TEXT NOT NULL DEFAULT 'issue',
    run_dir TEXT NOT NULL DEFAULT '',
    run_dir_dev INTEGER,
    run_dir_ino INTEGER,
    run_dir_state TEXT NOT NULL DEFAULT 'legacy_untracked',
    cred_ledger_tracked INTEGER NOT NULL DEFAULT 0,
    worktree_path TEXT NOT NULL DEFAULT '',
    managed_gitdir TEXT NOT NULL DEFAULT '',
    frozen_cache_dir TEXT NOT NULL DEFAULT '',
    frozen_cache_dev INTEGER,
    frozen_cache_ino INTEGER,
    path_recorded INTEGER NOT NULL DEFAULT 0,
    bound_gh_login TEXT NOT NULL DEFAULT '',
    ephemeral_token_file TEXT NOT NULL DEFAULT '',
    outcome TEXT,
    state TEXT NOT NULL CHECK(state IN ('active', 'reclaiming', 'released')),
    created_at TEXT NOT NULL,
    released_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_run_claims_unit ON run_claims(unit_key, state);

CREATE TABLE IF NOT EXISTS external_ops (
    op_id TEXT PRIMARY KEY,
    op_seq INTEGER NOT NULL,
    unit_key TEXT NOT NULL,
    project_id TEXT NOT NULL DEFAULT '',
    pr_id TEXT,
    op_type TEXT NOT NULL,
    owner_kind TEXT NOT NULL CHECK(owner_kind IN ('worker', 'supervisor_admin', 'supervisor_merge')),
    owner_epoch INTEGER NOT NULL,
    claim_epoch INTEGER,
    candidate_sha TEXT,
    authorized_base_ref TEXT,
    authorized_head_ref TEXT,
    ref_id_hmac TEXT,
    payload_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL,
    grant_token TEXT,
    send_consumed INTEGER NOT NULL DEFAULT 0,
    remote_receipt_id TEXT,
    unsent_proof TEXT,
    conflicting_pr_id TEXT,
    error_detail TEXT,
    superseded_by_op_id TEXT,
    authorized_attempt_id TEXT,
    prepared_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_external_ops_unit ON external_ops(unit_key, status);
CREATE INDEX IF NOT EXISTS idx_external_ops_pr ON external_ops(pr_id, status) WHERE pr_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS verify_receipts (
    unit_key TEXT NOT NULL,
    candidate_sha TEXT NOT NULL,
    claim_epoch INTEGER,
    dod_cmd TEXT NOT NULL,
    exit_code INTEGER NOT NULL,
    ui_verified INTEGER NOT NULL DEFAULT 0,
    touched_paths_json TEXT NOT NULL DEFAULT '[]',
    changed_files_count INTEGER,
    diff_lines_count INTEGER,
    artifact_dir TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(unit_key, candidate_sha)
);

CREATE TABLE IF NOT EXISTS review_attempts (
    attempt_id TEXT PRIMARY KEY,
    unit_key TEXT NOT NULL,
    claim_epoch INTEGER NOT NULL,
    candidate_sha TEXT NOT NULL,
    round_index INTEGER NOT NULL,
    writer_family TEXT NOT NULL,
    required_referees_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('open', 'approved', 'revise', 'aborted_quota', 'failed')),
    created_at TEXT NOT NULL,
    settled_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_review_attempts_claim ON review_attempts(claim_epoch, candidate_sha, state);

-- A candidate that the referees did NOT approve (a few defects left when review rounds ran out) may still be published as a DRAFT
-- under human_gate=high_risk_only. The waiver authorizes ONLY push_branch / create_draft_pr, while mark_pr_ready, enqueue and merge keep
-- requiring a real cross-family APPROVE. Rows are immutable evidence of what was waived.
CREATE TABLE IF NOT EXISTS review_waivers (
    unit_key TEXT NOT NULL,
    candidate_sha TEXT NOT NULL,
    claim_epoch INTEGER NOT NULL,
    defect_count INTEGER NOT NULL CHECK(defect_count >= 1),
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (unit_key, candidate_sha, claim_epoch)
);

CREATE TABLE IF NOT EXISTS review_receipts (
    unit_key TEXT NOT NULL,
    candidate_sha TEXT NOT NULL,
    round_index INTEGER NOT NULL,
    attempt_id TEXT NOT NULL DEFAULT '',
    claim_epoch INTEGER,
    writer_family TEXT NOT NULL,
    referee_family TEXT NOT NULL,
    referee_model TEXT NOT NULL,
    verdict TEXT NOT NULL,
    defect_count INTEGER NOT NULL,
    defects_json TEXT NOT NULL,
    raw_path TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(unit_key, candidate_sha, round_index, referee_family, attempt_id)
);

CREATE TABLE IF NOT EXISTS run_history (
    run_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    unit_key TEXT NOT NULL,
    claim_epoch INTEGER,
    status TEXT NOT NULL,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens INTEGER NOT NULL DEFAULT 0,
    cache_write_tokens INTEGER NOT NULL DEFAULT 0,
    thinking_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    cost_known INTEGER NOT NULL DEFAULT 0,
    cost_known_turns INTEGER NOT NULL DEFAULT 0,
    total_turns INTEGER NOT NULL DEFAULT 0,
    completed_at TEXT NOT NULL,
    matured_clean INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS turn_usage_ledger (
    turn_id TEXT PRIMARY KEY,
    claim_epoch INTEGER NOT NULL,
    unit_key TEXT NOT NULL,
    project_id TEXT NOT NULL,
    role TEXT NOT NULL,
    family TEXT NOT NULL,
    model TEXT NOT NULL,
    status TEXT NOT NULL,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens INTEGER NOT NULL DEFAULT 0,
    cache_write_tokens INTEGER NOT NULL DEFAULT 0,
    thinking_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL,
    cost_known INTEGER NOT NULL DEFAULT 0,
    usage_known INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_turn_usage_claim ON turn_usage_ledger(claim_epoch);

CREATE TABLE IF NOT EXISTS receipt_audit_log (
    audit_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    unit_key TEXT NOT NULL,
    candidate_sha TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pitfalls (
    sig TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    target_area TEXT NOT NULL,
    symptom TEXT NOT NULL,
    rule_text TEXT NOT NULL,
    hits INTEGER NOT NULL DEFAULT 1,
    corroborated INTEGER NOT NULL DEFAULT 1,
    corroborated_hits INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'advisory',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS routine_cursors (
    project_id TEXT PRIMARY KEY,
    last_full_run_ts REAL,
    processed_ids_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS claim_credential_dirs (
    claim_epoch INTEGER NOT NULL,
    dir_dev INTEGER NOT NULL,
    dir_ino INTEGER NOT NULL,
    initial_name TEXT NOT NULL,
    entry_kind TEXT NOT NULL DEFAULT 'dir',
    owner_token TEXT NOT NULL DEFAULT '',
    purged INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    purged_at TEXT,
    PRIMARY KEY(claim_epoch, dir_dev, dir_ino)
);

CREATE TABLE IF NOT EXISTS evolution_experiments (
    exp_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('high', 'med', 'low')),
    metric_name TEXT NOT NULL,
    baseline_value REAL NOT NULL,
    latest_value REAL,
    summary TEXT NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '{}',
    action_kind TEXT NOT NULL,
    action_payload_json TEXT NOT NULL DEFAULT '{}',
    rollback_payload_json TEXT NOT NULL DEFAULT '{}',
    state TEXT NOT NULL CHECK(state IN ('proposed', 'applied', 'verified_better', 'rolled_back', 'dismissed', 'resolved')),
    review_after TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    settled_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_evo_proj_state ON evolution_experiments(project_id, state, kind);

CREATE TABLE IF NOT EXISTS autopilot_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL,
    unit_key TEXT,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_autopilot_events_kind_ts ON autopilot_events(kind, ts);
"""

_COLUMN_MIGRATIONS: tuple[tuple[str, str, str], ...] = (
    ("projects", "token_file", "TEXT NOT NULL DEFAULT ''"),
    ("projects", "token_mode", "TEXT"),
    ("work_units", "pause_reason_kind", "TEXT"),
    ("work_units", "paused_at", "TEXT"),
    ("work_units", "auto_recovery_cycles", "INTEGER NOT NULL DEFAULT 0"),
    ("work_units", "risk_classes_json", "TEXT"),
    ("work_units", "intake_retries", "INTEGER NOT NULL DEFAULT 0"),
    ("work_units", "failure_class", "TEXT"),
    ("work_units", "environment_waits", "INTEGER NOT NULL DEFAULT 0"),
    ("work_units", "reusable_candidate_json", "TEXT"),
    ("work_units", "last_confirmed_head_oid", "TEXT"),
    ("work_units", "veto_remote_sync_pending", "INTEGER NOT NULL DEFAULT 0"),
    ("work_units", "scope_quarantined", "INTEGER NOT NULL DEFAULT 0"),
    ("work_units", "approved_protected_paths_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("work_units", "blocked_protected_paths_json", "TEXT"),
    ("work_units", "current_review_attempt_id", "TEXT"),
    ("work_units", "current_approved_attempt_id", "TEXT"),
    ("run_claims", "frozen_approved_protected_paths_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("run_claims", "frozen_writer_family", "TEXT NOT NULL DEFAULT ''"),
    ("run_claims", "frozen_referee_families_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("run_claims", "repo", "TEXT NOT NULL DEFAULT ''"),
    ("run_claims", "cleanup_unit_name", "TEXT"),
    ("run_claims", "cleanup_cgroup_dir", "TEXT"),
    ("run_claims", "unit_kind", "TEXT NOT NULL DEFAULT 'issue'"),
    ("run_claims", "run_dir", "TEXT NOT NULL DEFAULT ''"),
    ("run_claims", "run_dir_dev", "INTEGER"),
    ("run_claims", "run_dir_ino", "INTEGER"),
    ("run_claims", "run_dir_state", "TEXT NOT NULL DEFAULT 'legacy_untracked'"),
    ("run_claims", "cred_ledger_tracked", "INTEGER NOT NULL DEFAULT 0"),
    ("claim_credential_dirs", "entry_kind", "TEXT NOT NULL DEFAULT 'dir'"),
    ("claim_credential_dirs", "owner_token", "TEXT NOT NULL DEFAULT ''"),
    ("run_claims", "worktree_path", "TEXT NOT NULL DEFAULT ''"),
    ("run_claims", "managed_gitdir", "TEXT NOT NULL DEFAULT ''"),
    ("run_claims", "frozen_cache_dir", "TEXT NOT NULL DEFAULT ''"),
    ("run_claims", "frozen_cache_dev", "INTEGER"),
    ("run_claims", "frozen_cache_ino", "INTEGER"),
    ("run_claims", "path_recorded", "INTEGER NOT NULL DEFAULT 0"),
    ("run_claims", "bound_gh_login", "TEXT NOT NULL DEFAULT ''"),
    ("run_claims", "ephemeral_token_file", "TEXT NOT NULL DEFAULT ''"),
    ("run_claims", "outcome", "TEXT"),
    ("external_ops", "project_id", "TEXT NOT NULL DEFAULT ''"),
    ("external_ops", "grant_token", "TEXT"),
    ("external_ops", "send_consumed", "INTEGER NOT NULL DEFAULT 0"),
    ("external_ops", "conflicting_pr_id", "TEXT"),
    ("external_ops", "authorized_attempt_id", "TEXT"),
    ("verify_receipts", "touched_paths_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("verify_receipts", "claim_epoch", "INTEGER"),
    ("review_receipts", "claim_epoch", "INTEGER"),
    ("run_history", "claim_epoch", "INTEGER"),
    ("run_history", "cache_read_tokens", "INTEGER NOT NULL DEFAULT 0"),
    ("run_history", "cache_write_tokens", "INTEGER NOT NULL DEFAULT 0"),
    ("run_history", "thinking_tokens", "INTEGER NOT NULL DEFAULT 0"),
    ("run_history", "cost_known", "INTEGER NOT NULL DEFAULT 0"),
    ("run_history", "cost_known_turns", "INTEGER NOT NULL DEFAULT 0"),
    ("run_history", "total_turns", "INTEGER NOT NULL DEFAULT 0"),
    ("turn_usage_ledger", "cost_known", "INTEGER NOT NULL DEFAULT 0"),
    ("work_units", "pr_followup_cycles", "INTEGER NOT NULL DEFAULT 0"),
    ("work_units", "pr_feedback_text", "TEXT"),
    ("work_units", "pr_feedback_watermark", "TEXT"),
    ("work_units", "published_at", "TEXT"),
    ("work_units", "merged_at", "TEXT"),
    ("work_units", "merged_head_oid", "TEXT"),
    ("verify_receipts", "changed_files_count", "INTEGER"),
    ("verify_receipts", "diff_lines_count", "INTEGER"),
    ("turn_usage_ledger", "duration_ms", "INTEGER NOT NULL DEFAULT 0"),
    ("pitfalls", "corroborated", "INTEGER NOT NULL DEFAULT 1"),
    ("pitfalls", "corroborated_hits", "INTEGER NOT NULL DEFAULT 0"),
)


class AutopilotDB:
    """Exclusive thread-safe transactional manager for agent-autopilot SQLite state."""

    def __init__(self, db_path: Path, *, readonly: bool = False) -> None:
        self.db_path = db_path
        self.readonly = readonly
        self._lock = threading.RLock()
        self._tx_depth = 0
        if readonly:
            if db_path.is_file():
                self._conn = sqlite3.connect(
                    f"file:{db_path}?mode=ro",
                    uri=True,
                    timeout=5.0,
                    isolation_level=None,
                    check_same_thread=False,
                )
                self._conn.row_factory = sqlite3.Row
            else:
                # Pure in-memory empty schema so --dry-run / --probe-only creates ZERO files/dirs on disk!
                self._conn = sqlite3.connect(
                    ":memory:",
                    isolation_level=None,
                    check_same_thread=False,
                )
                self._conn.row_factory = sqlite3.Row
                for stmt in SCHEMA_SQL.strip().split(";"):
                    s = stmt.strip()
                    if s:
                        self._conn.execute(s)
            return

        ensure_secure_dir(db_path.parent, 0o700)
        ensure_sealed_tokens_dir(db_path.parent)
        self._conn = sqlite3.connect(
            str(db_path),
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_pragmas_and_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_pragmas_and_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=DELETE")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute("PRAGMA busy_timeout=5000")
            with self.immediate_tx():
                for stmt in SCHEMA_SQL.strip().split(";"):
                    s = stmt.strip()
                    if s:
                        self._conn.execute(s)
                for cname in ("dispatcher_epoch", "op_seq", "claim_epoch"):
                    self._conn.execute(
                        "INSERT OR IGNORE INTO meta_counters(name, val) VALUES (?, 0)",
                        (cname,),
                    )
                # Transactional schema migrations for upgraded DBs
                for tbl, col, col_def in _COLUMN_MIGRATIONS:
                    existing_cols = {
                        str(r["name"])
                        for r in self._conn.execute(f"PRAGMA table_info({tbl})").fetchall()
                    }
                    if col not in existing_cols:
                        self._conn.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {col_def}")
                        if tbl == "turn_usage_ledger" and col == "cost_known":
                            # Only promote non-Codex legacy rows whose single-turn cost is guaranteed complete;
                            # legacy Codex rows may be multi-thread partial subtotals so keep cost_known=0!
                            self._conn.execute(
                                "UPDATE turn_usage_ledger SET cost_known = 1 WHERE cost_usd IS NOT NULL AND family != 'codex'"
                            )
                        elif tbl == "pitfalls" and col == "corroborated_hits":
                            # Preserve corroborated hit counts on pre-existing rows while keeping uncorroborated rows at 0.
                            self._conn.execute(
                                "UPDATE pitfalls SET corroborated_hits = CASE WHEN COALESCE(corroborated, 1) = 1 THEN hits ELSE 0 END"
                            )
                # `paused_at` must be refreshed by EVERY transition into needs-human (there are many direct writers): a stale value
                # would let an old 'label removed' event resume a brand-new pause.
                self._conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS trg_work_units_paused_at
                    AFTER UPDATE OF terminal_state ON work_units
                    WHEN NEW.terminal_state = 'needs-human' AND COALESCE(OLD.terminal_state, '') <> 'needs-human'
                    BEGIN
                        UPDATE work_units
                        SET paused_at = strftime('%Y-%m-%dT%H:%M:%f', 'now') || printf('%03d', abs(random()) % 1000) || '+00:00'
                        WHERE unit_key = NEW.unit_key;
                    END
                    """
                )
                # A candidate may be carried into the next attempt only straight after an infrastructure failure of its review. Any pause
                # in between (a veto, a park, an ask) means somebody or something judged the unit: the permission is withdrawn.
                self._conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS trg_work_units_drop_reusable_candidate
                    AFTER UPDATE OF status ON work_units
                    WHEN NEW.status = 'paused' AND NEW.reusable_candidate_json IS NOT NULL
                    BEGIN
                        UPDATE work_units SET reusable_candidate_json = NULL WHERE unit_key = NEW.unit_key;
                    END
                    """
                )
                # Migrate legacy 3-column PK review_receipts to attempt+referee-scoped PK preserving every row!
                rr_info = self._conn.execute("PRAGMA table_info(review_receipts)").fetchall()
                rr_cols = {str(r["name"]) for r in rr_info}
                rr_pk_cols = [str(r["name"]) for r in sorted((r for r in rr_info if int(r["pk"]) > 0), key=lambda r: int(r["pk"]))]
                expected_rr_pk = ["unit_key", "candidate_sha", "round_index", "referee_family", "attempt_id"]
                if rr_pk_cols != expected_rr_pk:
                    cnt_before = int(self._conn.execute("SELECT COUNT(*) AS c FROM review_receipts").fetchone()["c"])
                    self._conn.execute("DROP TABLE IF EXISTS review_receipts_v17")
                    self._conn.execute(
                        """
                        CREATE TABLE review_receipts_v17 (
                            unit_key TEXT NOT NULL,
                            candidate_sha TEXT NOT NULL,
                            round_index INTEGER NOT NULL,
                            attempt_id TEXT NOT NULL DEFAULT '',
                            claim_epoch INTEGER,
                            writer_family TEXT NOT NULL,
                            referee_family TEXT NOT NULL,
                            referee_model TEXT NOT NULL,
                            verdict TEXT NOT NULL,
                            defect_count INTEGER NOT NULL,
                            defects_json TEXT NOT NULL,
                            raw_path TEXT NOT NULL,
                            created_at TEXT NOT NULL,
                            PRIMARY KEY(unit_key, candidate_sha, round_index, referee_family, attempt_id)
                        )
                        """
                    )
                    att_expr = "COALESCE(attempt_id, '')" if "attempt_id" in rr_cols else "''"
                    ce_expr = "claim_epoch" if "claim_epoch" in rr_cols else "NULL"
                    self._conn.execute(
                        f"""
                        INSERT INTO review_receipts_v17(
                            unit_key, candidate_sha, round_index, attempt_id, claim_epoch, writer_family, referee_family,
                            referee_model, verdict, defect_count, defects_json, raw_path, created_at
                        )
                        SELECT
                            unit_key, candidate_sha, round_index, {att_expr}, {ce_expr}, writer_family, referee_family,
                            referee_model, verdict, defect_count, defects_json, raw_path, created_at
                        FROM review_receipts
                        """
                    )
                    cnt_after = int(self._conn.execute("SELECT COUNT(*) AS c FROM review_receipts_v17").fetchone()["c"])
                    if cnt_after != cnt_before:
                        raise AutopilotError(f"review_receipts migration row-count mismatch: {cnt_after} != {cnt_before}")
                    self._conn.execute("DROP TABLE review_receipts")
                    self._conn.execute("ALTER TABLE review_receipts_v17 RENAME TO review_receipts")
                # Migrate legacy external_ops CHECK(owner_kind IN ('worker', 'supervisor_admin')) -> add 'supervisor_merge'
                eo_sql_row = self._conn.execute(
                    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'external_ops'"
                ).fetchone()
                eo_sql = str(eo_sql_row["sql"] or "") if eo_sql_row else ""
                if eo_sql and "'supervisor_merge'" not in eo_sql:
                    eo_cnt_before = int(self._conn.execute("SELECT COUNT(*) AS c FROM external_ops").fetchone()["c"])
                    self._conn.execute("DROP TABLE IF EXISTS external_ops_v19")
                    self._conn.execute(
                        """
                        CREATE TABLE external_ops_v19 (
                            op_id TEXT PRIMARY KEY,
                            op_seq INTEGER NOT NULL,
                            unit_key TEXT NOT NULL,
                            project_id TEXT NOT NULL DEFAULT '',
                            pr_id TEXT,
                            op_type TEXT NOT NULL,
                            owner_kind TEXT NOT NULL CHECK(owner_kind IN ('worker', 'supervisor_admin', 'supervisor_merge')),
                            owner_epoch INTEGER NOT NULL,
                            claim_epoch INTEGER,
                            candidate_sha TEXT,
                            authorized_base_ref TEXT,
                            authorized_head_ref TEXT,
                            ref_id_hmac TEXT,
                            payload_json TEXT NOT NULL DEFAULT '{}',
                            status TEXT NOT NULL,
                            grant_token TEXT,
                            send_consumed INTEGER NOT NULL DEFAULT 0,
                            remote_receipt_id TEXT,
                            unsent_proof TEXT,
                            conflicting_pr_id TEXT,
                            error_detail TEXT,
                            superseded_by_op_id TEXT,
                            authorized_attempt_id TEXT,
                            prepared_at TEXT NOT NULL,
                            updated_at TEXT NOT NULL
                        )
                        """
                    )
                    eo_cols = (
                        "op_id, op_seq, unit_key, project_id, pr_id, op_type, owner_kind, owner_epoch, claim_epoch, "
                        "candidate_sha, authorized_base_ref, authorized_head_ref, ref_id_hmac, payload_json, status, "
                        "grant_token, send_consumed, remote_receipt_id, unsent_proof, conflicting_pr_id, error_detail, "
                        "superseded_by_op_id, authorized_attempt_id, prepared_at, updated_at"
                    )
                    self._conn.execute(f"INSERT INTO external_ops_v19({eo_cols}) SELECT {eo_cols} FROM external_ops")
                    eo_cnt_after = int(self._conn.execute("SELECT COUNT(*) AS c FROM external_ops_v19").fetchone()["c"])
                    if eo_cnt_after != eo_cnt_before:
                        raise AutopilotError(f"external_ops v19 migration row-count mismatch: {eo_cnt_after} != {eo_cnt_before}")
                    self._conn.execute("DROP TABLE external_ops")
                    self._conn.execute("ALTER TABLE external_ops_v19 RENAME TO external_ops")
                    self._conn.execute("CREATE INDEX IF NOT EXISTS idx_external_ops_unit ON external_ops(unit_key, status)")
                    self._conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_external_ops_pr ON external_ops(pr_id, status) WHERE pr_id IS NOT NULL"
                    )
                # Move any legacy unattributed (`claim_epoch IS NULL`) receipts out of active tables into `receipt_audit_log`
                # so new claim-bound receipts never overwrite them or collide with legacy PKs!
                legacy_vr = self._conn.execute(
                    "SELECT unit_key, candidate_sha, dod_cmd, exit_code, ui_verified, touched_paths_json, artifact_dir, created_at "
                    "FROM verify_receipts WHERE claim_epoch IS NULL"
                ).fetchall()
                for lvr in legacy_vr:
                    self._conn.execute(
                        """
                        INSERT INTO receipt_audit_log(audit_id, kind, unit_key, candidate_sha, payload_json, created_at)
                        VALUES (?, 'verify', ?, ?, ?, ?)
                        """,
                        (
                            f"mig-vr-{uuid.uuid4().hex[:16]}",
                            str(lvr["unit_key"]),
                            str(lvr["candidate_sha"]),
                            json.dumps(
                                {
                                    "migrated_legacy": True,
                                    "dod_cmd": str(lvr["dod_cmd"] or ""),
                                    "exit_code": int(lvr["exit_code"]),
                                    "ui_verified": bool(lvr["ui_verified"]),
                                    "touched_paths_json": str(lvr["touched_paths_json"] or "[]"),
                                    "artifact_dir": str(lvr["artifact_dir"] or ""),
                                },
                                ensure_ascii=False,
                            ),
                            str(lvr["created_at"] or now_iso()),
                        ),
                    )
                if legacy_vr:
                    self._conn.execute("DELETE FROM verify_receipts WHERE claim_epoch IS NULL")
                legacy_rr = self._conn.execute(
                    "SELECT unit_key, candidate_sha, round_index, attempt_id, writer_family, referee_family, "
                    "referee_model, verdict, defect_count, defects_json, raw_path, created_at "
                    "FROM review_receipts WHERE claim_epoch IS NULL"
                ).fetchall()
                for lrr in legacy_rr:
                    self._conn.execute(
                        """
                        INSERT INTO receipt_audit_log(audit_id, kind, unit_key, candidate_sha, payload_json, created_at)
                        VALUES (?, 'review', ?, ?, ?, ?)
                        """,
                        (
                            f"mig-rr-{uuid.uuid4().hex[:16]}",
                            str(lrr["unit_key"]),
                            str(lrr["candidate_sha"]),
                            json.dumps(
                                {
                                    "migrated_legacy": True,
                                    "round_index": int(lrr["round_index"]),
                                    "attempt_id": str(lrr["attempt_id"] or ""),
                                    "writer_family": str(lrr["writer_family"] or ""),
                                    "referee_family": str(lrr["referee_family"] or ""),
                                    "referee_model": str(lrr["referee_model"] or ""),
                                    "verdict": str(lrr["verdict"] or ""),
                                    "defect_count": int(lrr["defect_count"]),
                                    "defects_json": str(lrr["defects_json"] or "[]"),
                                    "raw_path": str(lrr["raw_path"] or ""),
                                },
                                ensure_ascii=False,
                            ),
                            str(lrr["created_at"] or now_iso()),
                        ),
                    )
                if legacy_rr:
                    self._conn.execute("DELETE FROM review_receipts WHERE claim_epoch IS NULL")
                self._conn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_review_receipts_attempt_ref ON review_receipts(attempt_id, referee_family) WHERE attempt_id != ''"
                )
                self._conn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_run_history_claim_epoch ON run_history(claim_epoch) WHERE claim_epoch IS NOT NULL"
                )
                # Conservatively mark ANY pre-migration in_flight OR unknown_paused row lacking grant_token as send_consumed=1
                self._conn.execute(
                    "UPDATE external_ops SET send_consumed = 1 WHERE status IN ('in_flight', 'unknown_paused') AND grant_token IS NULL AND send_consumed = 0"
                )
                self._conn.execute(
                    "UPDATE run_claims SET run_dir_state = 'bound' WHERE run_dir_dev IS NOT NULL AND run_dir_ino IS NOT NULL AND run_dir_state = 'legacy_untracked'"
                )
                # Backfill external_ops.project_id from originating run_claims for pre-migration rows
                self._conn.execute(
                    """
                    UPDATE external_ops
                    SET project_id = COALESCE(
                        (SELECT rc.project_id FROM run_claims rc WHERE rc.claim_epoch = external_ops.claim_epoch),
                        ''
                    )
                    WHERE project_id = '' AND claim_epoch IS NOT NULL
                    """
                )
                # Fast `EXISTS`-gated backfill: O(1) on clean/already-migrated DBs, yet ALWAYS migrates any unmigrated conflict rows!
                need_conf_mig = bool(
                    self._conn.execute(
                        """
                        SELECT 1 FROM external_ops eo
                        WHERE eo.conflicting_pr_id IS NULL
                          AND (
                              eo.error_detail LIKE 'conflicting_pr_id=%'
                              OR eo.remote_receipt_id LIKE 'conflict:%'
                              OR (
                                  eo.status = 'diverged_needs_human'
                                  AND eo.remote_receipt_id IS NOT NULL
                                  AND EXISTS (
                                      SELECT 1 FROM work_units wu_op
                                      JOIN work_units wu_pr ON wu_pr.pr_id = eo.remote_receipt_id
                                      WHERE wu_op.unit_key = eo.unit_key
                                        AND wu_op.project_id != ''
                                        AND wu_pr.project_id != ''
                                        AND wu_op.project_id != wu_pr.project_id
                                  )
                              )
                          )
                        UNION ALL
                        SELECT 1 FROM work_units
                        WHERE scope_quarantined = 0
                          AND (last_error LIKE 'conflicting_pr_id=%' OR last_error LIKE 'quarantined_on_send_consume:%' OR last_error LIKE 'manual_veto_quarantined:%')
                        LIMIT 1
                        """
                    ).fetchone()
                )
                if need_conf_mig:
                    for crow_mig in self._conn.execute(
                        "SELECT op_id, remote_receipt_id, error_detail FROM external_ops WHERE conflicting_pr_id IS NULL AND (error_detail LIKE 'conflicting_pr_id=%' OR remote_receipt_id LIKE 'conflict:%')"
                    ).fetchall():
                        ed = str(crow_mig["error_detail"] or "")
                        rr = str(crow_mig["remote_receipt_id"] or "")
                        c_pr = ""
                        if ed.startswith("conflicting_pr_id=") and ":" in ed:
                            c_pr = ed.split(":", 1)[0].split("=", 1)[1].strip()
                        elif rr.startswith("conflict:"):
                            c_pr = rr.split(":", 1)[1].strip()
                        if c_pr:
                            self._conn.execute("UPDATE external_ops SET conflicting_pr_id = ? WHERE op_id = ?", (c_pr, crow_mig["op_id"]))
                    for drow_mig in self._conn.execute(
                        """
                        SELECT eo.op_id, eo.remote_receipt_id
                        FROM external_ops eo
                        JOIN work_units wu_op ON wu_op.unit_key = eo.unit_key
                        JOIN work_units wu_pr ON wu_pr.pr_id = eo.remote_receipt_id
                        WHERE eo.conflicting_pr_id IS NULL
                          AND eo.status = 'diverged_needs_human'
                          AND eo.remote_receipt_id IS NOT NULL
                          AND wu_op.project_id != ''
                          AND wu_pr.project_id != ''
                          AND wu_op.project_id != wu_pr.project_id
                        """
                    ).fetchall():
                        self._conn.execute(
                            "UPDATE external_ops SET conflicting_pr_id = ? WHERE op_id = ?",
                            (drow_mig["remote_receipt_id"], drow_mig["op_id"]),
                        )
                    all_uks = [str(r["unit_key"]) for r in self._conn.execute("SELECT unit_key FROM work_units").fetchall()]
                    seen_q: set[str] = set()
                    for uk_m in all_uks:
                        if uk_m in seen_q:
                            continue
                        ur_m = self._conn.execute("SELECT last_error FROM work_units WHERE unit_key = ?", (uk_m,)).fetchone()
                        le_m = str(ur_m["last_error"] or "") if ur_m else ""
                        ok_m, conn_m, _ = self._inspect_scope_integrity_in_tx(uk_m)
                        has_legacy_marker = any(
                            le_m.startswith(pfx)
                            for pfx in ("conflicting_pr_id=", "quarantined_on_send_consume:", "manual_veto_quarantined:")
                        )
                        if not ok_m or has_legacy_marker:
                            targets_m = conn_m or (uk_m,)
                            seen_q.update(targets_m)
                            um_m = ",".join("?" for _ in targets_m)
                            self._conn.execute(
                                f"""
                                UPDATE work_units
                                SET scope_quarantined = 1,
                                    veto_pending = 1,
                                    veto_remote_sync_pending = 0,
                                    status = 'paused',
                                    terminal_state = 'needs-human'
                                WHERE unit_key IN ({um_m})
                                """,
                                targets_m,
                            )

    @contextlib.contextmanager
    def immediate_tx(self) -> Iterator[sqlite3.Connection]:
        """Thread-serialized BEGIN IMMEDIATE transaction (nested calls on same thread share outer tx)."""
        if self.readonly:
            raise AutopilotError("Refusing write transaction on readonly AutopilotDB")
        with self._lock:
            if self._tx_depth > 0:
                self._tx_depth += 1
                try:
                    yield self._conn
                finally:
                    self._tx_depth -= 1
                return

            self._conn.execute("BEGIN IMMEDIATE")
            self._tx_depth = 1
            try:
                yield self._conn
                if self._conn.in_transaction:
                    self._conn.execute("COMMIT")
            except BaseException:
                if self._conn.in_transaction:
                    with contextlib.suppress(sqlite3.Error):
                        self._conn.execute("ROLLBACK")
                raise
            finally:
                self._tx_depth = 0

    def _next_counter_in_tx(self, name: str) -> int:
        assert self._tx_depth > 0 and self._conn.in_transaction, "_next_counter_in_tx requires active IMMEDIATE tx"
        self._conn.execute("UPDATE meta_counters SET val = val + 1 WHERE name = ?", (name,))
        row = self._conn.execute("SELECT val FROM meta_counters WHERE name = ?", (name,)).fetchone()
        assert row is not None
        return int(row["val"])

    def current_op_seq(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT val FROM meta_counters WHERE name = 'op_seq'").fetchone()
            return int(row["val"]) if row else 0

    def bump_dispatcher_epoch(self) -> int:
        with self.immediate_tx():
            return self._next_counter_in_tx("dispatcher_epoch")

    def get_dispatcher_epoch(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT val FROM meta_counters WHERE name = 'dispatcher_epoch'").fetchone()
            return int(row["val"]) if row else 0

    def upsert_project(self, cfg: WorkflowConfig) -> None:
        with self.immediate_tx():
            steps = POLICY_MANIFEST["chef_pipeline"]["staircase_concurrency_steps"]
            row = self._conn.execute(
                "SELECT max_in_progress, current_step_idx FROM projects WHERE project_id = ?",
                (cfg.project_id,),
            ).fetchone()
            tmode = "dedicated" if (cfg.token_file and cfg.token_file.strip()) else "ambient"
            if row is None:
                init_cap = min(cfg.max_in_progress, int(POLICY_MANIFEST["chef_pipeline"]["initial_max_in_progress"]))
                step_idx = steps.index(init_cap) if init_cap in steps else 0
                self._conn.execute(
                    "INSERT INTO projects(project_id, kind, enabled, max_in_progress, current_step_idx, clean_matured_runs, token_file, token_mode, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)",
                    (cfg.project_id, cfg.kind, int(cfg.enabled), init_cap, step_idx, (cfg.token_file or "").strip(), tmode, now_iso()),
                )
            else:
                # Preserve human staircase promotions when current_step_idx > 0 unless config explicitly caps higher/lower
                promoted_cap = int(row["max_in_progress"])
                eff_cap = promoted_cap if int(row["current_step_idx"]) > 0 else min(cfg.max_in_progress, promoted_cap)
                self._conn.execute(
                    "UPDATE projects SET kind = ?, enabled = ?, max_in_progress = ?, token_file = ?, token_mode = ?, updated_at = ? WHERE project_id = ?",
                    (cfg.kind, int(cfg.enabled), eff_cap, (cfg.token_file or "").strip(), tmode, now_iso(), cfg.project_id),
                )

    def _assert_pr_project_compatible_in_tx(self, pr_id: str, project_id: str) -> None:
        """Forbid binding `pr_id` to `project_id` if any existing unit, op, or claim on `pr_id` belongs to another project."""
        if not pr_id or not project_id:
            return
        other_pids: set[str] = set()
        for r in self._conn.execute(
            "SELECT DISTINCT project_id, unit_key FROM work_units WHERE pr_id = ?",
            (pr_id,),
        ).fetchall():
            if r["project_id"] and str(r["project_id"]) != project_id:
                other_pids.add(str(r["project_id"]))
            for cr in self._conn.execute(
                "SELECT DISTINCT project_id FROM run_claims WHERE unit_key = ? AND project_id != ''",
                (r["unit_key"],),
            ).fetchall():
                if cr["project_id"] and str(cr["project_id"]) != project_id:
                    other_pids.add(str(cr["project_id"]))
        for r in self._conn.execute(
            "SELECT DISTINCT project_id, claim_epoch FROM external_ops WHERE pr_id = ?",
            (pr_id,),
        ).fetchall():
            if r["project_id"] and str(r["project_id"]) != project_id:
                other_pids.add(str(r["project_id"]))
            if r["claim_epoch"] is not None:
                cr = self._conn.execute(
                    "SELECT project_id FROM run_claims WHERE claim_epoch = ?",
                    (int(r["claim_epoch"]),),
                ).fetchone()
                if cr and cr["project_id"] and str(cr["project_id"]) != project_id:
                    other_pids.add(str(cr["project_id"]))
        if other_pids:
            raise ScopeConflictError(
                f"Cannot bind PR {pr_id!r} to project {project_id!r}: already bound to project(s) {sorted(other_pids)}"
            )

    def ensure_work_unit(
        self,
        *,
        unit_key: str,
        project_id: str,
        repo: str = "",
        issue_number: int | None = None,
        pr_id: str | None = None,
        pr_number: int | None = None,
    ) -> dict[str, Any]:
        with self.immediate_tx():
            ts = now_iso()
            row = self._conn.execute("SELECT * FROM work_units WHERE unit_key = ?", (unit_key,)).fetchone()
            eff_pid = str(row["project_id"]) if (row is not None and row["project_id"]) else project_id
            if pr_id is not None:
                self._assert_pr_project_compatible_in_tx(str(pr_id), str(eff_pid))
            if row is None:
                self._conn.execute(
                    "INSERT INTO work_units(unit_key, project_id, repo, issue_number, status, pr_id, pr_number, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, 'queued', ?, ?, ?, ?)",
                    (unit_key, project_id, repo, issue_number, pr_id, pr_number, ts, ts),
                )
            else:
                if row["project_id"] and project_id and str(row["project_id"]) != str(project_id):
                    raise ScopeConflictError(
                        f"Unit {unit_key} already belongs to project {row['project_id']!r}, cannot rebind to {project_id!r}"
                    )
                if pr_id is not None and row["pr_id"] is not None and row["pr_id"] != pr_id:
                    raise ScopeConflictError(
                        f"Unit {unit_key} already bound to pr_id={row['pr_id']!r}, cannot rebind to {pr_id!r}"
                    )
                if pr_id is not None and row["pr_id"] is None:
                    self._conn.execute(
                        "UPDATE work_units SET pr_id = ?, pr_number = COALESCE(?, pr_number), updated_at = ? WHERE unit_key = ?",
                        (pr_id, pr_number, ts, unit_key),
                    )
            out = self._conn.execute("SELECT * FROM work_units WHERE unit_key = ?", (unit_key,)).fetchone()
            assert out is not None
            return dict(out)

    def ensure_lease_slots(self, project_id: str, slot_keys: list[str], flock_dir: Path) -> None:
        ensure_secure_dir(flock_dir, 0o700)
        with self.immediate_tx():
            ts = now_iso()
            for sk in slot_keys:
                safe_name = sk.replace("/", "__").replace(":", "_")
                f_path = str(flock_dir / f"{safe_name}.flock")
                self._conn.execute(
                    "INSERT OR IGNORE INTO leases(slot_key, project_id, state, flock_path, updated_at) "
                    "VALUES (?, ?, 'free', ?, ?)",
                    (sk, project_id, f_path, ts),
                )

    def resolve_unit_scope_and_pending(
        self,
        unit_key: str,
        pr_id: str | None = None,
        statuses: tuple[str, ...] = PENDING_OP_STATUSES,
        *,
        exclude_op_id: str | None = None,
        exclude_self_worker_prepared: bool = False,
        bind_pr_if_unset: bool = False,
    ) -> ScopeResolution:
        """Single unified scope expansion & pending-op query shared by all 5 write entrypoints."""
        with self._lock:
            if not self.readonly and self._tx_depth == 0:
                with self.immediate_tx():
                    return self.resolve_unit_scope_and_pending(
                        unit_key,
                        pr_id=pr_id,
                        statuses=statuses,
                        exclude_op_id=exclude_op_id,
                        exclude_self_worker_prepared=exclude_self_worker_prepared,
                        bind_pr_if_unset=bind_pr_if_unset,
                    )

            urow = self._conn.execute(
                "SELECT unit_key, project_id, pr_id FROM work_units WHERE unit_key = ?",
                (unit_key,),
            ).fetchone()
            if urow is None:
                raise AutopilotError(f"Unknown work_unit: {unit_key!r}")

            bound_pr = urow["pr_id"]
            hist_prs = {
                r["pr_id"]
                for r in self._conn.execute(
                    "SELECT DISTINCT pr_id FROM external_ops WHERE unit_key = ? AND pr_id IS NOT NULL",
                    (unit_key,),
                )
            }
            distinct_prs: set[str] = set()
            if bound_pr is not None:
                distinct_prs.add(str(bound_pr))
            distinct_prs.update(str(p) for p in hist_prs if p)
            if pr_id is not None:
                distinct_prs.add(str(pr_id))
            if len(distinct_prs) > 1:
                raise ScopeConflictError(
                    f"Conflicting non-null PR identities on {unit_key!r}: bound={bound_pr!r}, hist={sorted(hist_prs)}, arg={pr_id!r}"
                )

            eff_pr_id = next(iter(distinct_prs), None)
            if bind_pr_if_unset and not self.readonly and eff_pr_id is not None and bound_pr is None:
                self._assert_pr_project_compatible_in_tx(eff_pr_id, str(urow["project_id"] or ""))
                self._conn.execute(
                    "UPDATE work_units SET pr_id = ?, updated_at = ? WHERE unit_key = ?",
                    (eff_pr_id, now_iso(), unit_key),
                )

            scope_rows = self._conn.execute(
                """
                SELECT unit_key FROM work_units
                WHERE unit_key = ? OR (? IS NOT NULL AND pr_id = ?)
                UNION
                SELECT DISTINCT unit_key FROM external_ops
                WHERE ? IS NOT NULL AND pr_id = ?
                """,
                (unit_key, eff_pr_id, eff_pr_id, eff_pr_id, eff_pr_id),
            ).fetchall()
            scope_set = {str(r["unit_key"]) for r in scope_rows} | {unit_key}
            pid_str = str(urow["project_id"] or "")
            if pid_str and (unit_key == f"{pid_str}:delegated" or unit_key.startswith(f"{pid_str}:delegated:slot-")):
                del_rows = self._conn.execute(
                    "SELECT unit_key FROM work_units WHERE project_id = ? AND (unit_key = ? OR unit_key LIKE ?)",
                    (pid_str, f"{pid_str}:delegated", f"{pid_str}:delegated:slot-%"),
                ).fetchall()
                scope_set.update(str(r["unit_key"]) for r in del_rows)
            scope_units = tuple(sorted(scope_set))

            u_marks = ",".join("?" for _ in scope_units)
            any_veto_row = self._conn.execute(
                f"SELECT COALESCE(MAX(veto_pending), 0) AS v FROM work_units WHERE unit_key IN ({u_marks})",
                scope_units,
            ).fetchone()
            any_veto = int(any_veto_row["v"]) if any_veto_row else 0

            max_seq_row = self._conn.execute(
                f"""
                SELECT COALESCE(MAX(op_seq), 0) AS m FROM external_ops
                WHERE unit_key IN ({u_marks}) OR (? IS NOT NULL AND pr_id = ?)
                """,
                (*scope_units, eff_pr_id, eff_pr_id),
            ).fetchone()
            max_op_seq = int(max_seq_row["m"]) if max_seq_row else 0

            if not statuses:
                pending_cnt = 0
            else:
                s_marks = ",".join("?" for _ in statuses)
                cnt_row = self._conn.execute(
                    f"""
                    SELECT COUNT(*) AS c FROM external_ops
                    WHERE (? IS NULL OR op_id != ?)
                      AND NOT (? = 1 AND unit_key = ? AND owner_kind = 'worker' AND status = 'prepared_local')
                      AND (unit_key IN ({u_marks}) OR (? IS NOT NULL AND pr_id = ?))
                      AND status IN ({s_marks})
                    """,
                    (
                        exclude_op_id,
                        exclude_op_id,
                        1 if exclude_self_worker_prepared else 0,
                        unit_key,
                        *scope_units,
                        eff_pr_id,
                        eff_pr_id,
                        *statuses,
                    ),
                ).fetchone()
                pending_cnt = int(cnt_row["c"]) if cnt_row else 0

            return ScopeResolution(
                eff_pr_id=eff_pr_id,
                scope_units=scope_units,
                pending_cnt=pending_cnt,
                any_veto=any_veto,
                max_op_seq=max_op_seq,
            )

    def _inspect_scope_integrity_in_tx(
        self,
        unit_key: str,
        pr_id: str | None = None,
    ) -> tuple[bool, tuple[str, ...], str]:
        """Fixpoint connected-component check across work_units, external_ops, AND run_claims (catching >1 PR or >1 project_id)."""
        conn_units: set[str] = {unit_key}
        conn_prs: set[str] = {str(pr_id)} if pr_id else set()

        while True:
            prev_u = len(conn_units)
            prev_p = len(conn_prs)
            if conn_units:
                um = ",".join("?" for _ in conn_units)
                u_seq = tuple(sorted(conn_units))
                for r in self._conn.execute(
                    f"SELECT pr_id FROM work_units WHERE unit_key IN ({um}) AND pr_id IS NOT NULL",
                    u_seq,
                ).fetchall():
                    if r["pr_id"]:
                        conn_prs.add(str(r["pr_id"]))
                for r in self._conn.execute(
                    f"SELECT DISTINCT pr_id, conflicting_pr_id FROM external_ops WHERE unit_key IN ({um})",
                    u_seq,
                ).fetchall():
                    if r["pr_id"]:
                        conn_prs.add(str(r["pr_id"]))
                    if r["conflicting_pr_id"]:
                        conn_prs.add(str(r["conflicting_pr_id"]))
            if conn_prs:
                pm = ",".join("?" for _ in conn_prs)
                p_seq = tuple(sorted(conn_prs))
                for r in self._conn.execute(
                    f"SELECT unit_key FROM work_units WHERE pr_id IN ({pm})",
                    p_seq,
                ).fetchall():
                    if r["unit_key"]:
                        conn_units.add(str(r["unit_key"]))
                for r in self._conn.execute(
                    f"SELECT DISTINCT unit_key FROM external_ops WHERE pr_id IN ({pm}) OR conflicting_pr_id IN ({pm})",
                    (*p_seq, *p_seq),
                ).fetchall():
                    if r["unit_key"]:
                        conn_units.add(str(r["unit_key"]))
            if len(conn_units) == prev_u and len(conn_prs) == prev_p:
                break

        existing_units = tuple(
            r["unit_key"]
            for r in self._conn.execute(
                f"SELECT unit_key FROM work_units WHERE unit_key IN ({','.join('?' for _ in conn_units)}) ORDER BY unit_key",
                tuple(sorted(conn_units)),
            ).fetchall()
        )
        if existing_units:
            em = ",".join("?" for _ in existing_units)
            q_cnt = self._conn.execute(
                f"SELECT COUNT(*) AS c FROM work_units WHERE unit_key IN ({em}) AND scope_quarantined != 0",
                existing_units,
            ).fetchone()["c"]
            if int(q_cnt) > 0:
                return (
                    False,
                    existing_units,
                    f"Persisted scope_quarantined=1 across connected units {list(existing_units)}",
                )
        if len(conn_prs) > 1:
            return (
                False,
                existing_units,
                f"Conflicting PR identities {sorted(conn_prs)} across connected units {list(existing_units)}",
            )

        pids: set[str] = set()
        if conn_units:
            um = ",".join("?" for _ in conn_units)
            u_seq = tuple(sorted(conn_units))
            for r in self._conn.execute(
                f"SELECT DISTINCT project_id FROM work_units WHERE unit_key IN ({um}) AND project_id != ''",
                u_seq,
            ).fetchall():
                if r["project_id"]:
                    pids.add(str(r["project_id"]))
            for r in self._conn.execute(
                f"SELECT DISTINCT project_id FROM run_claims WHERE unit_key IN ({um}) AND project_id != ''",
                u_seq,
            ).fetchall():
                if r["project_id"]:
                    pids.add(str(r["project_id"]))
            for r in self._conn.execute(
                f"SELECT DISTINCT project_id, claim_epoch FROM external_ops WHERE unit_key IN ({um})",
                u_seq,
            ).fetchall():
                if r["project_id"]:
                    pids.add(str(r["project_id"]))
                if r["claim_epoch"] is not None:
                    cr = self._conn.execute(
                        "SELECT project_id FROM run_claims WHERE claim_epoch = ?",
                        (int(r["claim_epoch"]),),
                    ).fetchone()
                    if cr and cr["project_id"]:
                        pids.add(str(cr["project_id"]))
        if conn_prs:
            pm = ",".join("?" for _ in conn_prs)
            p_seq = tuple(sorted(conn_prs))
            for r in self._conn.execute(
                f"SELECT DISTINCT project_id FROM external_ops WHERE pr_id IN ({pm}) AND project_id != ''",
                p_seq,
            ).fetchall():
                if r["project_id"]:
                    pids.add(str(r["project_id"]))

        if len(pids) > 1:
            return (
                False,
                existing_units,
                f"Cross-project ownership conflict {sorted(pids)} across connected units {list(existing_units)}",
            )
        return True, existing_units, ""

    def inspect_scope_integrity(
        self,
        unit_key: str,
        pr_id: str | None = None,
    ) -> tuple[bool, tuple[str, ...], str]:
        with self._lock:
            if not self.readonly and self._tx_depth == 0:
                with self.immediate_tx():
                    return self._inspect_scope_integrity_in_tx(unit_key, pr_id=pr_id)
            return self._inspect_scope_integrity_in_tx(unit_key, pr_id=pr_id)

    def register_claim_credential_dir(
        self,
        claim_epoch: int,
        dir_dev: int,
        dir_ino: int,
        initial_name: str,
        *,
        entry_kind: str = "dir",
        owner_token: str = "",
    ) -> None:
        """Persist an active credential dir/file `(dev, ino, entry_kind, owner_token)` BEFORE writing tokens!"""
        with self.immediate_tx():
            self._conn.execute(
                """
                INSERT INTO claim_credential_dirs(claim_epoch, dir_dev, dir_ino, initial_name, entry_kind, owner_token, purged, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                ON CONFLICT(claim_epoch, dir_dev, dir_ino) DO UPDATE SET
                    entry_kind = excluded.entry_kind,
                    owner_token = CASE WHEN excluded.owner_token != '' THEN excluded.owner_token ELSE claim_credential_dirs.owner_token END,
                    purged = 0,
                    purged_at = NULL
                """,
                (int(claim_epoch), int(dir_dev), int(dir_ino), str(initial_name), str(entry_kind), str(owner_token), now_iso()),
            )

    def mark_claim_credential_dir_purged(self, claim_epoch: int, dir_dev: int, dir_ino: int) -> None:
        with self.immediate_tx():
            self._conn.execute(
                "UPDATE claim_credential_dirs SET purged = 1, purged_at = ? WHERE claim_epoch = ? AND dir_dev = ? AND dir_ino = ?",
                (now_iso(), int(claim_epoch), int(dir_dev), int(dir_ino)),
            )

    def list_unpurged_claim_credential_dirs(self, claim_epoch: int) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT claim_epoch, dir_dev, dir_ino, initial_name, entry_kind, owner_token FROM claim_credential_dirs WHERE claim_epoch = ? AND purged = 0",
            (int(claim_epoch),),
        ).fetchall()
        return [dict(r) for r in rows]

    def list_all_claim_credential_dirs(self, claim_epoch: int) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT claim_epoch, dir_dev, dir_ino, initial_name, entry_kind, owner_token, purged FROM claim_credential_dirs WHERE claim_epoch = ?",
            (int(claim_epoch),),
        ).fetchall()
        return [dict(r) for r in rows]

    def record_claim_run_dir_identity(self, claim_epoch: int, run_dir_dev: int, run_dir_ino: int) -> None:
        """Persist `run_dir` `(st_dev, st_ino)` BEFORE writing credentials; reject if already bound to a different inode."""
        with self.immediate_tx():
            row = self._conn.execute(
                "SELECT run_dir_dev, run_dir_ino FROM run_claims WHERE claim_epoch = ?",
                (claim_epoch,),
            ).fetchone()
            if row is None:
                raise AutopilotError(f"Unknown claim_epoch={claim_epoch}")
            if row["run_dir_dev"] is not None and row["run_dir_ino"] is not None:
                if int(row["run_dir_dev"]) != int(run_dir_dev) or int(row["run_dir_ino"]) != int(run_dir_ino):
                    raise AutopilotError(
                        f"run_dir identity drifted for claim_epoch={claim_epoch}: ({run_dir_dev}, {run_dir_ino}) != ({row['run_dir_dev']}, {row['run_dir_ino']})"
                    )
                self._conn.execute(
                    "UPDATE run_claims SET run_dir_state = 'bound' WHERE claim_epoch = ? AND run_dir_state != 'bound'",
                    (claim_epoch,),
                )
                return
            self._conn.execute(
                "UPDATE run_claims SET run_dir_dev = ?, run_dir_ino = ?, run_dir_state = 'bound' WHERE claim_epoch = ?",
                (int(run_dir_dev), int(run_dir_ino), claim_epoch),
            )

    # --- Entrypoint 1: claim_and_reserve ---
    def claim_and_reserve(
        self,
        *,
        unit_key: str,
        cfg: WorkflowConfig,
        slot_keys: list[str],
        worker_unit_name: str,
        expected_cgroup_dir: str,
        base_sha: str,
        authorized_head_ref: str,
        run_dir: str = "",
        run_dir_dev: int | None = None,
        run_dir_ino: int | None = None,
        worktree_path: str = "",
        managed_gitdir: str = "",
        frozen_cache_dir: str = "",
        frozen_cache_dev: int | None = None,
        frozen_cache_ino: int | None = None,
        bound_gh_login: str = "",
        ephemeral_token_file: str = "",
    ) -> int:
        if not slot_keys:
            raise AutopilotError("claim_and_reserve requires non-empty physical lease vector V")
        if cfg.kind == "issue" and authorized_head_ref == cfg.authorized_base_ref:
            raise AutopilotError("authorized_head_ref MUST NOT equal authorized_base_ref")
        if cfg.kind == "issue" and not cfg.write_scope:
            raise AutopilotError("frozen_write_scope MUST be non-empty for issue units")

        with self.immediate_tx():
            ok_int, _, int_reason = self._inspect_scope_integrity_in_tx(unit_key)
            if not ok_int:
                raise ScopeConflictError(int_reason)
            scope = self.resolve_unit_scope_and_pending(unit_key, statuses=PENDING_OP_STATUSES)
            if scope.any_veto != 0:
                raise AutopilotError(f"Cannot claim {unit_key}: veto_pending=1 in scope {scope.scope_units}")
            if scope.pending_cnt != 0:
                raise AutopilotError(
                    f"Cannot claim {unit_key}: {scope.pending_cnt} pending external_ops in scope {scope.scope_units}"
                )

            urow = self._conn.execute("SELECT * FROM work_units WHERE unit_key = ?", (unit_key,)).fetchone()
            if urow is None:
                raise AutopilotError(f"Unknown unit_key: {unit_key}")
            if urow["project_id"] and str(urow["project_id"]) != str(cfg.project_id):
                raise ScopeConflictError(
                    f"Unit {unit_key} belongs to project {urow['project_id']!r}, cannot claim under {cfg.project_id!r}"
                )
            if urow["terminal_state"] in ("done", "needs-human"):
                raise AutopilotError(f"Cannot claim terminal unit {unit_key} ({urow['terminal_state']})")
            if urow["status"] == "running" or (
                cfg.kind == "issue" and urow["status"] in ("published", "awaiting_dev_acceptance")
            ):
                raise AutopilotError(f"Cannot claim unit {unit_key} already in status={urow['status']!r}")
            if urow["waiting_until"] and str(urow["waiting_until"]) > now_iso():
                raise AutopilotError(f"Unit {unit_key} is waiting_quota/resource until {urow['waiting_until']}")

            prow = self._conn.execute(
                "SELECT max_in_progress, current_step_idx, enabled FROM projects WHERE project_id = ?",
                (cfg.project_id,),
            ).fetchone()
            if prow is not None and not int(prow["enabled"]):
                raise AutopilotError(f"Project {cfg.project_id} is disabled")
            if prow is not None:
                cap = int(prow["max_in_progress"]) if int(prow["current_step_idx"]) > 0 else min(cfg.max_in_progress, int(prow["max_in_progress"]))
            else:
                cap = cfg.max_in_progress
            if cfg.kind == "delegated" and cfg.extra.get("delegated_multi_slot") is not True:
                cap = 1
            active_claims = self._conn.execute(
                "SELECT COUNT(*) AS c FROM run_claims WHERE project_id = ? AND state IN ('active', 'reclaiming')",
                (cfg.project_id,),
            ).fetchone()["c"]
            if int(active_claims) >= cap:
                raise AutopilotError(f"WIP limit reached for {cfg.project_id}: {active_claims}/{cap}")
            if cfg.kind in HEAVY_UNIT_KINDS:
                g_cap = load_global_limits().max_global_in_progress
                g_active = count_global_heavy_claims(self._conn)
                if g_active >= g_cap:
                    raise AutopilotError(f"Global WIP limit reached across projects: {g_active}/{g_cap}")

            if cfg.max_per_day > 0:
                day_start_iso = now_utc().replace(hour=0, minute=0, second=0, microsecond=0).isoformat()
                today_claims = self._conn.execute(
                    "SELECT COUNT(*) AS c FROM run_claims WHERE project_id = ? AND created_at >= ?",
                    (cfg.project_id, day_start_iso),
                ).fetchone()["c"]
                if int(today_claims) >= cfg.max_per_day:
                    raise AutopilotError(f"Daily run cap reached for {cfg.project_id}: {today_claims}/{cfg.max_per_day}")

            ordered_slots = sorted(set(slot_keys))
            s_marks = ",".join("?" for _ in ordered_slots)
            lrows = self._conn.execute(
                f"SELECT slot_key, state FROM leases WHERE slot_key IN ({s_marks})",
                ordered_slots,
            ).fetchall()
            if len(lrows) != len(ordered_slots):
                raise AutopilotError(f"Missing lease slot definition among {ordered_slots}")
            busy = [r["slot_key"] for r in lrows if r["state"] != "free"]
            if busy:
                raise AutopilotError(f"Physical lease vector busy on slots: {busy}")

            if run_dir_dev is None and run_dir_ino is None and run_dir:
                import os as _os
                with contextlib.suppress(OSError, AutopilotError):
                    _rfd = open_dir_nofollow(Path(run_dir), create=False)
                    try:
                        _rst = _os.fstat(_rfd)
                        run_dir_dev = int(_rst.st_dev)
                        run_dir_ino = int(_rst.st_ino)
                    finally:
                        _os.close(_rfd)

            rd_state = "bound" if (run_dir_dev is not None and run_dir_ino is not None) else "uncreated"
            frozen_writer = str(cfg.writer_family or "codex").strip()
            allow_single_fam = bool(cfg.extra.get("allow_single_family_referee", False))
            frozen_refs = resolve_cross_family_referees(
                frozen_writer, cfg.referee_families, allow_single_family=allow_single_fam
            )
            claim_epoch = self._next_counter_in_tx("claim_epoch")
            ts = now_iso()
            self._conn.execute(
                """
                INSERT INTO run_claims(
                    claim_epoch, unit_key, project_id, repo, slot_vector_json, worker_unit_name,
                    expected_cgroup_dir, base_sha, authorized_base_ref, authorized_head_ref,
                    policy_version, effective_tier, frozen_write_scope_json, frozen_merge_paths_json,
                    frozen_approved_protected_paths_json, frozen_writer_family, frozen_referee_families_json,
                    merge_method, unit_kind, run_dir, run_dir_dev, run_dir_ino, run_dir_state, cred_ledger_tracked, worktree_path, managed_gitdir,
                    frozen_cache_dir, frozen_cache_dev, frozen_cache_ino, path_recorded,
                    bound_gh_login, ephemeral_token_file, state, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 2, ?, ?, ?, ?, ?, 1, ?, ?, 'active', ?)
                """,
                (
                    claim_epoch,
                    unit_key,
                    cfg.project_id,
                    str(urow["repo"] or ""),
                    json.dumps(ordered_slots),
                    worker_unit_name,
                    expected_cgroup_dir,
                    base_sha,
                    cfg.authorized_base_ref,
                    authorized_head_ref,
                    cfg.policy_version or "inline",
                    cfg.trust_tier,
                    json.dumps(list(cfg.write_scope)),
                    json.dumps(list(cfg.merge_paths)),
                    str(urow["approved_protected_paths_json"] or "[]"),
                    frozen_writer,
                    json.dumps(list(frozen_refs)),
                    cfg.merge_method,
                    cfg.kind,
                    run_dir,
                    run_dir_dev,
                    run_dir_ino,
                    rd_state,
                    worktree_path,
                    managed_gitdir,
                    frozen_cache_dir,
                    frozen_cache_dev,
                    frozen_cache_ino,
                    bound_gh_login,
                    ephemeral_token_file,
                    ts,
                ),
            )
            self._conn.execute(
                f"""
                UPDATE leases
                SET state = 'active', claim_epoch = ?, unit_key = ?, worker_unit_name = ?,
                    expected_cgroup_dir = ?, updated_at = ?
                WHERE slot_key IN ({s_marks}) AND state = 'free'
                """,
                (claim_epoch, unit_key, worker_unit_name, expected_cgroup_dir, ts, *ordered_slots),
            )
            self._conn.execute(
                # failure_class is reset on every claim: a class left by an earlier failure must never decide the retry policy of a
                # later, different one (e.g. a crash that never reached the diagnosis).
                "UPDATE work_units SET status = 'running', waiting_until = NULL, failure_class = NULL, updated_at = ? WHERE unit_key = ?",
                (ts, unit_key),
            )
            return claim_epoch

    def record_claim_outcome(self, claim_epoch: int, outcome: str) -> None:
        with self.immediate_tx():
            self._conn.execute(
                "UPDATE run_claims SET outcome = ? WHERE claim_epoch = ?",
                (outcome, claim_epoch),
            )

    def get_project_row(self, project_id: str) -> dict[str, Any] | None:
        with self._lock:
            r = self._conn.execute("SELECT * FROM projects WHERE project_id = ?", (project_id,)).fetchone()
            return dict(r) if r else None

    # --- Entrypoint 4: set_current_candidate ---
    def set_current_candidate(self, *, unit_key: str, candidate_sha: str, claim_epoch: int) -> None:
        if not candidate_sha or len(candidate_sha) < 7:
            raise AutopilotError(f"Invalid candidate_sha: {candidate_sha!r}")
        with self.immediate_tx():
            crow = self._conn.execute(
                "SELECT state, unit_key FROM run_claims WHERE claim_epoch = ?",
                (claim_epoch,),
            ).fetchone()
            if crow is None or crow["state"] != "active" or crow["unit_key"] != unit_key:
                raise AutopilotError(f"Inactive or mismatched claim_epoch={claim_epoch} for {unit_key}")

            scope = self.resolve_unit_scope_and_pending(
                unit_key,
                pr_id=None,
                statuses=PENDING_OP_STATUSES,
                exclude_self_worker_prepared=True,
            )
            if scope.any_veto != 0:
                raise AutopilotError(f"Cannot switch candidate on {unit_key}: veto_pending=1")
            if scope.pending_cnt != 0:
                raise AutopilotError(
                    f"Cannot switch candidate on {unit_key}: {scope.pending_cnt} blocking ops in scope {scope.scope_units}"
                )

            ts = now_iso()
            op_seq = self._next_counter_in_tx("op_seq")
            self._conn.execute(
                """
                UPDATE external_ops
                SET status = 'aborted_pre_send', op_seq = ?, updated_at = ?
                WHERE unit_key = ? AND owner_kind = 'worker' AND status = 'prepared_local'
                """,
                (op_seq, ts, unit_key),
            )
            self._conn.execute(
                "UPDATE work_units SET current_candidate_sha = ?, current_review_attempt_id = NULL, current_approved_attempt_id = NULL, updated_at = ? WHERE unit_key = ?",
                (candidate_sha, ts, unit_key),
            )

    def _check_t3_and_ready_prereqs_in_tx(
        self,
        *,
        unit_key: str,
        eff_pr_id: str | None,
        candidate_sha: str,
        effective_tier: str,
        frozen_merge_paths_json: str,
    ) -> None:
        if not eff_pr_id:
            raise AutopilotError("enqueue_pr/merge_pr requires bound eff_pr_id")
        ready_row = self._conn.execute(
            """
            SELECT op_id FROM external_ops
            WHERE unit_key = ? AND pr_id = ? AND candidate_sha = ?
              AND op_type = 'mark_pr_ready' AND status = 'succeeded_verified'
            LIMIT 1
            """,
            (unit_key, eff_pr_id, candidate_sha),
        ).fetchone()
        if ready_row is None:
            raise AutopilotError(
                f"enqueue_pr/merge_pr requires succeeded_verified mark_pr_ready for ({unit_key}, {eff_pr_id}, {candidate_sha})"
            )
        if effective_tier == "T3":
            merge_paths = json.loads(frozen_merge_paths_json or "[]")
            if not merge_paths:
                raise AutopilotError("T3 enqueue_pr/merge_pr requires non-empty frozen merge_paths")
            vrow = self._conn.execute(
                "SELECT touched_paths_json FROM verify_receipts WHERE unit_key = ? AND candidate_sha = ?",
                (unit_key, candidate_sha),
            ).fetchone()
            touched = json.loads(vrow["touched_paths_json"] or "[]") if vrow else []
            if not touched:
                raise AutopilotError("T3 enqueue_pr/merge_pr requires non-empty verified touched_paths")
            ok_m, viol_m = _cd.check_scope(list(touched), list(merge_paths), [])
            if not ok_m:
                raise AutopilotError(f"T3 merge_paths gate rejected files: {viol_m}")

    # --- Entrypoint 2: prepare_op (worker) ---
    def prepare_op(
        self,
        *,
        unit_key: str,
        op_type: str,
        claim_epoch: int,
        pr_id: str | None = None,
        candidate_sha: str | None = None,
        ref_id_hmac: str | None = None,
        payload: dict[str, Any] | None = None,
        op_id: str | None = None,
    ) -> str:
        if op_type not in ACTION_TYPES or op_type in SUPERVISOR_ADMIN_ACTIONS:
            raise AutopilotError(f"Invalid worker op_type: {op_type!r}")

        with self.immediate_tx():
            crow = self._conn.execute(
                "SELECT * FROM run_claims WHERE claim_epoch = ? AND unit_key = ? AND state = 'active'",
                (claim_epoch, unit_key),
            ).fetchone()
            if crow is None:
                raise AutopilotError(f"No active run_claim(claim_epoch={claim_epoch}) for {unit_key}")
            if not str(crow["bound_gh_login"] or "").strip() or not str(crow["ephemeral_token_file"] or "").strip():
                raise AutopilotError(
                    f"Legacy active claim_epoch={claim_epoch} missing bound_gh_login or ephemeral_token_file; refusing new worker write"
                )
            ok_int, _, int_reason = self._inspect_scope_integrity_in_tx(unit_key, pr_id=pr_id)
            if not ok_int:
                raise ScopeConflictError(int_reason)

            allowed_tier_actions = POLICY_MANIFEST["trust_tier_actions"][crow["effective_tier"]]
            if op_type not in allowed_tier_actions:
                raise AutopilotError(
                    f"Action {op_type!r} forbidden under frozen effective_tier={crow['effective_tier']!r}"
                )

            scope = self.resolve_unit_scope_and_pending(
                unit_key,
                pr_id=pr_id,
                statuses=PENDING_OP_STATUSES,
                bind_pr_if_unset=True,
            )
            if scope.any_veto != 0:
                raise AutopilotError(f"Cannot prepare {op_type}: veto_pending=1 in scope {scope.scope_units}")
            if scope.pending_cnt != 0:
                raise AutopilotError(
                    f"Cannot prepare {op_type}: {scope.pending_cnt} pending ops in scope {scope.scope_units}"
                )

            urow = self._conn.execute("SELECT * FROM work_units WHERE unit_key = ?", (unit_key,)).fetchone()
            assert urow is not None
            eff_cand = candidate_sha if candidate_sha is not None else urow["current_candidate_sha"]

            # Require authoritative bound PR on PR-targeting worker actions; NEVER accept unbound payload pullRequestId!
            pl = dict(payload or {})
            if op_type in ("mark_pr_ready", "enqueue_pr", "merge_pr") and scope.eff_pr_id is None:
                raise AutopilotError(f"{op_type} requires an authoritative bound pr_id on scope")
            if scope.eff_pr_id is None and pl.get("pullRequestId") is not None:
                raise AutopilotError("prepare_op rejected caller-supplied pullRequestId without bound pr_id")
            for pkey, auth_v in (
                ("pullRequestId", scope.eff_pr_id),
                ("subjectId", scope.eff_pr_id),
                ("labelableId", scope.eff_pr_id),
                ("baseRefName", crow["authorized_base_ref"]),
                ("headRefName", crow["authorized_head_ref"]),
                ("expectedHeadOid", eff_cand),
                ("expected_old_oid", urow["last_confirmed_head_oid"]),
            ):
                if auth_v is not None and pkey in pl and pl[pkey] is not None and str(pl[pkey]) != str(auth_v):
                    raise AutopilotError(
                        f"prepare_op rejected conflicting payload[{pkey!r}]={pl[pkey]!r} != {auth_v!r}"
                    )

            auth_attempt_id: str | None = None
            if op_type in CANDIDATE_BOUND_WORKER_ACTIONS:
                if not eff_cand or eff_cand != urow["current_candidate_sha"]:
                    raise AutopilotError(
                        f"{op_type} requires candidate_sha matching current_candidate_sha={urow['current_candidate_sha']!r}"
                    )
                auth_attempt_id = self._verify_publish_receipts_in_tx(unit_key, str(eff_cand), claim_epoch=claim_epoch, op_type=op_type)
                if op_type in ("enqueue_pr", "merge_pr"):
                    self._check_t3_and_ready_prereqs_in_tx(
                        unit_key=unit_key,
                        eff_pr_id=scope.eff_pr_id,
                        candidate_sha=str(eff_cand),
                        effective_tier=str(crow["effective_tier"]),
                        frozen_merge_paths_json=str(crow["frozen_merge_paths_json"]),
                    )

            new_id = op_id or f"op-{uuid.uuid4().hex[:16]}"
            seq = self._next_counter_in_tx("op_seq")
            ts = now_iso()
            self._conn.execute(
                """
                INSERT INTO external_ops(
                    op_id, op_seq, unit_key, project_id, pr_id, op_type, owner_kind, owner_epoch, claim_epoch,
                    candidate_sha, authorized_base_ref, authorized_head_ref, ref_id_hmac, payload_json,
                    status, send_consumed, authorized_attempt_id, prepared_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'worker', ?, ?, ?, ?, ?, ?, ?, 'prepared_local', 0, ?, ?, ?)
                """,
                (
                    new_id,
                    seq,
                    unit_key,
                    str(crow["project_id"] or ""),
                    scope.eff_pr_id,
                    op_type,
                    claim_epoch,
                    claim_epoch,
                    eff_cand,
                    crow["authorized_base_ref"],
                    crow["authorized_head_ref"],
                    ref_id_hmac,
                    json.dumps(pl, ensure_ascii=False),
                    auth_attempt_id,
                    ts,
                    ts,
                ),
            )
            return new_id

    # --- Entrypoint 3: promote_op_to_in_flight ---
    def promote_op_to_in_flight(
        self,
        op_id: str,
        *,
        caller_owner_kind: str,
        caller_epoch: int,
        dispatcher_lock_held: bool = False,
        all_scope_workers_terminated: bool = False,
    ) -> SendGrant:
        if caller_owner_kind not in ("worker", "supervisor_admin", "supervisor_merge"):
            raise AutopilotError(f"Invalid caller_owner_kind: {caller_owner_kind!r}")

        with self.immediate_tx():
            row = self._conn.execute("SELECT * FROM external_ops WHERE op_id = ?", (op_id,)).fetchone()
            if row is None:
                return SendGrant(False, op_id, "", caller_owner_kind, caller_epoch)
            if row["status"] != "prepared_local" or row["owner_kind"] != caller_owner_kind:
                return SendGrant(
                    False,
                    op_id,
                    str(row["op_type"]),
                    str(row["owner_kind"]),
                    int(row["owner_epoch"]),
                    unit_key=str(row["unit_key"]),
                    pr_id=row["pr_id"],
                )

            unit_key = str(row["unit_key"])
            op_type = str(row["op_type"])
            ok_int, _, _ = self._inspect_scope_integrity_in_tx(unit_key, pr_id=row["pr_id"])
            if not ok_int:
                return SendGrant(False, op_id, op_type, caller_owner_kind, caller_epoch, unit_key=unit_key, pr_id=row["pr_id"])
            scope = self.resolve_unit_scope_and_pending(
                unit_key,
                pr_id=row["pr_id"],
                statuses=PENDING_OP_STATUSES,
                exclude_op_id=op_id,
            )

            if caller_owner_kind == "worker":
                crow = self._conn.execute(
                    "SELECT state, effective_tier, frozen_merge_paths_json, bound_gh_login, ephemeral_token_file FROM run_claims WHERE claim_epoch = ? AND unit_key = ?",
                    (caller_epoch, unit_key),
                ).fetchone()
                urow = self._conn.execute(
                    "SELECT current_candidate_sha FROM work_units WHERE unit_key = ?",
                    (unit_key,),
                ).fetchone()
                if (
                    crow is None
                    or crow["state"] != "active"
                    or int(row["claim_epoch"] or -1) != caller_epoch
                    or not str(crow["bound_gh_login"] or "").strip()
                    or not str(crow["ephemeral_token_file"] or "").strip()
                    or scope.any_veto != 0
                    or scope.pending_cnt != 0
                ):
                    return SendGrant(False, op_id, op_type, caller_owner_kind, caller_epoch, unit_key=unit_key)
                if op_type in CANDIDATE_BOUND_WORKER_ACTIONS:
                    if not urow or urow["current_candidate_sha"] != row["candidate_sha"]:
                        return SendGrant(False, op_id, op_type, caller_owner_kind, caller_epoch, unit_key=unit_key)
                    try:
                        self._verify_publish_receipts_in_tx(
                            unit_key,
                            str(row["candidate_sha"]),
                            claim_epoch=caller_epoch,
                            expected_attempt_id=row["authorized_attempt_id"],
                            op_type=op_type,
                        )
                    except AutopilotError:
                        return SendGrant(False, op_id, op_type, caller_owner_kind, caller_epoch, unit_key=unit_key)
                    if op_type in ("enqueue_pr", "merge_pr"):
                        try:
                            self._check_t3_and_ready_prereqs_in_tx(
                                unit_key=unit_key,
                                eff_pr_id=scope.eff_pr_id,
                                candidate_sha=str(row["candidate_sha"]),
                                effective_tier=str(crow["effective_tier"]),
                                frozen_merge_paths_json=str(crow["frozen_merge_paths_json"]),
                            )
                        except AutopilotError:
                            return SendGrant(False, op_id, op_type, caller_owner_kind, caller_epoch, unit_key=unit_key)
            elif caller_owner_kind == "supervisor_merge":
                cur_disp = self.get_dispatcher_epoch()
                if (
                    not dispatcher_lock_held
                    or caller_epoch != cur_disp
                    or int(row["owner_epoch"]) != cur_disp
                    or op_type != "merge_pr"
                    or scope.any_veto != 0
                    or not all_scope_workers_terminated
                ):
                    return SendGrant(False, op_id, op_type, caller_owner_kind, caller_epoch, unit_key=unit_key)
                u_marks = ",".join("?" for _ in scope.scope_units)
                other_pend = self._conn.execute(
                    f"""
                    SELECT COUNT(*) AS c FROM external_ops
                    WHERE op_id != ?
                      AND (unit_key IN ({u_marks}) OR (? IS NOT NULL AND pr_id = ?))
                      AND status IN ('prepared_local', 'in_flight', 'unknown_paused')
                    """,
                    (op_id, *scope.scope_units, scope.eff_pr_id, scope.eff_pr_id),
                ).fetchone()["c"]
                unreleased_claims = self._conn.execute(
                    f"SELECT COUNT(*) AS c FROM run_claims WHERE unit_key IN ({u_marks}) AND state IN ('active', 'reclaiming')",
                    (*scope.scope_units,),
                ).fetchone()["c"]
                if int(other_pend) != 0 or int(unreleased_claims) != 0:
                    return SendGrant(False, op_id, op_type, caller_owner_kind, caller_epoch, unit_key=unit_key)
                try:
                    pl_m = json.loads(row["payload_json"] or "{}")
                    self._verify_supervisor_merge_receipts_in_tx(
                        unit_key=unit_key,
                        eff_pr_id=scope.eff_pr_id,
                        candidate_sha=str(row["candidate_sha"] or ""),
                        expected_attempt_id=row["authorized_attempt_id"],
                        live_cfg_tier=str(pl_m.get("live_cfg_tier") or "T1"),
                        live_merge_paths=tuple(pl_m.get("live_merge_paths") or ()),
                        live_base_ref=str(row["authorized_base_ref"] or ""),
                        live_merge_method=str(pl_m.get("mergeMethod") or "SQUASH"),
                        max_changed_files=pl_m.get("max_pr_changed_files"),
                        max_diff_lines=pl_m.get("max_pr_diff_lines"),
                    )
                except AutopilotError:
                    return SendGrant(False, op_id, op_type, caller_owner_kind, caller_epoch, unit_key=unit_key)
            else:
                cur_disp = self.get_dispatcher_epoch()
                if (
                    not dispatcher_lock_held
                    or caller_epoch != cur_disp
                    or int(row["owner_epoch"]) != cur_disp
                    or scope.any_veto != 1
                    or not all_scope_workers_terminated
                ):
                    return SendGrant(False, op_id, op_type, caller_owner_kind, caller_epoch, unit_key=unit_key)
                u_marks = ",".join("?" for _ in scope.scope_units)
                inflight_cnt = self._conn.execute(
                    f"""
                    SELECT COUNT(*) AS c FROM external_ops
                    WHERE op_id != ?
                      AND (unit_key IN ({u_marks}) OR (? IS NOT NULL AND pr_id = ?))
                      AND status = 'in_flight'
                    """,
                    (op_id, *scope.scope_units, scope.eff_pr_id, scope.eff_pr_id),
                ).fetchone()["c"]
                same_type_unknown = self._conn.execute(
                    f"""
                    SELECT COUNT(*) AS c FROM external_ops
                    WHERE op_id != ?
                      AND op_type = ?
                      AND (unit_key IN ({u_marks}) OR (? IS NOT NULL AND pr_id = ?))
                      AND status = 'unknown_paused'
                    """,
                    (op_id, op_type, *scope.scope_units, scope.eff_pr_id, scope.eff_pr_id),
                ).fetchone()["c"]
                if int(inflight_cnt) != 0 or int(same_type_unknown) != 0:
                    return SendGrant(False, op_id, op_type, caller_owner_kind, caller_epoch, unit_key=unit_key)

            seq = self._next_counter_in_tx("op_seq")
            ts = now_iso()
            gtok = uuid.uuid4().hex
            cur = self._conn.execute(
                """
                UPDATE external_ops
                SET status = 'in_flight', grant_token = ?, send_consumed = 0, op_seq = ?, updated_at = ?
                WHERE op_id = ? AND status = 'prepared_local' AND owner_kind = ? AND owner_epoch = ?
                """,
                (gtok, seq, ts, op_id, caller_owner_kind, caller_epoch),
            )
            granted = cur.rowcount == 1
            return SendGrant(
                granted=granted,
                op_id=op_id,
                op_type=op_type,
                owner_kind=caller_owner_kind,
                owner_epoch=caller_epoch,
                grant_token=gtok if granted else "",
                unit_key=unit_key,
                pr_id=scope.eff_pr_id or row["pr_id"],
                candidate_sha=row["candidate_sha"],
                authorized_base_ref=row["authorized_base_ref"],
                authorized_head_ref=row["authorized_head_ref"],
                ref_id_hmac=row["ref_id_hmac"],
                op_seq=seq if granted else int(row["op_seq"]),
            )

    def consume_send_grant(self, grant: SendGrant) -> bool:
        """Atomically re-verify scope integrity & consume one-shot SendGrant BEFORE pre-send checks or network transmission."""
        if not grant.granted or not grant.grant_token:
            return False
        conflict_reason: str | None = None
        consumed_ok = False
        with self.immediate_tx():
            row = self._conn.execute(
                "SELECT * FROM external_ops WHERE op_id = ? AND status = 'in_flight' AND send_consumed = 0 AND grant_token = ?",
                (grant.op_id, grant.grant_token),
            ).fetchone()
            if row is None:
                return False
            ok_int, conn_units, int_reason = self._inspect_scope_integrity_in_tx(
                str(row["unit_key"]), pr_id=row["pr_id"]
            )
            if not ok_int:
                # Commit the unsent settlement (`send_consumed=0`) & quarantine BEFORE raising ScopeConflictError outside `immediate_tx`!
                ts = now_iso()
                seq = self._next_counter_in_tx("op_seq")
                settled_st = "not_executed" if row["owner_kind"] in ("worker", "supervisor_merge") else "unknown_paused"
                self._conn.execute(
                    """
                    UPDATE external_ops
                    SET status = ?, unsent_proof = 'scope_integrity_conflict_pre_send',
                        error_detail = ?, grant_token = '', op_seq = ?, updated_at = ?
                    WHERE op_id = ? AND status = 'in_flight' AND send_consumed = 0
                    """,
                    (settled_st, int_reason, seq, ts, grant.op_id),
                )
                targets = conn_units or (str(row["unit_key"]),)
                um = ",".join("?" for _ in targets)
                self._conn.execute(
                    f"""
                    UPDATE work_units
                    SET veto_pending = 1,
                        veto_remote_sync_pending = 0,
                        scope_quarantined = 1,
                        status = 'paused',
                        terminal_state = 'needs-human',
                        pause_reason_kind = 'veto',
                        last_error = ?,
                        updated_at = ?
                    WHERE unit_key IN ({um})
                    """,
                    (f"quarantined_on_send_consume: {int_reason}", ts, *targets),
                )
                conflict_reason = int_reason
            else:
                if (
                    row["owner_kind"] == "worker"
                    and row["op_type"] in CANDIDATE_BOUND_WORKER_ACTIONS
                    and row["claim_epoch"] is not None
                    and row["candidate_sha"]
                ):
                    try:
                        self._verify_publish_receipts_in_tx(
                            str(row["unit_key"]),
                            str(row["candidate_sha"]),
                            claim_epoch=int(row["claim_epoch"]),
                            expected_attempt_id=row["authorized_attempt_id"],
                            op_type=str(row["op_type"]),
                        )
                    except AutopilotError as exc_rev:
                        # Settle unsendable op to `not_executed` with unsent_proof so it never wedges the unit as `in_flight`!
                        ts_inv = now_iso()
                        seq_inv = self._next_counter_in_tx("op_seq")
                        self._conn.execute(
                            """
                            UPDATE external_ops
                            SET status = 'not_executed',
                                unsent_proof = 'review_receipt_invalidated_pre_send',
                                error_detail = ?,
                                grant_token = '',
                                op_seq = ?,
                                updated_at = ?
                            WHERE op_id = ? AND status = 'in_flight' AND send_consumed = 0
                            """,
                            (str(exc_rev), seq_inv, ts_inv, grant.op_id),
                        )
                        return False
                seq = self._next_counter_in_tx("op_seq")
                cur = self._conn.execute(
                    """
                    UPDATE external_ops
                    SET send_consumed = 1, op_seq = ?, updated_at = ?
                    WHERE op_id = ? AND status = 'in_flight' AND send_consumed = 0 AND grant_token = ?
                    """,
                    (seq, now_iso(), grant.op_id, grant.grant_token),
                )
                consumed_ok = cur.rowcount == 1
        if conflict_reason is not None:
            raise ScopeConflictError(f"Aborted send grant consumption due to scope conflict: {conflict_reason}")
        return consumed_ok

    def register_admin_revoke(
        self,
        *,
        unit_key: str,
        dispatcher_epoch: int,
        pr_id: str | None = None,
        need_dequeue: bool = False,
        need_disable_automerge: bool = False,
        need_draft: bool = False,
        remote_sync_pending: bool = False,
        terminal_state: str | None = "needs-human",
        reason: str = "admin_revoke",
    ) -> list[str]:
        """Atomically set veto_pending=1 across scope, abort worker prepared_local, and register per-flag single-mutation ops."""
        with self.immediate_tx():
            scope = self.resolve_unit_scope_and_pending(
                unit_key,
                pr_id=pr_id,
                statuses=PENDING_OP_STATUSES,
                bind_pr_if_unset=True,
            )
            u_marks = ",".join("?" for _ in scope.scope_units)
            ts = now_iso()
            sync_val = 1 if remote_sync_pending else 0
            if terminal_state:
                self._conn.execute(
                    f"""
                    UPDATE work_units
                    SET veto_pending = 1,
                        veto_remote_sync_pending = CASE WHEN ? = 1 THEN 1 ELSE veto_remote_sync_pending END,
                        status = 'paused',
                        terminal_state = ?,
                        pause_reason_kind = COALESCE(pause_reason_kind, 'veto'),
                        last_error = ?,
                        updated_at = ?
                    WHERE unit_key IN ({u_marks})
                    """,
                    (sync_val, terminal_state, reason, ts, *scope.scope_units),
                )
            else:
                self._conn.execute(
                    f"""
                    UPDATE work_units
                    SET veto_pending = 1,
                        veto_remote_sync_pending = CASE WHEN ? = 1 THEN 1 ELSE veto_remote_sync_pending END,
                        status = 'paused',
                        pause_reason_kind = COALESCE(pause_reason_kind, 'veto'),
                        last_error = ?,
                        updated_at = ?
                    WHERE unit_key IN ({u_marks})
                    """,
                    (sync_val, reason, ts, *scope.scope_units),
                )

            seq_abort = self._next_counter_in_tx("op_seq")
            self._conn.execute(
                f"""
                UPDATE external_ops
                SET status = 'aborted_pre_send', op_seq = ?, updated_at = ?
                WHERE owner_kind IN ('worker', 'supervisor_merge')
                  AND status = 'prepared_local'
                  AND (unit_key IN ({u_marks}) OR (? IS NOT NULL AND pr_id = ?))
                """,
                (seq_abort, ts, *scope.scope_units, scope.eff_pr_id, scope.eff_pr_id),
            )

            requested_actions: list[str] = []
            if need_dequeue:
                requested_actions.append("dequeue_pr")
            if need_disable_automerge:
                requested_actions.append("disable_pr_automerge")
            if need_draft:
                requested_actions.append("convert_pr_to_draft")

            urow_adm = self._conn.execute("SELECT project_id FROM work_units WHERE unit_key = ?", (unit_key,)).fetchone()
            adm_pid = str(urow_adm["project_id"] or "") if urow_adm else ""
            created_ids: list[str] = []
            for act in requested_actions:
                if not scope.eff_pr_id:
                    raise AutopilotError(f"Admin action {act} requires non-null eff_pr_id")
                existing = self._conn.execute(
                    f"""
                    SELECT op_id FROM external_ops
                    WHERE op_type = ?
                      AND owner_kind = 'supervisor_admin'
                      AND status IN ('prepared_local', 'in_flight', 'unknown_paused')
                      AND (unit_key IN ({u_marks}) OR pr_id = ?)
                    """,
                    (act, *scope.scope_units, scope.eff_pr_id),
                ).fetchone()
                if existing is not None:
                    continue
                new_id = f"op-adm-{uuid.uuid4().hex[:14]}"
                seq = self._next_counter_in_tx("op_seq")
                self._conn.execute(
                    """
                    INSERT INTO external_ops(
                        op_id, op_seq, unit_key, project_id, pr_id, op_type, owner_kind, owner_epoch,
                        payload_json, status, send_consumed, prepared_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'supervisor_admin', ?, ?, 'prepared_local', 0, ?, ?)
                    """,
                    (new_id, seq, unit_key, adm_pid, scope.eff_pr_id, act, dispatcher_epoch, json.dumps({"reason": reason}), ts, ts),
                )
                created_ids.append(new_id)
            return created_ids

    def mark_veto_remote_synced(self, unit_key: str) -> None:
        with self.immediate_tx():
            scope = self.resolve_unit_scope_and_pending(unit_key)
            u_marks = ",".join("?" for _ in scope.scope_units)
            self._conn.execute(
                f"UPDATE work_units SET veto_remote_sync_pending = 0, updated_at = ? WHERE unit_key IN ({u_marks})",
                (now_iso(), *scope.scope_units),
            )

    def replace_admin_op_for_retry(
        self,
        *,
        old_op_id: str,
        new_dispatcher_epoch: int,
        dispatcher_lock_held: bool,
    ) -> str:
        """Retire an old-epoch prepared_local (or proven-unsent / unconsumed in_flight/unknown_paused) and create a new prepared_local."""
        if not dispatcher_lock_held:
            raise AutopilotError("replace_admin_op_for_retry requires holding dispatcher.lock")
        with self.immediate_tx():
            cur_disp = self.get_dispatcher_epoch()
            if new_dispatcher_epoch != cur_disp:
                raise AutopilotError(
                    f"new_dispatcher_epoch={new_dispatcher_epoch} != current_dispatcher_epoch={cur_disp}"
                )
            row = self._conn.execute("SELECT * FROM external_ops WHERE op_id = ?", (old_op_id,)).fetchone()
            if row is None or row["owner_kind"] != "supervisor_admin":
                raise AutopilotError(f"Admin op not found: {old_op_id!r}")
            ok_int, _, int_reason = self._inspect_scope_integrity_in_tx(str(row["unit_key"]), pr_id=row["pr_id"])
            if not ok_int:
                raise ScopeConflictError(int_reason)
            old_epoch = int(row["owner_epoch"])
            if new_dispatcher_epoch <= old_epoch:
                raise AutopilotError(
                    f"replace_admin_op_for_retry requires new_dispatcher_epoch ({new_dispatcher_epoch}) > row.owner_epoch ({old_epoch})"
                )
            old_status = str(row["status"])
            if old_status == "prepared_local":
                pass
            elif old_status in ("in_flight", "unknown_paused"):
                if not row["unsent_proof"] and int(row["send_consumed"]) != 0:
                    raise AutopilotError(
                        f"Cannot retry {old_op_id} ({old_status}) without persisted unsent_proof or send_consumed==0"
                    )
            else:
                raise AutopilotError(f"Cannot replace terminal admin op {old_op_id} in status={old_status!r}")

            new_id = f"op-adm-{uuid.uuid4().hex[:14]}"
            seq1 = self._next_counter_in_tx("op_seq")
            ts = now_iso()
            cur = self._conn.execute(
                """
                UPDATE external_ops
                SET status = 'superseded_by_retry', superseded_by_op_id = ?, op_seq = ?, updated_at = ?
                WHERE op_id = ? AND status = ? AND owner_epoch = ?
                """,
                (new_id, seq1, ts, old_op_id, old_status, old_epoch),
            )
            if cur.rowcount != 1:
                raise AutopilotError(f"Concurrent state change while retiring {old_op_id}")
            seq2 = self._next_counter_in_tx("op_seq")
            self._conn.execute(
                """
                INSERT INTO external_ops(
                    op_id, op_seq, unit_key, project_id, pr_id, op_type, owner_kind, owner_epoch,
                    payload_json, status, send_consumed, prepared_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'supervisor_admin', ?, ?, 'prepared_local', 0, ?, ?)
                """,
                (
                    new_id,
                    seq2,
                    row["unit_key"],
                    str(row["project_id"] or ""),
                    row["pr_id"],
                    row["op_type"],
                    new_dispatcher_epoch,
                    row["payload_json"],
                    ts,
                    ts,
                ),
            )
            return new_id

    # --- Entrypoint 5: clear_veto_and_resume ---
    def clear_veto_and_resume(
        self,
        unit_key: str,
        *,
        pr_snapshot: PrSnapshot | None = None,
    ) -> tuple[str, ...]:
        with self.immediate_tx():
            ok_int, _, int_reason = self._inspect_scope_integrity_in_tx(unit_key)
            if not ok_int:
                raise ScopeConflictError(f"Cannot clear veto while scope ownership/PR conflict remains: {int_reason}")
            scope = self.resolve_unit_scope_and_pending(unit_key, pr_id=None, statuses=PENDING_OP_STATUSES)
            if scope.any_veto != 1:
                raise AutopilotError(f"Cannot clear veto on {unit_key}: no active veto_pending in {scope.scope_units}")
            if scope.pending_cnt != 0:
                raise AutopilotError(
                    f"Cannot clear veto on {unit_key}: {scope.pending_cnt} pending ops remain in {scope.scope_units}"
                )
            u_marks = ",".join("?" for _ in scope.scope_units)
            sync_pend = self._conn.execute(
                f"SELECT COALESCE(MAX(veto_remote_sync_pending), 0) AS s FROM work_units WHERE unit_key IN ({u_marks})",
                scope.scope_units,
            ).fetchone()["s"]
            if int(sync_pend) != 0:
                raise AutopilotError(
                    f"Cannot clear veto on {unit_key}: initial remote PR revoke inspection still pending"
                )
            if scope.eff_pr_id is not None:
                if pr_snapshot is None:
                    raise AutopilotError(
                        f"clear_veto_and_resume on PR-bound unit {unit_key} ({scope.eff_pr_id}) requires live PrSnapshot"
                    )
                if pr_snapshot.pr_id != scope.eff_pr_id:
                    raise ScopeConflictError(
                        f"Snapshot pr_id={pr_snapshot.pr_id!r} != scope eff_pr_id={scope.eff_pr_id!r}"
                    )
                if pr_snapshot.snapshot_seq < scope.max_op_seq:
                    raise AutopilotError(
                        f"Stale unveto snapshot: snapshot_seq={pr_snapshot.snapshot_seq} < max_op_seq={scope.max_op_seq}"
                    )
                if (
                    pr_snapshot.state != "OPEN"
                    or pr_snapshot.is_draft is not True
                    or pr_snapshot.merge_queue_entry_id is not None
                    or pr_snapshot.auto_merge_enabled is not False
                ):
                    raise AutopilotError(
                        "Remote PR violated unveto quiescence invariant (require OPEN & isDraft=True & mergeQueueEntry=None & autoMerge=False)"
                    )

            ts = now_iso()
            self._conn.execute(
                f"""
                UPDATE work_units
                SET veto_pending = 0,
                    veto_remote_sync_pending = 0,
                    status = CASE
                        WHEN terminal_state = 'done' THEN status
                        WHEN COALESCE(pause_reason_kind, 'veto') <> 'veto' THEN 'paused'
                        ELSE 'queued'
                    END,
                    terminal_state = CASE
                        WHEN terminal_state = 'needs-human' AND COALESCE(pause_reason_kind, 'veto') = 'veto' THEN NULL
                        ELSE terminal_state
                    END,
                    pause_reason_kind = CASE
                        WHEN COALESCE(pause_reason_kind, 'veto') = 'veto' THEN NULL
                        ELSE pause_reason_kind
                    END,
                    updated_at = ?
                WHERE unit_key IN ({u_marks})
                """,
                (ts, *scope.scope_units),
            )
            return scope.scope_units

    def _resume_blockers_in_tx(self, unit_key: str, urow: Any, expected_pause_at: str | None) -> None:
        """Raise unless a non-veto needs-human pause may be safely re-queued (same guards as clear-veto / approve-paths)."""
        if not (
            urow["status"] == "paused"
            and urow["terminal_state"] == "needs-human"
            and urow["pause_reason_kind"] in ("non_veto_escalation", "context_unreachable", "auto_exhausted")
        ):
            raise AutopilotError(
                f"{unit_key} is not a non-veto needs-human pause (status={urow['status']!r}, "
                f"terminal_state={urow['terminal_state']!r}, pause_reason_kind={urow['pause_reason_kind']!r})"
            )
        if urow["veto_pending"] or urow["veto_remote_sync_pending"] or urow["scope_quarantined"]:
            raise AutopilotError(f"{unit_key} has a pending veto or quarantined scope; use clear-veto instead")
        ok_int, _, int_reason = self._inspect_scope_integrity_in_tx(unit_key)
        if not ok_int:
            raise ScopeConflictError(int_reason)
        scope = self.resolve_unit_scope_and_pending(unit_key, pr_id=None, statuses=PENDING_OP_STATUSES)
        if scope.any_veto != 0:
            raise AutopilotError(f"Cannot resume {unit_key}: veto_pending=1 in scope {scope.scope_units}")
        if scope.pending_cnt != 0:
            raise AutopilotError(
                f"Cannot resume {unit_key}: {scope.pending_cnt} pending external_ops in scope {scope.scope_units}"
            )
        u_marks = ",".join("?" for _ in scope.scope_units)
        busy = self._conn.execute(
            f"SELECT unit_key, claim_epoch, state FROM run_claims WHERE unit_key IN ({u_marks}) AND state IN ('active', 'reclaiming') LIMIT 1",
            scope.scope_units,
        ).fetchone()
        if busy:
            raise AutopilotError(f"Cannot resume {unit_key} while {busy['unit_key']} claim_epoch={busy['claim_epoch']} is {busy['state']}")
        # A protected-path pause must always have an exit. Paths the owner CAN approve (schema/migrations) leave through approve-paths
        # only. Paths nobody can approve (CI workflows, harness files) are not a decision at all: the unit may be resumed and the agent
        # proceeds without editing them. An old pause that recorded no path list stays closed (we cannot tell which kind it was).
        blocked_raw = str(urow["blocked_protected_paths_json"] or "[]").strip()
        try:
            blocked = [str(x) for x in json.loads(blocked_raw or "[]")] if blocked_raw else []
        except ValueError:
            blocked = ["<unparseable>"]
        approvable_patterns = list(POLICY_MANIFEST.get("approvable_hard_stop_anchored", ()))
        owner_approvable = [
            p for p in blocked
            if p == "<unparseable>" or not approvable_patterns or _cd.check_scope([p], approvable_patterns, [])[0]
        ]
        if owner_approvable or (not blocked and str(urow["last_error"] or "").startswith("Change needs protected paths")):
            raise AutopilotError(f"{unit_key} is parked on protected paths awaiting approval; use approve-paths instead")
        if expected_pause_at is not None and str(urow["paused_at"] or urow["updated_at"] or "") != str(expected_pause_at):
            raise AutopilotError(f"{unit_key} pause changed since it was inspected (stale resume signal ignored)")

    def check_resumable(self, unit_key: str, *, expected_pause_at: str | None = None) -> None:
        """Read-only pre-flight for `resume`: raises exactly what the commit would raise, without changing anything."""
        with self._lock:
            urow = self._conn.execute("SELECT * FROM work_units WHERE unit_key = ?", (unit_key,)).fetchone()
            if not urow:
                raise AutopilotError(f"Unknown unit_key: {unit_key}")
            self._resume_blockers_in_tx(unit_key, urow, expected_pause_at)

    def resume_non_veto_unit(self, unit_key: str, *, expected_pause_at: str | None = None) -> dict[str, Any]:
        """Operator/auto resume of a human-resolvable `needs-human` pause (never a veto, never a protected-path block)."""
        with self.immediate_tx():
            urow = self._conn.execute("SELECT * FROM work_units WHERE unit_key = ?", (unit_key,)).fetchone()
            if not urow:
                raise AutopilotError(f"Unknown unit_key: {unit_key}")
            self._resume_blockers_in_tx(unit_key, urow, expected_pause_at)
            self._reset_review_budget_in_tx(unit_key, "operator resume")
            # A unit whose PR already merged was parked by a failed post-merge Dev acceptance: it must go back to
            # `awaiting_dev_acceptance`, never to `queued` (that would make autopilot implement the issue a second time).
            merged = bool(urow["merged_at"])
            self._conn.execute(
                """
                UPDATE work_units
                SET status = ?,
                    terminal_state = ?,
                    pause_reason_kind = NULL,
                    waiting_until = NULL,
                    failure_streak = 0,
                    review_rounds_used = 0,
                    auto_recovery_cycles = 0,
                    intake_retries = 0,
                    environment_waits = 0,
                    pr_followup_cycles = 0,
                    current_review_attempt_id = NULL,
                    current_approved_attempt_id = NULL,
                    blocked_protected_paths_json = '[]',
                    last_error = NULL,
                    updated_at = ?
                WHERE unit_key = ?
                """,
                ("awaiting_dev_acceptance" if merged else "queued", "" if merged else None, now_iso(), unit_key),
            )
            return {
                "unit_key": unit_key,
                "resumed": True,
                "resumed_to": "awaiting_dev_acceptance" if merged else "queued",
                "previous_error": str(urow["last_error"] or "")[:300],
            }

    def approve_unit_protected_paths(
        self,
        unit_key: str,
        patterns: list[str] | tuple[str, ...],
    ) -> dict[str, Any]:
        """Grant operator-approved schema/migration path globs to one unit and resume only matching protected-path pauses."""
        import ast
        from .git_gate import is_path_covered_by_approved_protected, validate_approvable_protected_glob

        if not patterns:
            raise AutopilotError("approve-paths requires at least one --allow glob")
        validated = [validate_approvable_protected_glob(p) for p in patterns]
        with self.immediate_tx():
            ok_int, _, int_reason = self._inspect_scope_integrity_in_tx(unit_key)
            if not ok_int:
                raise ScopeConflictError(int_reason)
            scope = self.resolve_unit_scope_and_pending(unit_key, pr_id=None, statuses=PENDING_OP_STATUSES)
            if scope.any_veto != 0:
                raise AutopilotError(f"Cannot approve-paths on {unit_key}: veto_pending=1 in scope {scope.scope_units}")
            if scope.pending_cnt != 0:
                raise AutopilotError(
                    f"Cannot approve-paths on {unit_key}: {scope.pending_cnt} pending external_ops in scope {scope.scope_units}"
                )
            urow = self._conn.execute(
                "SELECT * FROM work_units WHERE unit_key = ?",
                (unit_key,),
            ).fetchone()
            if not urow:
                raise AutopilotError(f"Unknown unit_key: {unit_key}")
            if int(urow["scope_quarantined"]) != 0:
                raise ScopeConflictError(f"Cannot approve-paths on quarantined unit {unit_key}")
            if urow["terminal_state"] == "done":
                raise AutopilotError(f"Cannot approve-paths on completed unit {unit_key}")
            u_marks = ",".join("?" for _ in scope.scope_units)
            busy_claim = self._conn.execute(
                f"SELECT unit_key, claim_epoch, state FROM run_claims WHERE unit_key IN ({u_marks}) AND state IN ('active', 'reclaiming') LIMIT 1",
                scope.scope_units,
            ).fetchone()
            if busy_claim:
                raise AutopilotError(
                    f"Cannot approve-paths on {unit_key} while {busy_claim['unit_key']} claim_epoch={busy_claim['claim_epoch']} is {busy_claim['state']}"
                )

            existing = json.loads(str(urow["approved_protected_paths_json"] or "[]"))
            merged: list[str] = []
            for p in [*existing, *validated]:
                if p not in merged:
                    merged.append(p)

            raw_blocked = urow["blocked_protected_paths_json"]
            blocked_paths: list[str] = []
            if raw_blocked is not None:
                blocked_paths = [str(x) for x in json.loads(str(raw_blocked or "[]")) if str(x)]
            else:
                # Backward-compatible parse ONLY for pre-upgrade rows (blocked_protected_paths_json IS NULL).
                # Legacy errors truncated at 5 entries (`[:5]`), so fail closed if len(parsed) >= 5.
                prefix = "Change needs protected paths (human approval): "
                err_txt = str(urow["last_error"] or "")
                if err_txt.startswith(prefix):
                    with contextlib.suppress(SyntaxError, ValueError):
                        parsed = ast.literal_eval(err_txt[len(prefix):].strip())
                        if isinstance(parsed, list) and 0 < len(parsed) < 5:
                            suffix = " (matches global_hard_stop_anchored)"
                            for item in parsed:
                                s = str(item)
                                if s.endswith(suffix):
                                    blocked_paths.append(s[: -len(suffix)])
                                else:
                                    blocked_paths = []
                                    break

            resumed = (
                urow["status"] == "paused"
                and urow["terminal_state"] == "needs-human"
                and urow["pause_reason_kind"] == "non_veto_escalation"
                and bool(blocked_paths)
                and all(is_path_covered_by_approved_protected(bp, merged) for bp in blocked_paths)
            )
            ts = now_iso()
            if resumed:
                self._reset_review_budget_in_tx(unit_key, "operator approved protected paths")
                self._conn.execute(
                    """
                    UPDATE work_units
                    SET approved_protected_paths_json = ?,
                        blocked_protected_paths_json = '[]',
                        status = 'queued',
                        terminal_state = NULL,
                        pause_reason_kind = NULL,
                        waiting_until = NULL,
                        failure_streak = 0,
                        review_rounds_used = 0,
                        current_review_attempt_id = NULL,
                        current_approved_attempt_id = NULL,
                        last_error = NULL,
                        updated_at = ?
                    WHERE unit_key = ?
                    """,
                    (json.dumps(merged), ts, unit_key),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE work_units
                    SET approved_protected_paths_json = ?,
                        updated_at = ?
                    WHERE unit_key = ?
                    """,
                    (json.dumps(merged), ts, unit_key),
                )
            return {
                "unit_key": unit_key,
                "approved_protected_paths": merged,
                "resumed": resumed,
            }

    def operator_resolve_op(
        self,
        op_id: str,
        *,
        new_status: str,
        sender_confirmed_terminated: bool,
        receipt_id: str | None = None,
        unsent_proof: str | None = None,
    ) -> dict[str, Any]:
        """Operator resolution requiring confirmed sender termination + evidence-backed terminal status."""
        if not sender_confirmed_terminated:
            raise AutopilotError(f"Refusing resolve-op on {op_id}: original sender is not confirmed terminated")
        if new_status not in OPERATOR_RESOLVABLE_TERMINAL_STATUSES:
            raise AutopilotError(
                f"resolve-op only permits terminal statuses {sorted(OPERATOR_RESOLVABLE_TERMINAL_STATUSES)}, got {new_status!r}"
            )
        if new_status in ("succeeded_verified", "merged_before_revoke", "diverged_needs_human") and not receipt_id:
            raise AutopilotError(f"resolve-op to {new_status} requires --receipt-id")
        if new_status == "not_executed" and not unsent_proof:
            raise AutopilotError("resolve-op to not_executed requires --unsent-proof")
        return self.complete_op_status(
            op_id,
            expected_current_statuses=("unknown_paused", "in_flight"),
            new_status=new_status,
            remote_receipt_id=receipt_id,
            unsent_proof=unsent_proof,
            error_detail="operator_resolved",
        )

    def _quarantine_pr_receipt_conflict_in_tx(
        self,
        *,
        op_id: str,
        unit_key: str,
        conflicting_pr_id: str,
        remote_receipt_id: str | None,
        reason: str,
    ) -> dict[str, Any]:
        """Persist conflict receipt on `op_id` WITHOUT creating a cross-project PR binding, and quarantine both sides!"""
        ts = now_iso()
        seq = self._next_counter_in_tx("op_seq")
        detail = f"conflicting_pr_id={conflicting_pr_id}: {reason}"
        self._conn.execute(
            """
            UPDATE external_ops
            SET status = 'diverged_needs_human',
                remote_receipt_id = COALESCE(?, remote_receipt_id),
                conflicting_pr_id = ?,
                error_detail = ?,
                op_seq = ?,
                updated_at = ?
            WHERE op_id = ?
            """,
            (remote_receipt_id or f"conflict:{conflicting_pr_id}", conflicting_pr_id, detail, seq, ts, op_id),
        )
        quarantined = {unit_key}
        for r in self._conn.execute("SELECT unit_key FROM work_units WHERE pr_id = ?", (conflicting_pr_id,)).fetchall():
            quarantined.add(str(r["unit_key"]))
        for r in self._conn.execute("SELECT DISTINCT unit_key FROM external_ops WHERE pr_id = ? OR conflicting_pr_id = ?", (conflicting_pr_id, conflicting_pr_id)).fetchall():
            quarantined.add(str(r["unit_key"]))
        um = ",".join("?" for _ in quarantined)
        self._conn.execute(
            f"""
            UPDATE work_units
            SET veto_pending = 1,
                veto_remote_sync_pending = 0,
                scope_quarantined = 1,
                status = 'paused',
                terminal_state = 'needs-human',
                pause_reason_kind = 'veto',
                last_error = ?,
                updated_at = ?
            WHERE unit_key IN ({um})
            """,
            (detail, ts, *sorted(quarantined)),
        )
        out = self._conn.execute("SELECT * FROM external_ops WHERE op_id = ?", (op_id,)).fetchone()
        assert out is not None
        res = dict(out)
        res["_updated"] = True
        res["_scope_quarantined"] = True
        return res

    def record_op_receipt(
        self,
        op_id: str,
        *,
        remote_receipt_id: str | None = None,
        unsent_proof: str | None = None,
        pr_id: str | None = None,
        pr_number: int | None = None,
        confirmed_head_oid: str | None = None,
        error_detail: str | None = None,
    ) -> dict[str, Any]:
        with self.immediate_tx():
            row = self._conn.execute("SELECT * FROM external_ops WHERE op_id = ?", (op_id,)).fetchone()
            if row is None:
                raise AutopilotError(f"Unknown op_id: {op_id}")
            if pr_id is not None:
                try:
                    self.resolve_unit_scope_and_pending(str(row["unit_key"]), pr_id=pr_id, bind_pr_if_unset=True)
                except ScopeConflictError as exc:
                    return self._quarantine_pr_receipt_conflict_in_tx(
                        op_id=op_id,
                        unit_key=str(row["unit_key"]),
                        conflicting_pr_id=pr_id,
                        remote_receipt_id=remote_receipt_id,
                        reason=str(exc),
                    )
                if pr_number is not None:
                    self._conn.execute(
                        "UPDATE work_units SET pr_number = COALESCE(?, pr_number) WHERE unit_key = ?",
                        (pr_number, row["unit_key"]),
                    )
            if confirmed_head_oid:
                self._conn.execute(
                    "UPDATE work_units SET last_confirmed_head_oid = ?, updated_at = ? WHERE unit_key = ?",
                    (confirmed_head_oid, now_iso(), row["unit_key"]),
                )
            seq = self._next_counter_in_tx("op_seq")
            ts = now_iso()
            self._conn.execute(
                """
                UPDATE external_ops
                SET remote_receipt_id = COALESCE(?, remote_receipt_id),
                    unsent_proof = COALESCE(?, unsent_proof),
                    pr_id = COALESCE(?, pr_id),
                    error_detail = COALESCE(?, error_detail),
                    op_seq = ?,
                    updated_at = ?
                WHERE op_id = ?
                """,
                (remote_receipt_id, unsent_proof, pr_id, error_detail, seq, ts, op_id),
            )
            out = self._conn.execute("SELECT * FROM external_ops WHERE op_id = ?", (op_id,)).fetchone()
            assert out is not None
            return dict(out)

    def complete_op_status(
        self,
        op_id: str,
        *,
        expected_current_statuses: tuple[str, ...],
        new_status: str,
        remote_receipt_id: str | None = None,
        unsent_proof: str | None = None,
        error_detail: str | None = None,
        pr_id: str | None = None,
        confirmed_head_oid: str | None = None,
    ) -> dict[str, Any]:
        if new_status not in EXTERNAL_OP_STATUSES:
            raise AutopilotError(f"Invalid external_op status: {new_status!r}")
        with self.immediate_tx():
            row = self._conn.execute("SELECT * FROM external_ops WHERE op_id = ?", (op_id,)).fetchone()
            if row is None:
                raise AutopilotError(f"Unknown op_id: {op_id}")
            if pr_id is not None:
                try:
                    self.resolve_unit_scope_and_pending(str(row["unit_key"]), pr_id=pr_id, bind_pr_if_unset=True)
                except ScopeConflictError as exc:
                    return self._quarantine_pr_receipt_conflict_in_tx(
                        op_id=op_id,
                        unit_key=str(row["unit_key"]),
                        conflicting_pr_id=pr_id,
                        remote_receipt_id=remote_receipt_id,
                        reason=str(exc),
                    )
            if confirmed_head_oid and new_status == "succeeded_verified":
                self._conn.execute(
                    "UPDATE work_units SET last_confirmed_head_oid = ?, updated_at = ? WHERE unit_key = ?",
                    (confirmed_head_oid, now_iso(), row["unit_key"]),
                )
            s_marks = ",".join("?" for _ in expected_current_statuses)
            seq = self._next_counter_in_tx("op_seq")
            ts = now_iso()
            cur = self._conn.execute(
                f"""
                UPDATE external_ops
                SET status = ?,
                    remote_receipt_id = COALESCE(?, remote_receipt_id),
                    unsent_proof = COALESCE(?, unsent_proof),
                    pr_id = COALESCE(?, pr_id),
                    error_detail = COALESCE(?, error_detail),
                    op_seq = ?,
                    updated_at = ?
                WHERE op_id = ? AND status IN ({s_marks})
                """,
                (new_status, remote_receipt_id, unsent_proof, pr_id, error_detail, seq, ts, op_id, *expected_current_statuses),
            )
            latest = self._conn.execute("SELECT * FROM external_ops WHERE op_id = ?", (op_id,)).fetchone()
            assert latest is not None
            res = dict(latest)
            res["_updated"] = cur.rowcount == 1
            return res

    def mark_unit_needs_human(
        self,
        unit_key: str,
        reason: str,
        *,
        non_veto: bool = True,
        blocked_protected_paths: list[str] | tuple[str, ...] = (),
        kind: str | None = None,
    ) -> None:
        with self.immediate_tx():
            kind = kind or ("non_veto_escalation" if non_veto else "veto")
            prev = self._conn.execute(
                "SELECT status, terminal_state, pause_reason_kind, last_error FROM work_units WHERE unit_key = ?", (unit_key,)
            ).fetchone()
            already_parked = (
                prev is not None
                and prev["status"] == "paused"
                and prev["terminal_state"] == "needs-human"
                and prev["pause_reason_kind"] == kind
                and prev["last_error"] == reason
            )
            self._conn.execute(
                """
                UPDATE work_units
                SET status = 'paused',
                    terminal_state = 'needs-human',
                    pause_reason_kind = ?,
                    last_error = ?,
                    blocked_protected_paths_json = ?,
                    paused_at = ?,
                    updated_at = ?
                WHERE unit_key = ?
                """,
                (kind, reason, json.dumps(list(blocked_protected_paths)), now_iso(), now_iso(), unit_key),
            )
            # Every time the owner is asked is counted: the digest shows how often and why, so autonomy is judged on data.
            # Re-parking a unit with the same reason (a supervisor retry loop) is the SAME ask, not a new one.
            if not already_parked:
                self._conn.execute(
                    "INSERT INTO autopilot_events(ts, kind, unit_key, detail) VALUES (?, 'needs_human', ?, ?)",
                    (now_iso(), unit_key, f"{kind}|{reason}"[:400]),
                )

    def set_unit_risk_classes(self, unit_key: str, classes: dict[str, list[str]]) -> None:
        """Record the high-risk classes of the candidate; a non-empty record forbids auto-merge of the unit's PR."""
        with self.immediate_tx():
            self._conn.execute(
                "UPDATE work_units SET risk_classes_json = ?, updated_at = ? WHERE unit_key = ?",
                (json.dumps(classes or {}, ensure_ascii=False), now_iso(), unit_key),  # "{}" = scanned clean; NULL = never scanned
            )

    def record_event(self, kind: str, unit_key: str | None = None, detail: str = "") -> None:
        """Append an immutable operational event (counted by the autonomy brake and the digest; unlike `last_error` it survives resume)."""
        with self.immediate_tx():
            self._conn.execute(
                "INSERT INTO autopilot_events(ts, kind, unit_key, detail) VALUES (?, ?, ?, ?)",
                (now_iso(), kind, unit_key, str(detail or "")[:400]),
            )

    def lifetime_review_attempts(self, unit_key: str) -> int:
        """Settled reviews (approved or revise) this unit has had since a human last reset its budget.

        `review_rounds_used` is a per-cycle counter: recovery cycles, PR follow-ups and refunds reset or lower it, which let one
        issue be reviewed 13 times under a "max 3 rounds" cap. This count only moves forward; `REVIEW_BUDGET_RESET_EVENT` (written
        when an operator resumes the unit or approves its protected paths) is the only thing that starts it again."""
        with self._lock:
            row = self._conn.execute(
                "SELECT MAX(ts) AS ts FROM autopilot_events WHERE kind = ? AND unit_key = ?", (REVIEW_BUDGET_RESET_EVENT, unit_key)
            ).fetchone()
            since = str(row["ts"] or "") if row else ""
            # A zero-token clean-rebase approval is recorded as an attempt but no referee ran: it is not a review.
            cnt = self._conn.execute(
                """
                SELECT COUNT(*) AS n FROM review_attempts ra
                WHERE ra.unit_key = ? AND ra.state IN ('approved', 'revise') AND ra.created_at > ?
                  AND NOT EXISTS (SELECT 1 FROM review_receipts r WHERE r.attempt_id = ra.attempt_id AND r.raw_path = ?)
                """,
                (unit_key, since, ZERO_TOKEN_REBASE_RAW_PATH),
            ).fetchone()
        return int(cnt["n"] or 0)

    def _reset_review_budget_in_tx(self, unit_key: str, why: str) -> None:
        self._conn.execute(
            "INSERT INTO autopilot_events(ts, kind, unit_key, detail) VALUES (?, ?, ?, ?)",
            (now_iso(), REVIEW_BUDGET_RESET_EVENT, unit_key, str(why)[:400]),
        )

    def auto_recover_or_exhaust(
        self,
        unit_key: str,
        reason: str,
        *,
        max_cycles: int,
        backoff_sec_for_cycle: Any,
    ) -> dict[str, Any]:
        """The agent's own decision when a unit cannot converge: another fresh cycle, or stop with a report - never ask a human.

        A cycle resets review/retry counters and re-queues after a growing back-off (>= 30 min, which also outlasts the asynchronous
        clean-up of the claim that is ending). It never touches a unit that was vetoed/quarantined/closed in the meantime. When the
        cycle budget is spent the unit is stopped as `auto_exhausted` (resumable with `agent-autopilot resume`).
        """
        with self.immediate_tx():
            urow = self._conn.execute(
                "SELECT auto_recovery_cycles, veto_pending, veto_remote_sync_pending, scope_quarantined, terminal_state "
                "FROM work_units WHERE unit_key = ?", (unit_key,)
            ).fetchone()
            if not urow:
                raise AutopilotError(f"Unknown unit_key: {unit_key}")
            if urow["veto_pending"] or urow["veto_remote_sync_pending"] or urow["scope_quarantined"] or urow["terminal_state"] == "done":
                return {"action": "skipped", "reason": "unit was vetoed, quarantined or closed meanwhile"}
            cycles = int(urow["auto_recovery_cycles"] or 0)
            ts = now_iso()
            if cycles >= int(max_cycles):
                self._conn.execute(
                    """
                    UPDATE work_units
                    SET status = 'paused', terminal_state = 'needs-human', pause_reason_kind = 'auto_exhausted',
                        last_error = ?, paused_at = ?, updated_at = ?
                    WHERE unit_key = ?
                    """,
                    (f"{reason} (autopilot made {cycles + 1} attempts and stopped on its own)"[:480], ts, ts, unit_key),
                )
                return {"action": "exhausted", "cycles": cycles}
            wake = (now_utc() + dt.timedelta(seconds=int(backoff_sec_for_cycle(cycles + 1)))).replace(microsecond=0).isoformat()
            self._conn.execute(
                """
                UPDATE work_units
                SET status = 'queued', terminal_state = NULL, pause_reason_kind = NULL, auto_recovery_cycles = ?,
                    review_rounds_used = 0, failure_streak = 0, waiting_until = ?,
                    current_review_attempt_id = NULL, current_approved_attempt_id = NULL,
                    last_error = ?, updated_at = ?
                WHERE unit_key = ?
                """,
                (cycles + 1, wake, f"auto-recovery cycle {cycles + 1}: {reason}"[:480], ts, unit_key),
            )
            return {"action": "recover", "cycle": cycles + 1, "wake_at": wake}

    def reset_intake_retries(self, unit_key: str) -> None:
        with self.immediate_tx():
            self._conn.execute("UPDATE work_units SET intake_retries = 0 WHERE unit_key = ? AND intake_retries <> 0", (unit_key,))

    def retry_or_escalate_transient(
        self,
        unit_key: str,
        reason: str,
        *,
        max_attempts: int,
        backoff_sec_for_attempt: Any,
        escalate_kind: str = "context_unreachable",
    ) -> dict[str, Any]:
        """A transient EXTERNAL failure: re-queue with bounded exponential back-off, escalate to needs-human only when exhausted.

        Uses its OWN counter (`intake_retries`, reset when intake succeeds / on publish / on resume) so it can never eat the crash-reclaim
        budget (`failure_streak`) of the same unit.
        """
        with self.immediate_tx():
            urow = self._conn.execute(
                "SELECT intake_retries, veto_pending, scope_quarantined FROM work_units WHERE unit_key = ?", (unit_key,)
            ).fetchone()
            if not urow:
                raise AutopilotError(f"Unknown unit_key: {unit_key}")
            if urow["veto_pending"] or urow["scope_quarantined"]:
                return {"action": "skipped", "attempt": int(urow["intake_retries"])}
            attempt = int(urow["intake_retries"]) + 1
            ts = now_iso()
            if attempt >= int(max_attempts):
                self._conn.execute(
                    """
                    UPDATE work_units
                    SET status = 'paused', terminal_state = 'needs-human', pause_reason_kind = ?, intake_retries = ?,
                        last_error = ?, paused_at = ?, updated_at = ?
                    WHERE unit_key = ?
                    """,
                    (escalate_kind, attempt, f"{reason} (transient failure persisted after {attempt} attempts)", ts, ts, unit_key),
                )
                return {"action": "escalated", "attempt": attempt}
            wake = (now_utc() + dt.timedelta(seconds=int(backoff_sec_for_attempt(attempt)))).replace(microsecond=0).isoformat()
            self._conn.execute(
                "UPDATE work_units SET status = 'queued', intake_retries = ?, waiting_until = ?, last_error = ?, updated_at = ? WHERE unit_key = ?",
                (attempt, wake, reason[:400], ts, unit_key),
            )
            return {"action": "retry", "attempt": attempt, "wake_at": wake}

    def mark_unit_waiting_quota(
        self,
        unit_key: str,
        wake_at_iso: str,
        reason: str,
        *,
        refund_reserved_round: int | None = None,
    ) -> None:
        with self.immediate_tx():
            if refund_reserved_round is not None:
                self._conn.execute(
                    """
                    UPDATE work_units
                    SET status = 'waiting_quota',
                        waiting_until = ?,
                        last_error = ?,
                        review_rounds_used = CASE WHEN review_rounds_used = ? THEN MAX(0, review_rounds_used - 1) ELSE review_rounds_used END,
                        updated_at = ?
                    WHERE unit_key = ?
                    """,
                    (wake_at_iso, reason, int(refund_reserved_round), now_iso(), unit_key),
                )
            else:
                self._conn.execute(
                    "UPDATE work_units SET status = 'waiting_quota', waiting_until = ?, last_error = ?, updated_at = ? WHERE unit_key = ?",
                    (wake_at_iso, reason, now_iso(), unit_key),
                )

    def record_turn_usage(
        self,
        *,
        turn_id: str,
        claim_epoch: int,
        unit_key: str,
        project_id: str,
        role: str,
        family: str,
        model: str,
        status: str,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cache_read_tokens: int = 0,
        cache_write_tokens: int = 0,
        thinking_tokens: int = 0,
        cost_usd: float | None = None,
        cost_known: bool | None = None,
        usage_known: bool = False,
        duration_ms: int = 0,
    ) -> None:
        """Idempotently persist one model turn's token/cost/latency telemetry into `turn_usage_ledger`."""
        def _clean_int(v: Any) -> int:
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                return 0
            return v

        clean_cost: float | None = None
        if cost_usd is not None and not isinstance(cost_usd, bool) and isinstance(cost_usd, (int, float)):
            f = float(cost_usd)
            if math.isfinite(f) and f >= 0.0:
                clean_cost = f
        eff_cost_known = (clean_cost is not None) if cost_known is None else (bool(cost_known) and clean_cost is not None)

        with self.immediate_tx():
            self._conn.execute(
                """
                INSERT OR IGNORE INTO turn_usage_ledger(
                    turn_id, claim_epoch, unit_key, project_id, role, family, model, status,
                    input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, thinking_tokens,
                    cost_usd, cost_known, usage_known, duration_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(turn_id),
                    int(claim_epoch),
                    str(unit_key),
                    str(project_id),
                    str(role),
                    str(family),
                    str(model),
                    str(status),
                    _clean_int(input_tokens),
                    _clean_int(output_tokens),
                    _clean_int(cache_read_tokens),
                    _clean_int(cache_write_tokens),
                    _clean_int(thinking_tokens),
                    clean_cost,
                    1 if eff_cost_known else 0,
                    1 if usage_known else 0,
                    _clean_int(duration_ms),
                    now_iso(),
                ),
            )

    def summarize_claim_usage(self, claim_epoch: int, *, expected_turns: int | None = None) -> dict[str, Any]:
        """Aggregate all recorded turn usage for `claim_epoch`."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT
                    COALESCE(SUM(input_tokens), 0) AS in_tok,
                    COALESCE(SUM(output_tokens), 0) AS out_tok,
                    COALESCE(SUM(cache_read_tokens), 0) AS cr_tok,
                    COALESCE(SUM(cache_write_tokens), 0) AS cw_tok,
                    COALESCE(SUM(thinking_tokens), 0) AS thk_tok,
                    COALESCE(SUM(CASE WHEN cost_usd IS NOT NULL THEN cost_usd ELSE 0.0 END), 0.0) AS cost_sum,
                    SUM(CASE WHEN cost_usd IS NOT NULL THEN 1 ELSE 0 END) AS cost_present_cnt,
                    SUM(CASE WHEN cost_known = 1 AND cost_usd IS NOT NULL THEN 1 ELSE 0 END) AS cost_known_cnt,
                    COUNT(*) AS turn_cnt
                FROM turn_usage_ledger
                WHERE claim_epoch = ?
                """,
                (int(claim_epoch),),
            ).fetchone()
            assert row is not None
            cp_cnt = int(row["cost_present_cnt"] or 0)
            ck_cnt = int(row["cost_known_cnt"] or 0)
            tot_cnt = int(row["turn_cnt"] or 0)
            eff_tot = max(tot_cnt, int(expected_turns)) if expected_turns is not None else tot_cnt
            is_complete = eff_tot > 0 and ck_cnt == eff_tot
            return {
                "input_tokens": int(row["in_tok"] or 0),
                "output_tokens": int(row["out_tok"] or 0),
                "cache_read_tokens": int(row["cr_tok"] or 0),
                "cache_write_tokens": int(row["cw_tok"] or 0),
                "thinking_tokens": int(row["thk_tok"] or 0),
                "cost_usd": float(row["cost_sum"] or 0.0),
                "cost_known": is_complete,
                "cost_partial": cp_cnt > 0 and not is_complete,
                "cost_known_turns": ck_cnt,
                "total_turns": eff_tot,
            }

    def record_claim_run_history(
        self,
        *,
        claim_epoch: int,
        unit_key: str,
        status: str,
        duration_ms: int = 0,
        expected_turns: int | None = None,
    ) -> None:
        """Idempotently persist claim telemetry into `run_history` (even for non-published exits like needs-human/waiting_quota)."""
        with self.immediate_tx():
            urow = self._conn.execute("SELECT project_id FROM work_units WHERE unit_key = ?", (unit_key,)).fetchone()
            if urow is None:
                return
            agg = self.summarize_claim_usage(claim_epoch, expected_turns=expected_turns)
            ts = now_iso()
            existing = self._conn.execute(
                "SELECT run_id, status FROM run_history WHERE claim_epoch = ?",
                (int(claim_epoch),),
            ).fetchone()
            if existing is not None:
                if str(existing["status"]) == "published":
                    return
                self._conn.execute(
                    """
                    UPDATE run_history
                    SET status = ?, duration_ms = ?, input_tokens = ?, output_tokens = ?,
                        cache_read_tokens = ?, cache_write_tokens = ?, thinking_tokens = ?,
                        cost_usd = ?, cost_known = ?, cost_known_turns = ?, total_turns = ?, completed_at = ?
                    WHERE claim_epoch = ?
                    """,
                    (
                        str(status),
                        int(duration_ms),
                        agg["input_tokens"],
                        agg["output_tokens"],
                        agg["cache_read_tokens"],
                        agg["cache_write_tokens"],
                        agg["thinking_tokens"],
                        agg["cost_usd"],
                        1 if agg["cost_known"] else 0,
                        agg["cost_known_turns"],
                        agg["total_turns"],
                        ts,
                        int(claim_epoch),
                    ),
                )
                return
            self._conn.execute(
                """
                INSERT INTO run_history(
                    run_id, project_id, unit_key, claim_epoch, status, duration_ms,
                    input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, thinking_tokens,
                    cost_usd, cost_known, cost_known_turns, total_turns, completed_at, matured_clean
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    f"run-c{int(claim_epoch)}",
                    urow["project_id"],
                    unit_key,
                    int(claim_epoch),
                    str(status),
                    int(duration_ms),
                    agg["input_tokens"],
                    agg["output_tokens"],
                    agg["cache_read_tokens"],
                    agg["cache_write_tokens"],
                    agg["thinking_tokens"],
                    agg["cost_usd"],
                    1 if agg["cost_known"] else 0,
                    agg["cost_known_turns"],
                    agg["total_turns"],
                    ts,
                ),
            )

    def mark_unit_published(
        self,
        unit_key: str,
        *,
        duration_ms: int = 0,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
        cache_read_tokens: int = 0,
        cache_write_tokens: int = 0,
        thinking_tokens: int = 0,
        cost_usd: float | None = None,
        cost_known: bool | None = None,
        claim_epoch: int | None = None,
    ) -> None:
        with self.immediate_tx():
            urow = self._conn.execute("SELECT project_id FROM work_units WHERE unit_key = ?", (unit_key,)).fetchone()
            if urow is None:
                return
            eff_in = 0
            eff_out = 0
            eff_cr = max(0, int(cache_read_tokens))
            eff_cw = max(0, int(cache_write_tokens))
            eff_thk = max(0, int(thinking_tokens))
            eff_cost = 0.0
            eff_cost_known = 0
            eff_ck_turns = 0
            eff_tot_turns = 0
            if claim_epoch is not None and input_tokens is None and output_tokens is None:
                agg = self.summarize_claim_usage(claim_epoch)
                eff_in = agg["input_tokens"]
                eff_out = agg["output_tokens"]
                eff_cr = agg["cache_read_tokens"]
                eff_cw = agg["cache_write_tokens"]
                eff_thk = agg["thinking_tokens"]
                eff_cost = agg["cost_usd"]
                eff_cost_known = 1 if agg["cost_known"] else 0
                eff_ck_turns = agg["cost_known_turns"]
                eff_tot_turns = agg["total_turns"]
            else:
                eff_in = max(0, int(input_tokens or 0))
                eff_out = max(0, int(output_tokens or 0))
                if cost_usd is not None and not isinstance(cost_usd, bool) and math.isfinite(float(cost_usd)) and float(cost_usd) >= 0.0:
                    eff_cost = float(cost_usd)
                    eff_cost_known = 1 if (cost_known is None or cost_known) else 0
                    eff_ck_turns = 1 if eff_cost_known else 0
                    eff_tot_turns = 1
                elif cost_known:
                    eff_cost_known = 1
            ts = now_iso()
            self._conn.execute(
                "UPDATE work_units SET status = 'published', failure_streak = 0, intake_retries = 0, environment_waits = 0, pr_feedback_text = NULL, published_at = ?, updated_at = ? WHERE unit_key = ?",
                (ts, ts, unit_key),
            )
            if claim_epoch is not None:
                existing = self._conn.execute(
                    "SELECT run_id, status FROM run_history WHERE claim_epoch = ?",
                    (int(claim_epoch),),
                ).fetchone()
                if existing is not None:
                    if str(existing["status"]) == "published":
                        return
                    self._conn.execute(
                        """
                        UPDATE run_history
                        SET status = 'published', duration_ms = ?, input_tokens = ?, output_tokens = ?,
                            cache_read_tokens = ?, cache_write_tokens = ?, thinking_tokens = ?,
                            cost_usd = ?, cost_known = ?, cost_known_turns = ?, total_turns = ?, completed_at = ?
                        WHERE claim_epoch = ?
                        """,
                        (
                            int(duration_ms),
                            eff_in,
                            eff_out,
                            eff_cr,
                            eff_cw,
                            eff_thk,
                            eff_cost,
                            eff_cost_known,
                            eff_ck_turns,
                            eff_tot_turns,
                            ts,
                            int(claim_epoch),
                        ),
                    )
                    return
            self._conn.execute(
                """
                INSERT INTO run_history(
                    run_id, project_id, unit_key, claim_epoch, status, duration_ms,
                    input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, thinking_tokens,
                    cost_usd, cost_known, cost_known_turns, total_turns, completed_at, matured_clean
                ) VALUES (?, ?, ?, ?, 'published', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    f"run-c{int(claim_epoch)}" if claim_epoch is not None else f"run-{uuid.uuid4().hex[:14]}",
                    urow["project_id"],
                    unit_key,
                    int(claim_epoch) if claim_epoch is not None else None,
                    int(duration_ms),
                    eff_in,
                    eff_out,
                    eff_cr,
                    eff_cw,
                    eff_thk,
                    eff_cost,
                    eff_cost_known,
                    eff_ck_turns,
                    eff_tot_turns,
                    ts,
                ),
            )

    def mark_unit_done(self, unit_key: str) -> None:
        with self.immediate_tx():
            self._conn.execute(
                "UPDATE work_units SET status = 'done', terminal_state = 'done', failure_streak = 0, updated_at = ? WHERE unit_key = ?",
                (now_iso(), unit_key),
            )

    # --- 4-Phase Physical Lease Reclamation ---
    def begin_reclaim_claim(self, claim_epoch: int) -> dict[str, Any]:
        with self.immediate_tx():
            crow = self._conn.execute("SELECT * FROM run_claims WHERE claim_epoch = ?", (claim_epoch,)).fetchone()
            if crow is None:
                raise AutopilotError(f"Unknown claim_epoch={claim_epoch}")
            ts = now_iso()
            if crow["state"] == "active":
                self._conn.execute(
                    "UPDATE run_claims SET state = 'reclaiming' WHERE claim_epoch = ?",
                    (claim_epoch,),
                )
                self._conn.execute(
                    "UPDATE leases SET state = 'reclaiming', updated_at = ? WHERE claim_epoch = ?",
                    (ts, claim_epoch),
                )
            out = self._conn.execute("SELECT * FROM run_claims WHERE claim_epoch = ?", (claim_epoch,)).fetchone()
            assert out is not None
            return dict(out)

    def record_cleanup_unit(self, claim_epoch: int, cleanup_unit_name: str, cleanup_cgroup_dir: str) -> None:
        with self.immediate_tx():
            self._conn.execute(
                "UPDATE run_claims SET cleanup_unit_name = ?, cleanup_cgroup_dir = ? WHERE claim_epoch = ?",
                (cleanup_unit_name, cleanup_cgroup_dir, claim_epoch),
            )

    def finish_reclaim_leases_free(
        self,
        claim_epoch: int,
        *,
        cleanup_rc: int,
        unit_terminated: bool,
        worktree_clean: bool,
    ) -> bool:
        """Phase 4: Release physical leases to 'free' ONLY if cleanup_rc==0, unit_terminated, and worktree_clean."""
        if cleanup_rc != 0 or not unit_terminated or not worktree_clean:
            with self.immediate_tx():
                self.begin_reclaim_claim(claim_epoch)
            return False
        with self.immediate_tx():
            unpurged_cred = self._conn.execute(
                "SELECT 1 FROM claim_credential_dirs WHERE claim_epoch = ? AND purged = 0 LIMIT 1",
                (claim_epoch,),
            ).fetchone()
            if unpurged_cred is not None:
                self.begin_reclaim_claim(claim_epoch)
                return False
            crow = self._conn.execute("SELECT * FROM run_claims WHERE claim_epoch = ?", (claim_epoch,)).fetchone()
            if crow is None:
                return False
            ts = now_iso()
            seq = self._next_counter_in_tx("op_seq")
            self._conn.execute(
                """
                UPDATE external_ops
                SET status = 'aborted_pre_send', op_seq = ?, updated_at = ?
                WHERE claim_epoch = ? AND owner_kind = 'worker' AND status = 'prepared_local'
                """,
                (seq, ts, claim_epoch),
            )
            self._conn.execute(
                "UPDATE run_claims SET state = 'released', outcome = COALESCE(outcome, 'failed:killed'), released_at = ? WHERE claim_epoch = ?",
                (ts, claim_epoch),
            )
            self._conn.execute(
                """
                UPDATE leases
                SET state = 'free', claim_epoch = NULL, unit_key = NULL,
                    worker_unit_name = NULL, expected_cgroup_dir = NULL, updated_at = ?
                WHERE claim_epoch = ?
                """,
                (ts, claim_epoch),
            )
            urow = self._conn.execute("SELECT * FROM work_units WHERE unit_key = ?", (crow["unit_key"],)).fetchone()
            if urow is not None and urow["status"] == "running":
                streak = int(urow["failure_streak"]) + 1
                # A diagnosed "the other side is busy / a login can be refreshed" failure waits with a growing back-off and only becomes
                # an ask after many hours; anything else keeps the three-strikes rule. Either way the reason is the diagnosis, never a
                # bare retry counter.
                waitable = str(urow["failure_class"] or "") in WAITABLE_FAILURE_CLASSES
                if streak >= (WAITABLE_MAX_STREAK if waitable else DEFAULT_MAX_STREAK):
                    reason = str(urow["last_error"] or "") or "max_retries_exceeded"
                    self._conn.execute(
                        "UPDATE work_units SET status = 'paused', terminal_state = 'needs-human', pause_reason_kind = 'non_veto_escalation', failure_streak = ?, last_error = ?, updated_at = ? WHERE unit_key = ?",
                        (streak, reason, ts, crow["unit_key"]),
                    )
                    self._conn.execute(  # counted like every other ask (see mark_unit_needs_human)
                        "INSERT INTO autopilot_events(ts, kind, unit_key, detail) VALUES (?, 'needs_human', ?, ?)",
                        (ts, crow["unit_key"], f"non_veto_escalation|{reason}"[:400]),
                    )
                else:
                    wait_sec = waitable_backoff_sec(streak) if waitable else 30 * streak
                    backoff_until = (now_utc() + dt.timedelta(seconds=wait_sec)).replace(microsecond=0).isoformat()
                    self._conn.execute(
                        "UPDATE work_units SET status = 'queued', failure_streak = ?, waiting_until = ?, updated_at = ? WHERE unit_key = ?",
                        (streak, backoff_until, ts, crow["unit_key"]),
                    )
            return True

    def record_verify_receipt(
        self,
        *,
        unit_key: str,
        candidate_sha: str,
        dod_cmd: str,
        exit_code: int,
        ui_verified: bool,
        artifact_dir: str,
        touched_paths: list[str] | tuple[str, ...] = (),
        claim_epoch: int | None = None,
        changed_files_count: int | None = None,
        diff_lines_count: int | None = None,
    ) -> None:
        with self.immediate_tx():
            if claim_epoch is None:
                # Unattributed audit-only verify receipt: store in isolated audit log so it NEVER overwrites active claim receipts!
                self._conn.execute(
                    """
                    INSERT INTO receipt_audit_log(audit_id, kind, unit_key, candidate_sha, payload_json, created_at)
                    VALUES (?, 'verify', ?, ?, ?, ?)
                    """,
                    (
                        f"aud-{uuid.uuid4().hex[:16]}",
                        unit_key,
                        candidate_sha,
                        json.dumps(
                            {
                                "dod_cmd": dod_cmd,
                                "exit_code": int(exit_code),
                                "ui_verified": bool(ui_verified),
                                "touched_paths": list(touched_paths),
                                "changed_files_count": changed_files_count,
                                "diff_lines_count": diff_lines_count,
                                "artifact_dir": artifact_dir,
                            },
                            ensure_ascii=False,
                        ),
                        now_iso(),
                    ),
                )
                return
            crow = self._conn.execute(
                "SELECT state, unit_key FROM run_claims WHERE claim_epoch = ?",
                (int(claim_epoch),),
            ).fetchone()
            if crow is None or crow["state"] != "active" or str(crow["unit_key"]) != unit_key:
                raise AutopilotError(
                    f"Cannot record verify_receipt: inactive or mismatched claim_epoch={claim_epoch} for {unit_key}"
                )
            self._conn.execute(
                """
                INSERT OR REPLACE INTO verify_receipts(
                    unit_key, candidate_sha, claim_epoch, dod_cmd, exit_code, ui_verified,
                    touched_paths_json, changed_files_count, diff_lines_count, artifact_dir, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    unit_key,
                    candidate_sha,
                    int(claim_epoch),
                    dod_cmd,
                    int(exit_code),
                    int(ui_verified),
                    json.dumps(list(touched_paths)),
                    int(changed_files_count) if changed_files_count is not None else None,
                    int(diff_lines_count) if diff_lines_count is not None else None,
                    artifact_dir,
                    now_iso(),
                ),
            )

    def reserve_review_round(self, unit_key: str) -> int | None:
        max_rounds = int(POLICY_MANIFEST["chef_pipeline"]["max_review_rounds"])
        with self.immediate_tx():
            urow = self._conn.execute(
                "SELECT review_rounds_used FROM work_units WHERE unit_key = ?",
                (unit_key,),
            ).fetchone()
            if urow is None:
                raise AutopilotError(f"Unknown unit_key: {unit_key}")
            used = int(urow["review_rounds_used"])
            if used >= max_rounds:
                return None
            nxt = used + 1
            self._conn.execute(
                "UPDATE work_units SET review_rounds_used = ?, updated_at = ? WHERE unit_key = ?",
                (nxt, now_iso(), unit_key),
            )
            return nxt

    def _parse_claim_frozen_families(self, crow: sqlite3.Row) -> tuple[str, tuple[str, ...]]:
        """Extract and validate `(frozen_writer_family, frozen_referee_families)` from `run_claims`."""
        keys = set(crow.keys())
        raw_w = str(crow["frozen_writer_family"] or "").strip() if "frozen_writer_family" in keys else ""
        raw_refs_json = str(crow["frozen_referee_families_json"] or "[]").strip() if "frozen_referee_families_json" in keys else "[]"
        if raw_w and raw_w not in VALID_MODEL_FAMILIES:
            raise AutopilotError(f"Corrupt frozen_writer_family={raw_w!r} on claim_epoch={crow['claim_epoch']}")
        try:
            parsed_refs = json.loads(raw_refs_json or "[]")
        except json.JSONDecodeError as exc:
            raise AutopilotError(f"Corrupt frozen_referee_families_json on claim_epoch={crow['claim_epoch']}") from exc
        if not isinstance(parsed_refs, list):
            raise AutopilotError(f"frozen_referee_families_json must be a list on claim_epoch={crow['claim_epoch']}")
        refs: list[str] = []
        is_single_fam_frozen = len(parsed_refs) == 1 and parsed_refs[0] == raw_w
        for rf in parsed_refs:
            if not isinstance(rf, str) or rf not in VALID_MODEL_FAMILIES:
                raise AutopilotError(f"Invalid frozen referee family {rf!r} on claim_epoch={crow['claim_epoch']}")
            if raw_w and rf == raw_w and not is_single_fam_frozen:
                raise AutopilotError(f"Cross-family invariant violated in frozen claim: writer={raw_w!r} == referee={rf!r}")
            if rf not in refs:
                refs.append(rf)
        return raw_w, tuple(refs)

    def reserve_review_attempt(
        self,
        *,
        unit_key: str,
        claim_epoch: int,
        candidate_sha: str,
        override_referees: tuple[str, ...] | list[str] | None = None,
    ) -> tuple[str, int, str, tuple[str, ...]] | None:
        """Atomically reserve one non-reusable `attempt_id` bound to active `claim_epoch` + `candidate_sha` + frozen/escalated families."""
        max_rounds = int(POLICY_MANIFEST["chef_pipeline"]["max_review_rounds"])
        with self.immediate_tx():
            crow = self._conn.execute(
                "SELECT * FROM run_claims WHERE claim_epoch = ? AND unit_key = ? AND state = 'active'",
                (int(claim_epoch), unit_key),
            ).fetchone()
            if crow is None:
                raise AutopilotError(f"Cannot reserve review attempt: inactive or mismatched claim_epoch={claim_epoch} for {unit_key}")
            frozen_writer, frozen_refs = self._parse_claim_frozen_families(crow)
            if not frozen_writer or not frozen_refs:
                raise AutopilotError(
                    f"Claim claim_epoch={claim_epoch} lacks frozen writer/referee families; refusing review attempt"
                )
            is_single_fam_claim = frozen_refs == (frozen_writer,)
            eff_refs = (
                resolve_cross_family_referees(frozen_writer, override_referees, allow_single_family=is_single_fam_claim)
                if override_referees
                else frozen_refs
            )
            if not set(frozen_refs).issubset(set(eff_refs)):
                raise AutopilotError(
                    f"override_referees {list(eff_refs)} cannot drop required frozen claim referees {list(frozen_refs)}"
                )
            urow = self._conn.execute(
                "SELECT review_rounds_used, current_candidate_sha FROM work_units WHERE unit_key = ?",
                (unit_key,),
            ).fetchone()
            if urow is None:
                raise AutopilotError(f"Unknown unit_key: {unit_key}")
            if str(urow["current_candidate_sha"] or "") != str(candidate_sha):
                raise AutopilotError(
                    f"Cannot reserve review attempt for stale candidate_sha={candidate_sha!r} != {urow['current_candidate_sha']!r}"
                )
            # Never invalidate review authorization while an in_flight / unknown_paused external_op exists in scope!
            scope = self.resolve_unit_scope_and_pending(unit_key, statuses=("in_flight", "unknown_paused"))
            if scope.pending_cnt != 0:
                raise AutopilotError(
                    f"Cannot reserve new review attempt on {unit_key}: {scope.pending_cnt} in_flight/unknown_paused ops in scope"
                )
            used = int(urow["review_rounds_used"])
            if used >= max_rounds:
                return None
            nxt = used + 1
            att_id = f"att-{uuid.uuid4().hex[:16]}"
            ts = now_iso()
            # Supersede any prior open attempt on this unit so only ONE current_review_attempt_id can ever authorize!
            self._conn.execute(
                "UPDATE review_attempts SET state = 'failed', settled_at = ? WHERE unit_key = ? AND state = 'open'",
                (ts, unit_key),
            )
            # Abort stale worker prepared_local ops whose prior approval is being superseded by this new review attempt.
            seq_ab = self._next_counter_in_tx("op_seq")
            self._conn.execute(
                """
                UPDATE external_ops
                SET status = 'aborted_pre_send', op_seq = ?, updated_at = ?
                WHERE unit_key = ? AND owner_kind = 'worker' AND status = 'prepared_local'
                """,
                (seq_ab, ts, unit_key),
            )
            self._conn.execute(
                "UPDATE work_units SET review_rounds_used = ?, current_review_attempt_id = ?, current_approved_attempt_id = NULL, updated_at = ? WHERE unit_key = ?",
                (nxt, att_id, ts, unit_key),
            )
            self._conn.execute(
                """
                INSERT INTO review_attempts(
                    attempt_id, unit_key, claim_epoch, candidate_sha, round_index,
                    writer_family, required_referees_json, state, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?)
                """,
                (att_id, unit_key, int(claim_epoch), str(candidate_sha), nxt, frozen_writer, json.dumps(list(eff_refs)), ts),
            )
            return att_id, nxt, frozen_writer, eff_refs

    def settle_review_attempt(
        self,
        *,
        attempt_id: str,
        outcomes: list[dict[str, Any]],
        refund_on_quota: bool = False,
        quota_wake_at: str | None = None,
        quota_reason: str = "referee_quota_window",
        force_failed: bool = False,
        refund_on_error: bool = False,
    ) -> dict[str, Any]:
        """Atomically persist all valid referee receipts for `attempt_id` and seal consensus state (`approved`/`revise`/`aborted_quota`/`failed`)."""
        with self.immediate_tx():
            att = self._conn.execute("SELECT * FROM review_attempts WHERE attempt_id = ?", (attempt_id,)).fetchone()
            if att is None:
                raise AutopilotError(f"Unknown review attempt_id: {attempt_id!r}")
            unit_key = str(att["unit_key"])
            claim_epoch = int(att["claim_epoch"])
            candidate_sha = str(att["candidate_sha"])
            round_idx = int(att["round_index"])
            writer_family = str(att["writer_family"])
            required_refs = tuple(json.loads(str(att["required_referees_json"])))
            is_single_fam_att = required_refs == (writer_family,)
            if not required_refs or writer_family not in VALID_MODEL_FAMILIES or (writer_family in required_refs and not is_single_fam_att):
                raise AutopilotError(f"Corrupt review_attempt {attempt_id!r} family binding")

            if att["state"] != "open":
                raise AutopilotError(f"Review attempt {attempt_id!r} is already settled in state={att['state']!r}")

            crow = self._conn.execute(
                "SELECT state, unit_key FROM run_claims WHERE claim_epoch = ?",
                (claim_epoch,),
            ).fetchone()
            if crow is None or crow["state"] != "active" or str(crow["unit_key"]) != unit_key:
                raise AutopilotError(f"Cannot settle attempt {attempt_id!r}: claim_epoch={claim_epoch} is no longer active")

            urow = self._conn.execute(
                "SELECT current_candidate_sha, current_review_attempt_id FROM work_units WHERE unit_key = ?",
                (unit_key,),
            ).fetchone()
            if urow is None or str(urow["current_candidate_sha"] or "") != candidate_sha:
                raise AutopilotError(f"Cannot settle attempt {attempt_id!r}: candidate_sha drifted")
            is_current_attempt = str(urow["current_review_attempt_id"] or "") == attempt_id

            ts = now_iso()
            seen_refs: set[str] = set()
            valid_verdicts: dict[str, tuple[str, int]] = {}
            for item in outcomes:
                rfam = str(item.get("referee_family") or "").strip()
                if rfam not in required_refs:
                    raise AutopilotError(f"Unexpected referee_family {rfam!r} for attempt {attempt_id!r} (required {list(required_refs)})")
                if rfam == writer_family and not is_single_fam_att:
                    raise AutopilotError(f"Cross-family referee violation: writer={writer_family!r} == referee={rfam!r}")
                if rfam in seen_refs:
                    raise AutopilotError(f"Duplicate referee outcome for {rfam!r} in attempt {attempt_id!r}")
                seen_refs.add(rfam)

                verdict = str(item.get("verdict") or "").strip()
                if verdict not in ("APPROVE", "REVISE"):
                    raise AutopilotError(f"Invalid verdict {verdict!r} for referee {rfam!r}")
                raw_dc = item.get("defect_count")
                if isinstance(raw_dc, bool) or not isinstance(raw_dc, int) or raw_dc < 0:
                    raise AutopilotError(f"Invalid defect_count {raw_dc!r} for referee {rfam!r}")
                defects = item.get("defects")
                if not isinstance(defects, list) or len(defects) != raw_dc:
                    raise AutopilotError(f"defect_count={raw_dc} mismatches len(defects) for referee {rfam!r}")
                if verdict == "APPROVE" and raw_dc != 0:
                    raise AutopilotError(f"Referee {rfam!r} cannot APPROVE with defect_count={raw_dc}")
                if verdict == "REVISE" and raw_dc == 0:
                    raise AutopilotError(f"Referee {rfam!r} REVISE must report >= 1 defect")

                self._conn.execute(
                    """
                    INSERT INTO review_receipts(
                        unit_key, candidate_sha, round_index, attempt_id, claim_epoch, writer_family, referee_family,
                        referee_model, verdict, defect_count, defects_json, raw_path, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        unit_key,
                        candidate_sha,
                        round_idx,
                        attempt_id,
                        claim_epoch,
                        writer_family,
                        rfam,
                        str(item.get("referee_model") or ""),
                        verdict,
                        raw_dc,
                        json.dumps(defects, ensure_ascii=False),
                        str(item.get("raw_path") or ""),
                        ts,
                    ),
                )
                valid_verdicts[rfam] = (verdict, raw_dc)

            all_present = set(valid_verdicts.keys()) == set(required_refs)
            if not is_current_attempt:
                # Stale/superseded attempt: keep valid receipts for audit ONLY, NEVER overwrite current approval or refund!
                final_state = "failed"
                self._conn.execute(
                    "UPDATE review_attempts SET state = ?, settled_at = ? WHERE attempt_id = ?",
                    (final_state, ts, attempt_id),
                )
            elif refund_on_quota:
                final_state = "aborted_quota"
                self._conn.execute(
                    "UPDATE review_attempts SET state = ?, settled_at = ? WHERE attempt_id = ?",
                    (final_state, ts, attempt_id),
                )
                self._conn.execute(
                    """
                    UPDATE work_units
                    SET status = 'waiting_quota',
                        waiting_until = ?,
                        last_error = ?,
                        current_approved_attempt_id = NULL,
                        review_rounds_used = CASE WHEN review_rounds_used = ? THEN MAX(0, review_rounds_used - 1) ELSE review_rounds_used END,
                        updated_at = ?
                    WHERE unit_key = ? AND current_review_attempt_id = ?
                    """,
                    (quota_wake_at, quota_reason, round_idx, ts, unit_key, attempt_id),
                )
            elif force_failed or not all_present:
                final_state = "failed"
                self._conn.execute(
                    "UPDATE review_attempts SET state = ?, settled_at = ? WHERE attempt_id = ?",
                    (final_state, ts, attempt_id),
                )
                if refund_on_error:
                    self._conn.execute(
                        """
                        UPDATE work_units
                        SET current_approved_attempt_id = NULL,
                            review_rounds_used = CASE WHEN review_rounds_used = ? THEN MAX(0, review_rounds_used - 1) ELSE review_rounds_used END,
                            updated_at = ?
                        WHERE unit_key = ? AND current_review_attempt_id = ?
                        """,
                        (round_idx, ts, unit_key, attempt_id),
                    )
                else:
                    self._conn.execute(
                        "UPDATE work_units SET current_approved_attempt_id = NULL, updated_at = ? WHERE unit_key = ? AND current_review_attempt_id = ?",
                        (ts, unit_key, attempt_id),
                    )
            elif all(v == "APPROVE" and dc == 0 for v, dc in valid_verdicts.values()):
                final_state = "approved"
                self._conn.execute(
                    "UPDATE review_attempts SET state = ?, settled_at = ? WHERE attempt_id = ?",
                    (final_state, ts, attempt_id),
                )
                self._conn.execute(
                    "UPDATE work_units SET current_approved_attempt_id = ?, updated_at = ? WHERE unit_key = ? AND current_review_attempt_id = ?",
                    (attempt_id, ts, unit_key, attempt_id),
                )
            else:
                final_state = "revise"
                self._conn.execute(
                    "UPDATE review_attempts SET state = ?, settled_at = ? WHERE attempt_id = ?",
                    (final_state, ts, attempt_id),
                )
                self._conn.execute(
                    "UPDATE work_units SET current_approved_attempt_id = NULL, updated_at = ? WHERE unit_key = ? AND current_review_attempt_id = ?",
                    (ts, unit_key, attempt_id),
                )

            return {
                "attempt_id": attempt_id,
                "round_index": round_idx,
                "state": final_state,
                "referees_recorded": sorted(valid_verdicts.keys()),
                "required_referees": list(required_refs),
            }

    def record_clean_rebase_approval(
        self,
        *,
        unit_key: str,
        claim_epoch: int,
        candidate_sha: str,
    ) -> dict[str, Any]:
        """Record an approved zero-token clean-rebase attempt for an already-reviewed PR whose patch cherry-picked cleanly onto base and passed verify."""
        reserved = self.reserve_review_attempt(unit_key=unit_key, claim_epoch=claim_epoch, candidate_sha=candidate_sha)
        if reserved is None:
            raise AutopilotError(f"Cannot reserve clean-rebase review attempt on {unit_key}")
        att_id, _, _, req_refs = reserved
        outcomes = [
            {
                "referee_family": rf,
                "referee_model": "zero-token-clean-rebase",
                "verdict": "APPROVE",
                "defect_count": 0,
                "defects": [],
                "raw_path": "zero-token-clean-rebase",
            }
            for rf in req_refs
        ]
        return self.settle_review_attempt(attempt_id=att_id, outcomes=outcomes)

    def record_review_receipt(
        self,
        *,
        unit_key: str,
        candidate_sha: str,
        writer_family: str,
        referee_family: str,
        referee_model: str,
        verdict: str,
        defect_count: int,
        defects: list[dict[str, str]],
        raw_path: str,
        reserved_round_index: int | None = None,
        attempt_id: str = "",
        claim_epoch: int | None = None,
    ) -> int:
        if writer_family not in VALID_MODEL_FAMILIES:
            raise AutopilotError(f"Unsupported writer_family: {writer_family!r}")
        if referee_family not in VALID_MODEL_FAMILIES:
            raise AutopilotError(f"Unsupported referee_family: {referee_family!r}")
        if referee_family == writer_family:
            raise AutopilotError(
                f"Cross-family referee violation: writer={writer_family!r} MUST differ from referee={referee_family!r}"
            )
        if verdict not in ("APPROVE", "REVISE"):
            raise AutopilotError(f"Invalid review verdict: {verdict!r}")
        if isinstance(defect_count, bool) or not isinstance(defect_count, int) or defect_count < 0:
            raise AutopilotError(f"Invalid defect_count: {defect_count!r}")
        if verdict == "APPROVE" and defect_count != 0:
            raise AutopilotError(f"Cannot record APPROVE with defect_count={defect_count}")
        if verdict == "REVISE" and defect_count == 0:
            raise AutopilotError("Cannot record REVISE with defect_count=0")
        with self.immediate_tx():
            if claim_epoch is None:
                # Unattributed audit-only review receipt: archive cleanly WITHOUT consuming review_rounds_used or colliding with review_receipts PK!
                self._conn.execute(
                    """
                    INSERT INTO receipt_audit_log(audit_id, kind, unit_key, candidate_sha, payload_json, created_at)
                    VALUES (?, 'review', ?, ?, ?, ?)
                    """,
                    (
                        f"aud-{uuid.uuid4().hex[:16]}",
                        unit_key,
                        candidate_sha,
                        json.dumps(
                            {
                                "writer_family": writer_family,
                                "referee_family": referee_family,
                                "referee_model": referee_model,
                                "verdict": verdict,
                                "defect_count": defect_count,
                                "defects": defects,
                                "raw_path": raw_path,
                                "reserved_round_index": reserved_round_index,
                                "attempt_id": str(attempt_id or ""),
                            },
                            ensure_ascii=False,
                        ),
                        now_iso(),
                    ),
                )
                return 0
            crow = self._conn.execute(
                "SELECT state, unit_key FROM run_claims WHERE claim_epoch = ?",
                (int(claim_epoch),),
            ).fetchone()
            if crow is None or crow["state"] != "active" or str(crow["unit_key"]) != unit_key:
                raise AutopilotError(
                    f"Cannot record review_receipt: inactive or mismatched claim_epoch={claim_epoch} for {unit_key}"
                )
            max_rounds = int(POLICY_MANIFEST["chef_pipeline"]["max_review_rounds"])
            if reserved_round_index is not None:
                round_idx = int(reserved_round_index)
            else:
                r = self.reserve_review_round(unit_key)
                if r is None:
                    raise AutopilotError(f"Exceeded max_review_rounds={max_rounds} on {unit_key}")
                round_idx = r
            if round_idx < 1 or round_idx > max_rounds:
                raise AutopilotError(f"Invalid review round_idx={round_idx} (max {max_rounds})")
            ts = now_iso()
            self._conn.execute(
                """
                INSERT INTO review_receipts(
                    unit_key, candidate_sha, round_index, attempt_id, claim_epoch, writer_family, referee_family,
                    referee_model, verdict, defect_count, defects_json, raw_path, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    unit_key,
                    candidate_sha,
                    round_idx,
                    str(attempt_id or ""),
                    int(claim_epoch),
                    writer_family,
                    referee_family,
                    referee_model,
                    verdict,
                    defect_count,
                    json.dumps(defects, ensure_ascii=False),
                    raw_path,
                    ts,
                ),
            )
            return round_idx

    def grant_candidate_reuse(self, unit_key: str, candidate_sha: str, *, issue_hash: str, summary: str, uncertainties: list[Any]) -> None:
        """The review of THIS candidate could not complete for an infrastructure reason (a referee login, a quota window). Remember that
        the next attempt may pick it up instead of rewriting it, together with what the writer said about it. Needs a passing verify
        receipt and no approved review of that candidate (an approved candidate is published, never re-run)."""
        with self.immediate_tx():
            vrow = self._conn.execute(
                "SELECT exit_code FROM verify_receipts WHERE unit_key = ? AND candidate_sha = ?", (unit_key, candidate_sha)
            ).fetchone()
            approved = self._conn.execute(
                "SELECT 1 FROM review_attempts WHERE unit_key = ? AND candidate_sha = ? AND state = 'approved' LIMIT 1", (unit_key, candidate_sha)
            ).fetchone()
            if vrow is None or int(vrow["exit_code"]) != 0 or approved is not None:
                return
            doc = {"sha": candidate_sha, "issue_hash": str(issue_hash), "summary": str(summary)[:300],
                   "uncertainties": [str(u)[:300] for u in list(uncertainties or [])[:10]]}
            self._conn.execute(
                "UPDATE work_units SET reusable_candidate_json = ?, updated_at = ? WHERE unit_key = ?",
                (json.dumps(doc, ensure_ascii=False), now_iso(), unit_key),
            )

    def consume_candidate_reuse(self, unit_key: str, *, issue_hash: str) -> dict[str, Any] | None:
        """Take (and clear) the reuse permission. Returned only when it is for the unit's current candidate, the issue text is unchanged
        and nothing approved that candidate since; one grant is good for exactly one attempt."""
        with self.immediate_tx():
            row = self._conn.execute(
                "SELECT reusable_candidate_json, current_candidate_sha FROM work_units WHERE unit_key = ?", (unit_key,)
            ).fetchone()
            if row is None or not row["reusable_candidate_json"]:
                return None
            self._conn.execute("UPDATE work_units SET reusable_candidate_json = NULL WHERE unit_key = ?", (unit_key,))
            try:
                doc = json.loads(str(row["reusable_candidate_json"]))
            except ValueError:
                return None
            if not isinstance(doc, dict) or doc.get("sha") != row["current_candidate_sha"] or doc.get("issue_hash") != str(issue_hash):
                return None
            approved = self._conn.execute(
                "SELECT 1 FROM review_attempts WHERE unit_key = ? AND candidate_sha = ? AND state = 'approved' LIMIT 1", (unit_key, doc["sha"])
            ).fetchone()
            return None if approved is not None else doc

    def wait_for_environment(self, unit_key: str, reason: str, *, max_waits: int, backoff_sec_for_wait: Any) -> dict[str, Any]:
        """The unit was stopped by its environment, not by its own work: re-queue with a growing back-off on a counter of its OWN
        (`environment_waits`; unlike `intake_retries` nothing resets it on a successful intake), ask the owner when it persists."""
        with self.immediate_tx():
            urow = self._conn.execute(
                "SELECT environment_waits, veto_pending, scope_quarantined FROM work_units WHERE unit_key = ?", (unit_key,)
            ).fetchone()
            if not urow:
                raise AutopilotError(f"Unknown unit_key: {unit_key}")
            if urow["veto_pending"] or urow["scope_quarantined"]:
                return {"action": "skipped", "wait": int(urow["environment_waits"])}
            wait = int(urow["environment_waits"]) + 1
            ts = now_iso()
            if wait >= int(max_waits):
                why = f"{reason} (the environment problem persisted through {wait} waits)"
                self._conn.execute(
                    "UPDATE work_units SET status = 'paused', terminal_state = 'needs-human', pause_reason_kind = 'non_veto_escalation', "
                    "environment_waits = ?, last_error = ?, updated_at = ? WHERE unit_key = ?",
                    (wait, why[:500], ts, unit_key),
                )
                self._conn.execute(
                    "INSERT INTO autopilot_events(ts, kind, unit_key, detail) VALUES (?, 'needs_human', ?, ?)",
                    (ts, unit_key, f"non_veto_escalation|{why}"[:400]),
                )
                return {"action": "escalated", "wait": wait}
            wake = (now_utc() + dt.timedelta(seconds=int(backoff_sec_for_wait(wait)))).replace(microsecond=0).isoformat()
            self._conn.execute(
                "UPDATE work_units SET status = 'queued', environment_waits = ?, waiting_until = ?, last_error = ?, updated_at = ? WHERE unit_key = ?",
                (wait, wake, reason[:400], ts, unit_key),
            )
            return {"action": "retry", "wait": wait, "wake_at": wake}

    def record_review_waiver(self, unit_key: str, candidate_sha: str, *, claim_epoch: int, defect_count: int, reason: str) -> None:
        """Allow publishing THIS candidate as a Draft although the referees did not approve it. Needs an active claim, the unit's
        current candidate, a passing verify receipt for it, and at least one open defect (otherwise a normal approval is the path)."""
        if defect_count < 1:
            raise AutopilotError("A review waiver needs at least one open defect; an approved candidate needs no waiver")
        with self.immediate_tx():
            crow = self._conn.execute(
                "SELECT 1 FROM run_claims WHERE claim_epoch = ? AND unit_key = ? AND state = 'active'", (int(claim_epoch), unit_key)
            ).fetchone()
            if crow is None:
                raise AutopilotError(f"Inactive or mismatched claim_epoch={claim_epoch} for review waiver on ({unit_key}, {candidate_sha})")
            urow = self._conn.execute("SELECT current_candidate_sha FROM work_units WHERE unit_key = ?", (unit_key,)).fetchone()
            if urow is None or urow["current_candidate_sha"] != candidate_sha:
                raise AutopilotError(f"Review waiver for {candidate_sha} is not the current candidate of {unit_key}")
            vrow = self._conn.execute(
                "SELECT exit_code, claim_epoch FROM verify_receipts WHERE unit_key = ? AND candidate_sha = ?", (unit_key, candidate_sha)
            ).fetchone()
            if vrow is None or int(vrow["exit_code"]) != 0 or vrow["claim_epoch"] is None or int(vrow["claim_epoch"]) != int(claim_epoch):
                raise AutopilotError(f"Review waiver needs a passing verify receipt for ({unit_key}, {candidate_sha}) on this claim")
            self._conn.execute(
                "INSERT OR IGNORE INTO review_waivers(unit_key, candidate_sha, claim_epoch, defect_count, reason, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (unit_key, candidate_sha, int(claim_epoch), int(defect_count), str(reason)[:400], now_iso()),
            )

    def _verify_publish_receipts_in_tx(
        self,
        unit_key: str,
        candidate_sha: str,
        *,
        claim_epoch: int,
        expected_attempt_id: str | None = None,
        op_type: str | None = None,
    ) -> str | None:
        if claim_epoch is None or isinstance(claim_epoch, bool):
            raise AutopilotError(
                f"Cannot verify publish receipts for ({unit_key}, {candidate_sha}) without explicit claim_epoch"
            )
        claim_epoch_int = int(claim_epoch)
        crow = self._conn.execute(
            "SELECT * FROM run_claims WHERE claim_epoch = ? AND unit_key = ? AND state = 'active'",
            (claim_epoch_int, unit_key),
        ).fetchone()
        if crow is None:
            raise AutopilotError(f"Inactive or mismatched claim_epoch={claim_epoch_int} for ({unit_key}, {candidate_sha})")
        if not POLICY_MANIFEST["chef_pipeline"]["publish_requires_current_candidate_verify_and_review_receipts"]:
            return None
        vrow = self._conn.execute(
            "SELECT exit_code, claim_epoch FROM verify_receipts WHERE unit_key = ? AND candidate_sha = ?",
            (unit_key, candidate_sha),
        ).fetchone()
        if vrow is None or int(vrow["exit_code"]) != 0:
            raise AutopilotError(
                f"Missing passing verify_receipts for ({unit_key}, {candidate_sha})"
            )
        if vrow["claim_epoch"] is None or int(vrow["claim_epoch"]) != claim_epoch_int:
            raise AutopilotError(
                f"Verify receipt for ({unit_key}, {candidate_sha}) belongs to claim_epoch={vrow['claim_epoch']!r} != active {claim_epoch_int}"
            )

        # Draft-only waiver: the candidate passed the verify gate but the referees left a few defects. It may be pushed and opened
        # as a Draft; every other candidate-bound action (ready, enqueue, merge) falls through to the real approval check below.
        if op_type in ("push_branch", "create_draft_pr"):
            wrow = self._conn.execute(
                "SELECT 1 FROM review_waivers WHERE unit_key = ? AND candidate_sha = ? AND claim_epoch = ?",
                (unit_key, candidate_sha, claim_epoch_int),
            ).fetchone()
            if wrow is not None:
                return f"waiver:{claim_epoch_int}"

        frozen_writer, frozen_refs = self._parse_claim_frozen_families(crow)

        # If ANY review_attempts exist for this `(unit_key, candidate_sha)` (on ANY claim!), attempt-bound
        # authorization is strictly mandatory (NEVER fall back to legacy cross-claim receipt queries!).
        has_attempts = bool(
            self._conn.execute(
                "SELECT 1 FROM review_attempts WHERE unit_key = ? AND candidate_sha = ? LIMIT 1",
                (unit_key, candidate_sha),
            ).fetchone()
        )
        urow = self._conn.execute(
            "SELECT current_approved_attempt_id FROM work_units WHERE unit_key = ?",
            (unit_key,),
        ).fetchone()
        cur_att_id = str(urow["current_approved_attempt_id"] or "") if urow else ""

        if has_attempts or expected_attempt_id or cur_att_id:
            target_att_id = str(expected_attempt_id or cur_att_id)
            if not target_att_id or cur_att_id != target_att_id:
                raise AutopilotError(
                    f"Missing or invalidated approved review_attempt for ({unit_key}, {candidate_sha})"
                )
            att = self._conn.execute(
                "SELECT * FROM review_attempts WHERE attempt_id = ?",
                (target_att_id,),
            ).fetchone()
            if (
                att is None
                or att["state"] != "approved"
                or str(att["unit_key"]) != unit_key
                or str(att["candidate_sha"]) != candidate_sha
                or int(att["claim_epoch"]) != claim_epoch_int
            ):
                raise AutopilotError(
                    f"Approved review_attempt {target_att_id!r} invalid or mismatched for ({unit_key}, {candidate_sha})"
                )
            att_writer = str(att["writer_family"])
            att_req_refs = tuple(json.loads(str(att["required_referees_json"])))
            allow_single_draft = (frozen_refs == (frozen_writer,)) and (op_type in ("push_branch", "create_draft_pr"))
            if not att_req_refs or att_writer not in VALID_MODEL_FAMILIES or (
                att_writer in att_req_refs and not (allow_single_draft and att_req_refs == (att_writer,))
            ):
                raise AutopilotError(f"Corrupt review_attempt {target_att_id!r} family binding")
            if frozen_writer and att_writer != frozen_writer:
                raise AutopilotError(
                    f"Review attempt writer {att_writer!r} mismatches frozen claim writer {frozen_writer!r}"
                )
            if frozen_refs and (not set(frozen_refs).issubset(set(att_req_refs)) or len(set(att_req_refs)) != len(att_req_refs)):
                raise AutopilotError(
                    f"Review attempt referees {list(att_req_refs)} missing frozen claim referees {list(frozen_refs)}"
                )
            rrows = self._conn.execute(
                """
                SELECT unit_key, candidate_sha, claim_epoch, writer_family, referee_family, verdict, defect_count
                FROM review_receipts
                WHERE attempt_id = ?
                """,
                (target_att_id,),
            ).fetchall()
            if len(rrows) != len(att_req_refs):
                raise AutopilotError(
                    f"Incomplete referee consensus on attempt {target_att_id!r}: {len(rrows)}/{len(att_req_refs)} receipts"
                )
            seen_refs: set[str] = set()
            att_ce = int(att["claim_epoch"])
            for r in rrows:
                if (
                    str(r["unit_key"]) != unit_key
                    or str(r["candidate_sha"]) != candidate_sha
                    or r["claim_epoch"] is None
                    or int(r["claim_epoch"]) != att_ce
                    or int(r["claim_epoch"]) != claim_epoch_int
                    or str(r["writer_family"]) != att_writer
                    or (str(r["referee_family"]) == str(r["writer_family"]) and not (allow_single_draft and att_req_refs == (att_writer,)))
                    or str(r["verdict"]) != "APPROVE"
                    or int(r["defect_count"]) != 0
                ):
                    raise AutopilotError(
                        f"Review receipt on attempt {target_att_id!r} failed cross-family APPROVE consensus check"
                    )
                seen_refs.add(str(r["referee_family"]))
            if seen_refs != set(att_req_refs):
                raise AutopilotError(
                    f"Referee consensus mismatch on attempt {target_att_id!r}: got {sorted(seen_refs)}, required {sorted(att_req_refs)}"
                )
            return target_att_id

        # Legacy direct-DB path ONLY when ZERO `review_attempts` exist anywhere on `(unit_key, candidate_sha)`:
        # Strictly require un-attempted (`attempt_id = ''`) rows explicitly bound to THIS `claim_epoch`
        # (NULL/unattributed migrated rows from pre-v17 DBs are audit-only and NEVER authorize publish!).
        if claim_epoch is None:
            raise AutopilotError(
                f"Cannot verify publish receipts for ({unit_key}, {candidate_sha}) without explicit claim_epoch"
            )
        max_r_row = self._conn.execute(
            """
            SELECT MAX(round_index) AS m
            FROM review_receipts
            WHERE unit_key = ? AND candidate_sha = ? AND attempt_id = '' AND claim_epoch = ?
            """,
            (unit_key, candidate_sha, int(claim_epoch)),
        ).fetchone()
        if max_r_row is None or max_r_row["m"] is None:
            raise AutopilotError(
                f"Missing cross-family APPROVE review_receipts for ({unit_key}, {candidate_sha}, claim_epoch={claim_epoch})"
            )
        latest_r = int(max_r_row["m"])
        rrows = self._conn.execute(
            """
            SELECT writer_family, referee_family, verdict, defect_count
            FROM review_receipts
            WHERE unit_key = ? AND candidate_sha = ? AND round_index = ? AND attempt_id = '' AND claim_epoch = ?
            """,
            (unit_key, candidate_sha, latest_r, int(claim_epoch)),
        ).fetchall()
        if not rrows:
            raise AutopilotError(
                f"Missing cross-family APPROVE review_receipts for ({unit_key}, {candidate_sha})"
            )
        seen_legacy_refs: set[str] = set()
        for r in rrows:
            wf = str(r["writer_family"])
            rf = str(r["referee_family"])
            if (
                wf not in VALID_MODEL_FAMILIES
                or rf not in VALID_MODEL_FAMILIES
                or wf == rf
                or (frozen_writer and wf != frozen_writer)
                or str(r["verdict"]) != "APPROVE"
                or int(r["defect_count"]) != 0
            ):
                raise AutopilotError(
                    f"Latest review round {latest_r} for ({unit_key}, {candidate_sha}) failed cross-family APPROVE check"
                )
            seen_legacy_refs.add(rf)
        if frozen_refs and (seen_legacy_refs != set(frozen_refs) or len(rrows) != len(frozen_refs)):
            raise AutopilotError(
                f"Latest review round {latest_r} for ({unit_key}, {candidate_sha}) missing frozen referees: got {sorted(seen_legacy_refs)}, required {sorted(frozen_refs)}"
            )
        return None

    def get_op(self, op_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM external_ops WHERE op_id = ?", (op_id,)).fetchone()
            return dict(row) if row else None

    def get_unit(self, unit_key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM work_units WHERE unit_key = ?", (unit_key,)).fetchone()
            return dict(row) if row else None

    def get_claim(self, claim_epoch: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM run_claims WHERE claim_epoch = ?", (claim_epoch,)).fetchone()
            return dict(row) if row else None

    def list_ops_for_scope(self, unit_key: str) -> list[dict[str, Any]]:
        with self._lock:
            scope = self.resolve_unit_scope_and_pending(unit_key)
            u_marks = ",".join("?" for _ in scope.scope_units)
            rows = self._conn.execute(
                f"""
                SELECT * FROM external_ops
                WHERE unit_key IN ({u_marks}) OR (? IS NOT NULL AND pr_id = ?)
                ORDER BY op_seq ASC
                """,
                (*scope.scope_units, scope.eff_pr_id, scope.eff_pr_id),
            ).fetchall()
            return [dict(r) for r in rows]

    def record_pitfall(
        self, *, project_id: str, target_area: str, symptom: str, rule_text: str, corroborated: bool = True
    ) -> dict[str, Any]:
        import hashlib as _hl
        from .models import normalize_rule_fingerprint, normalize_target_area

        max_len = int(POLICY_MANIFEST["chef_pipeline"]["max_pitfall_rule_chars"])
        norm_area = normalize_target_area(target_area, paths=[symptom, rule_text])
        clean_rule = " ".join(rule_text.split())[:max_len]
        clean_symptom = " ".join(symptom.split())[:max_len]
        rule_fp = normalize_rule_fingerprint(clean_rule)
        sig = _hl.sha256(f"{project_id}|{norm_area}|{rule_fp}".encode("utf-8")).hexdigest()[:16]
        c_inc = 1 if corroborated else 0
        with self.immediate_tx():
            ts = now_iso()
            row = self._conn.execute("SELECT hits, corroborated, corroborated_hits FROM pitfalls WHERE sig = ?", (sig,)).fetchone()
            if row is None:
                self._conn.execute(
                    "INSERT INTO pitfalls(sig, project_id, target_area, symptom, rule_text, hits, corroborated, corroborated_hits, status, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, 1, ?, ?, 'advisory', ?, ?)",
                    (sig, project_id, norm_area, clean_symptom, clean_rule, c_inc, c_inc, ts, ts),
                )
            else:
                new_c = 1 if (int(row["corroborated"] or 0) or c_inc) else 0
                self._conn.execute(
                    "UPDATE pitfalls SET hits = hits + 1, corroborated = ?, corroborated_hits = COALESCE(corroborated_hits, 0) + ?, updated_at = ? WHERE sig = ?",
                    (new_c, c_inc, ts, sig),
                )
            out = self._conn.execute("SELECT * FROM pitfalls WHERE sig = ?", (sig,)).fetchone()
            assert out is not None
            return dict(out)

    def record_delegated_telemetry(
        self,
        *,
        claim_epoch: int,
        unit_key: str,
        project_id: str,
        telemetry: dict[str, Any],
        default_status: str = "ok",
    ) -> bool:
        """Safely ingest a delegated runner's JSON telemetry receipt into `turn_usage_ledger`."""
        if not isinstance(telemetry, dict):
            return False

        def _nonneg_int(val: Any) -> int:
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                return 0
            return min(val, (1 << 63) - 1)

        fam = str(telemetry.get("writer_family") or telemetry.get("family") or "delegated").strip() or "delegated"
        model = str(telemetry.get("model") or "unknown").strip() or "unknown"
        status = str(telemetry.get("status") or default_status).strip() or default_status
        in_tok = _nonneg_int(telemetry.get("input_tokens"))
        out_tok = _nonneg_int(telemetry.get("output_tokens"))
        cr_tok = _nonneg_int(telemetry.get("cache_read_tokens"))
        cw_tok = _nonneg_int(telemetry.get("cache_write_tokens"))
        th_tok = _nonneg_int(telemetry.get("thinking_tokens"))
        usage_known = bool(
            telemetry.get("usage_known")
            or any(v > 0 for v in (in_tok, out_tok, cr_tok, cw_tok, th_tok))
        )
        raw_cost = telemetry.get("cost_usd")
        cost_usd = (
            float(raw_cost)
            if (raw_cost is not None and not isinstance(raw_cost, bool) and isinstance(raw_cost, (int, float)) and math.isfinite(float(raw_cost)) and float(raw_cost) >= 0.0)
            else None
        )
        cost_known = bool(telemetry.get("cost_known")) if "cost_known" in telemetry else (cost_usd is not None)
        self.record_turn_usage(
            turn_id=f"delegated-{int(claim_epoch)}",
            claim_epoch=int(claim_epoch),
            unit_key=str(unit_key),
            project_id=str(project_id),
            role="delegated_writer",
            family=fam,
            model=model,
            status=status,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cache_read_tokens=cr_tok,
            cache_write_tokens=cw_tok,
            thinking_tokens=th_tok,
            cost_usd=cost_usd,
            cost_known=cost_known,
            usage_known=usage_known,
        )
        # Also ingest optional per-referee turn telemetry emitted by multi-family delegated runners.
        ref_turns = telemetry.get("referee_turns")
        if isinstance(ref_turns, list):
            for idx, rt in enumerate(ref_turns[:16]):
                if not isinstance(rt, dict):
                    continue
                r_fam = str(rt.get("family") or rt.get("referee_family") or "referee").strip() or "referee"
                r_mod = str(rt.get("model") or "unknown").strip() or "unknown"
                r_st = str(rt.get("status") or "ok").strip() or "ok"
                r_in = _nonneg_int(rt.get("input_tokens"))
                r_out = _nonneg_int(rt.get("output_tokens"))
                r_cr = _nonneg_int(rt.get("cache_read_tokens"))
                r_cw = _nonneg_int(rt.get("cache_write_tokens"))
                r_th = _nonneg_int(rt.get("thinking_tokens"))
                r_uk = bool(rt.get("usage_known") or any(v > 0 for v in (r_in, r_out, r_cr, r_cw, r_th)))
                r_rc = rt.get("cost_usd")
                r_cost = (
                    float(r_rc)
                    if (r_rc is not None and not isinstance(r_rc, bool) and isinstance(r_rc, (int, float)) and math.isfinite(float(r_rc)) and float(r_rc) >= 0.0)
                    else None
                )
                r_ck = bool(rt.get("cost_known")) if "cost_known" in rt else (r_cost is not None)
                self.record_turn_usage(
                    turn_id=f"delegated-{int(claim_epoch)}-ref-{idx}-{r_fam}",
                    claim_epoch=int(claim_epoch),
                    unit_key=str(unit_key),
                    project_id=str(project_id),
                    role=str(rt.get("role") or "delegated_referee"),
                    family=r_fam,
                    model=r_mod,
                    status=r_st,
                    input_tokens=r_in,
                    output_tokens=r_out,
                    cache_read_tokens=r_cr,
                    cache_write_tokens=r_cw,
                    thinking_tokens=r_th,
                    cost_usd=r_cost,
                    cost_known=r_ck,
                    usage_known=r_uk,
                )
        return True

    def _has_evolution_table(self) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'evolution_experiments'"
        ).fetchone()
        return row is not None

    def list_evolution_experiments(
        self,
        *,
        states: tuple[str, ...] | None = None,
        project_id: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if states:
            clauses.append(f"state IN ({','.join('?' for _ in states)})")
            params.extend(states)
        if project_id:
            clauses.append("project_id = ?")
            params.append(project_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            if not self._has_evolution_table():
                return []
            rows = self._conn.execute(
                f"SELECT * FROM evolution_experiments {where} ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'med' THEN 1 ELSE 2 END, created_at DESC",
                params,
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                for jf in ("evidence_json", "action_payload_json", "rollback_payload_json"):
                    try:
                        d[jf[:-5]] = json.loads(d[jf] or "{}")
                    except json.JSONDecodeError:
                        d[jf[:-5]] = {}
                out.append(d)
            return out

    def get_evolution_experiment(self, exp_id: str) -> dict[str, Any] | None:
        with self._lock:
            if not self._has_evolution_table():
                return None
            r = self._conn.execute("SELECT * FROM evolution_experiments WHERE exp_id = ?", (exp_id,)).fetchone()
            if r is None:
                return None
            d = dict(r)
            for jf in ("evidence_json", "action_payload_json", "rollback_payload_json"):
                try:
                    d[jf[:-5]] = json.loads(d[jf] or "{}")
                except json.JSONDecodeError:
                    d[jf[:-5]] = {}
            return d

    def upsert_evolution_experiment(
        self,
        *,
        project_id: str,
        kind: str,
        severity: str,
        metric_name: str,
        baseline_value: float,
        summary: str,
        evidence: dict[str, Any],
        action_kind: str,
        action_payload: dict[str, Any],
        expires_at: str,
        cooldown_days: int = 7,
        now_str: str | None = None,
    ) -> dict[str, Any] | None:
        """Insert or refresh an open `proposed` experiment for `(project_id, kind)` (preserves `applied`, respects cooldown after `dismissed`/`rolled_back`)."""
        ts = now_str or now_iso()
        with self.immediate_tx():
            active = self._conn.execute(
                "SELECT * FROM evolution_experiments WHERE project_id = ? AND kind = ? AND state IN ('proposed', 'applied') ORDER BY created_at DESC LIMIT 1",
                (project_id, kind),
            ).fetchone()
            if active is not None:
                if active["state"] == "applied":
                    self._conn.execute(
                        "UPDATE evolution_experiments SET latest_value = ?, evidence_json = ?, updated_at = ? WHERE exp_id = ?",
                        (float(baseline_value), json.dumps(evidence, ensure_ascii=False), ts, active["exp_id"]),
                    )
                else:
                    self._conn.execute(
                        """
                        UPDATE evolution_experiments
                        SET severity = ?, baseline_value = ?, latest_value = ?, summary = ?,
                            evidence_json = ?, action_kind = ?, action_payload_json = ?,
                            expires_at = ?, updated_at = ?
                        WHERE exp_id = ?
                        """,
                        (
                            severity,
                            float(baseline_value),
                            float(baseline_value),
                            summary,
                            json.dumps(evidence, ensure_ascii=False),
                            action_kind,
                            json.dumps(action_payload, ensure_ascii=False),
                            expires_at,
                            ts,
                            active["exp_id"],
                        ),
                    )
                exp_id = str(active["exp_id"])
            else:
                # Respect cooldown after a recent human dismissal or auto-rollback for the same (project_id, kind).
                recent_cooled = self._conn.execute(
                    "SELECT settled_at FROM evolution_experiments WHERE project_id = ? AND kind = ? AND state IN ('dismissed', 'rolled_back') ORDER BY settled_at DESC LIMIT 1",
                    (project_id, kind),
                ).fetchone()
                if recent_cooled is not None and recent_cooled["settled_at"]:
                    try:
                        now_dt = dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
                        set_dt = dt.datetime.fromisoformat(str(recent_cooled["settled_at"]).replace("Z", "+00:00"))
                        if (now_dt - set_dt).total_seconds() < max(1, int(cooldown_days)) * 86400:
                            return None
                    except ValueError:
                        pass
                exp_id = f"exp-{uuid.uuid4().hex[:12]}"
                self._conn.execute(
                    """
                    INSERT INTO evolution_experiments(
                        exp_id, project_id, kind, severity, metric_name, baseline_value, latest_value,
                        summary, evidence_json, action_kind, action_payload_json, rollback_payload_json,
                        state, expires_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', 'proposed', ?, ?, ?)
                    """,
                    (
                        exp_id,
                        project_id,
                        kind,
                        severity,
                        metric_name,
                        float(baseline_value),
                        float(baseline_value),
                        summary,
                        json.dumps(evidence, ensure_ascii=False),
                        action_kind,
                        json.dumps(action_payload, ensure_ascii=False),
                        expires_at,
                        ts,
                        ts,
                    ),
                )
        return self.get_evolution_experiment(exp_id)

    def update_evolution_experiment(
        self,
        exp_id: str,
        *,
        state: str,
        expected_states: tuple[str, ...] | None = None,
        latest_value: float | None = None,
        review_after: str | None = None,
        rollback_payload: dict[str, Any] | None = None,
        settled_at: str | None = None,
        now_str: str | None = None,
    ) -> dict[str, Any]:
        ts = now_str or now_iso()
        with self.immediate_tx():
            row = self._conn.execute("SELECT * FROM evolution_experiments WHERE exp_id = ?", (exp_id,)).fetchone()
            if row is None:
                raise AutopilotError(f"Unknown evolution experiment: {exp_id}")
            if expected_states is not None and str(row["state"]) not in expected_states:
                raise AutopilotError(
                    f"Experiment {exp_id} transition to {state!r} rejected: current state is {row['state']!r}, expected one of {expected_states}"
                )
            rb_json = (
                json.dumps(rollback_payload, ensure_ascii=False)
                if rollback_payload is not None
                else str(row["rollback_payload_json"] or "{}")
            )
            lv = float(latest_value) if latest_value is not None else row["latest_value"]
            ra = review_after if review_after is not None else row["review_after"]
            sa = settled_at if settled_at is not None else row["settled_at"]
            self._conn.execute(
                """
                UPDATE evolution_experiments
                SET state = ?, latest_value = ?, review_after = ?, rollback_payload_json = ?,
                    settled_at = ?, updated_at = ?
                WHERE exp_id = ?
                """,
                (state, lv, ra, rb_json, sa, ts, exp_id),
            )
        res = self.get_evolution_experiment(exp_id)
        assert res is not None
        return res

    def approve_concurrency_promotion(
        self,
        project_id: str,
        *,
        force: bool = False,
        target_cap: int | None = None,
    ) -> int:
        steps = POLICY_MANIFEST["chef_pipeline"]["staircase_concurrency_steps"]
        min_clean = int(POLICY_MANIFEST["chef_pipeline"]["staircase_min_clean_runs"])
        with self.immediate_tx():
            row = self._conn.execute("SELECT * FROM projects WHERE project_id = ?", (project_id,)).fetchone()
            if row is None:
                raise AutopilotError(f"Unknown project_id: {project_id}")
            if target_cap is not None and not force:
                raise AutopilotError("Explicit target concurrency override requires --force")
            if not force and int(row["clean_matured_runs"]) < min_clean:
                raise AutopilotError(
                    f"Project {project_id} has {row['clean_matured_runs']}/{min_clean} 48h-matured clean runs"
                )
            if target_cap is not None:
                if int(target_cap) not in steps:
                    raise AutopilotError(f"Invalid target concurrency {target_cap}; allowed steps: {steps}")
                next_idx = steps.index(int(target_cap))
                new_cap = int(target_cap)
            else:
                next_idx = min(int(row["current_step_idx"]) + 1, len(steps) - 1)
                new_cap = int(steps[next_idx])
            self._conn.execute(
                "UPDATE projects SET current_step_idx = ?, max_in_progress = ?, clean_matured_runs = 0, updated_at = ? WHERE project_id = ?",
                (next_idx, new_cap, now_iso(), project_id),
            )
            return new_cap

    # --- Schema v19: Crash-safe resume, PR follow-up, and supervised auto-merge helpers ---

    def _table_has_column(self, table: str, column: str) -> bool:
        cols = {str(r["name"]) for r in self._conn.execute(f"PRAGMA table_info({table})").fetchall()}
        return column in cols

    def record_failure_diagnosis(self, unit_key: str, failure_class: str, explanation: str) -> None:
        """Store what the diagnosis found on a still-running unit: the class decides the retry policy when the claim is released, the
        explanation is what the owner reads if it ever becomes an ask. Never overwrites an existing needs-human reason."""
        with self.immediate_tx():
            self._conn.execute(
                """
                UPDATE work_units
                SET failure_class = ?, last_error = ?, updated_at = ?
                WHERE unit_key = ?
                  AND COALESCE(terminal_state, '') != 'needs-human'
                  AND status = 'running'
                """,
                (str(failure_class)[:40], str(explanation)[:500], now_iso(), unit_key),
            )

    def record_unit_last_error_best_effort(self, unit_key: str, error_msg: str) -> None:
        """Record a worker crash error on a running unit without overwriting an existing needs-human reason."""
        with self.immediate_tx():
            self._conn.execute(
                """
                UPDATE work_units
                SET last_error = ?, updated_at = ?
                WHERE unit_key = ?
                  AND COALESCE(terminal_state, '') != 'needs-human'
                  AND status = 'running'
                """,
                (str(error_msg)[:500], now_iso(), unit_key),
            )

    def get_latest_review_defects(self, unit_key: str, candidate_sha: str = "") -> list[dict[str, str]]:
        """Return deduplicated defects from the most recent `revise` review attempt for `unit_key` (preferring `candidate_sha`)."""
        att = None
        if candidate_sha:
            att = self._conn.execute(
                """
                SELECT attempt_id FROM review_attempts
                WHERE unit_key = ? AND candidate_sha = ? AND state = 'revise'
                ORDER BY round_index DESC, created_at DESC LIMIT 1
                """,
                (unit_key, candidate_sha),
            ).fetchone()
            if att is None:
                # A followup candidate that already passed verify_ring has already addressed prior rounds' defects; if its own
                # review crashed before settling, never attach an older candidate's stale defects to it.
                passed_verify = self._conn.execute(
                    "SELECT 1 FROM verify_receipts WHERE unit_key = ? AND candidate_sha = ? AND exit_code = 0 LIMIT 1",
                    (unit_key, candidate_sha),
                ).fetchone()
                if passed_verify is not None:
                    return []
        if att is None:
            att = self._conn.execute(
                """
                SELECT attempt_id FROM review_attempts
                WHERE unit_key = ? AND state = 'revise'
                ORDER BY created_at DESC, round_index DESC LIMIT 1
                """,
                (unit_key,),
            ).fetchone()
        if att is None:
            return []
        rows = self._conn.execute(
            "SELECT defects_json FROM review_receipts WHERE attempt_id = ? AND verdict = 'REVISE'",
            (str(att["attempt_id"]),),
        ).fetchall()
        out: list[dict[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for r in rows:
            try:
                items = json.loads(str(r["defects_json"] or "[]"))
            except json.JSONDecodeError:
                continue
            if not isinstance(items, list):
                continue
            for it in items:
                if not isinstance(it, dict):
                    continue
                loc = str(it.get("location") or "").strip()
                fc = str(it.get("failure_case") or "").strip()
                mf = str(it.get("minimal_fix") or "").strip()
                key = (loc.lower(), fc.lower())
                if loc and fc and key not in seen:
                    seen.add(key)
                    out.append({"location": loc, "failure_case": fc, "minimal_fix": mf})
        return out

    def get_latest_unit_revise_info(self, unit_key: str) -> tuple[str, list[dict[str, str]]]:
        """Return `(candidate_sha, defects)` from the most recent `revise` review attempt on `unit_key` (even if a newer candidate passed verify)."""
        att = self._conn.execute(
            """
            SELECT attempt_id, candidate_sha FROM review_attempts
            WHERE unit_key = ? AND state = 'revise'
            ORDER BY created_at DESC, round_index DESC LIMIT 1
            """,
            (unit_key,),
        ).fetchone()
        if att is None:
            return "", []
        csha = str(att["candidate_sha"] or "")
        rows = self._conn.execute(
            "SELECT defects_json FROM review_receipts WHERE attempt_id = ? AND verdict = 'REVISE'",
            (str(att["attempt_id"]),),
        ).fetchall()
        out: list[dict[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for r in rows:
            try:
                items = json.loads(str(r["defects_json"] or "[]"))
            except json.JSONDecodeError:
                continue
            if not isinstance(items, list):
                continue
            for it in items:
                if not isinstance(it, dict):
                    continue
                loc = str(it.get("location") or "").strip()
                fc = str(it.get("failure_case") or "").strip()
                mf = str(it.get("minimal_fix") or "").strip()
                key = (loc.lower(), fc.lower())
                if loc and fc and key not in seen:
                    seen.add(key)
                    out.append({"location": loc, "failure_case": fc, "minimal_fix": mf})
        return csha, out

    def get_candidate_verify_status(self, unit_key: str, candidate_sha: str) -> int | None:
        """Return latest `exit_code` from `verify_receipts` for `(unit_key, candidate_sha)`, or `None` if unverified."""
        if not candidate_sha:
            return None
        row = self._conn.execute(
            "SELECT exit_code FROM verify_receipts WHERE unit_key = ? AND candidate_sha = ? ORDER BY created_at DESC LIMIT 1",
            (unit_key, candidate_sha),
        ).fetchone()
        return int(row["exit_code"]) if row is not None else None

    def has_approved_review_for_candidate(self, unit_key: str, candidate_sha: str) -> bool:
        """Return True iff `(unit_key, candidate_sha)` has a settled `approved` review_attempt or legacy unanimous `APPROVE` receipt."""
        if not candidate_sha:
            return False
        att = self._conn.execute(
            "SELECT 1 FROM review_attempts WHERE unit_key = ? AND candidate_sha = ? AND state = 'approved' LIMIT 1",
            (unit_key, candidate_sha),
        ).fetchone()
        return att is not None

    def has_inflight_behind_sync_for_project(self, project_id: str) -> bool:
        """Return True when `project_id` already has a unit queued or running a `[BEHIND_BASE_FAST_SYNC` follow-up."""
        row = self._conn.execute(
            """
            SELECT 1 FROM work_units
            WHERE project_id = ?
              AND status IN ('queued', 'running')
              AND COALESCE(pr_feedback_text, '') LIKE '%[BEHIND_BASE_FAST_SYNC%'
            LIMIT 1
            """,
            (project_id,),
        ).fetchone()
        return row is not None

    def list_published_units_for_followup(self, project_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
        """Readonly-safe list of open `published` units with a bound PR eligible for zero-token PR follow-up."""
        if not self._table_has_column("work_units", "pr_followup_cycles"):
            return []
        # Draft PRs parked for a human (recorded high-risk classes) can pile up for days: they sort AFTER every other unit so
        # they can never fill the whole window and starve CI-failure requeues / auto-merges / MERGED detection of newer units.
        risk_last = (
            "CASE WHEN COALESCE(risk_classes_json, '{}') NOT IN ('{}', '') THEN 1 ELSE 0 END ASC, "
            if self._table_has_column("work_units", "risk_classes_json")
            else ""
        )
        rows = self._conn.execute(
            f"""
            SELECT * FROM work_units
            WHERE project_id = ?
              AND status = 'published'
              AND pr_id IS NOT NULL
              AND COALESCE(terminal_state, '') = ''
              AND veto_pending = 0
              AND scope_quarantined = 0
            ORDER BY {risk_last}COALESCE(published_at, updated_at) ASC
            LIMIT ?
            """,
            (project_id, max(1, int(limit))),
        ).fetchall()
        return [dict(r) for r in rows]

    def list_queued_pr_followup_units(self, project_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
        """Readonly-safe list of `queued` units that already have a bound PR (re-queued from CI/conflict/review follow-up)."""
        if not self._table_has_column("work_units", "pr_feedback_text"):
            return []
        now_s = now_iso()
        rows = self._conn.execute(
            """
            SELECT * FROM work_units
            WHERE project_id = ?
              AND status = 'queued'
              AND pr_id IS NOT NULL
              AND COALESCE(terminal_state, '') = ''
              AND veto_pending = 0
              AND scope_quarantined = 0
              AND (waiting_until IS NULL OR waiting_until <= ?)
            ORDER BY updated_at ASC
            LIMIT ?
            """,
            (project_id, now_s, max(1, int(limit))),
        ).fetchall()
        return [dict(r) for r in rows]

    def mark_unit_merged(
        self,
        unit_key: str,
        *,
        merged_at: str | None = None,
        merged_head_oid: str | None = None,
        require_dev_acceptance: bool = False,
    ) -> bool:
        """Conditionally transition a non-vetoed unit once its PR is verified MERGED on GitHub.

        When `require_dev_acceptance=True`, parks the unit in `awaiting_dev_acceptance` until
        host-side batch Dev E2E verification settles it via `settle_dev_acceptance`.
        """
        ts = now_iso()
        eff_merged_at = str(merged_at or "").strip() or ts
        next_status = "awaiting_dev_acceptance" if require_dev_acceptance else "done"
        next_terminal = "" if require_dev_acceptance else "done"
        with self.immediate_tx():
            cur = self._conn.execute(
                """
                UPDATE work_units
                SET status = ?,
                    terminal_state = ?,
                    pr_feedback_text = NULL,
                    merged_at = COALESCE(merged_at, ?),
                    merged_head_oid = COALESCE(?, merged_head_oid),
                    updated_at = ?
                WHERE unit_key = ?
                  AND veto_pending = 0
                  AND scope_quarantined = 0
                  AND status IN ('published', 'queued')
                  AND COALESCE(terminal_state, '') = ''
                """,
                (next_status, next_terminal, eff_merged_at, merged_head_oid, ts, unit_key),
            )
            return cur.rowcount == 1

    def list_units_awaiting_dev_acceptance(self, project_id: str, *, limit: int = 50) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT * FROM work_units
            WHERE project_id = ?
              AND status = 'awaiting_dev_acceptance'
              AND veto_pending = 0
              AND scope_quarantined = 0
            ORDER BY merged_at ASC, updated_at ASC
            LIMIT ?
            """,
            (project_id, max(1, int(limit))),
        ).fetchall()
        return [dict(r) for r in rows]

    def settle_dev_acceptance(self, unit_key: str, *, passed: bool, note: str = "") -> bool:
        """Settle a merged unit after host-side live Dev acceptance (`done` on pass, `needs-human` on failure)."""
        from .models import sanitize_terminal_text

        ts = now_iso()
        clean_note = sanitize_terminal_text(note, 500)
        with self.immediate_tx():
            if passed:
                cur = self._conn.execute(
                    """
                    UPDATE work_units
                    SET status = 'done',
                        terminal_state = 'done',
                        last_error = NULL,
                        updated_at = ?
                    WHERE unit_key = ?
                      AND status = 'awaiting_dev_acceptance'
                      AND veto_pending = 0
                    """,
                    (ts, unit_key),
                )
            else:
                cur = self._conn.execute(
                    """
                    UPDATE work_units
                    SET status = 'paused',
                        terminal_state = 'needs-human',
                        pause_reason_kind = 'non_veto_escalation',
                        last_error = ?,
                        updated_at = ?
                    WHERE unit_key = ?
                      AND status = 'awaiting_dev_acceptance'
                    """,
                    (f"Dev live acceptance failed: {clean_note or 'verify-dev exited non-zero'}", ts, unit_key),
                )
                if cur.rowcount == 1:
                    self._conn.execute(
                        "INSERT INTO autopilot_events(ts, kind, unit_key, detail) VALUES (?, 'acceptance_failed', ?, ?)",
                        (ts, unit_key, clean_note[:400]),
                    )
            return cur.rowcount == 1

    def settle_dev_acceptance_autonomously(self, unit_key: str, *, note: str, max_attempts: int = 3) -> dict[str, Any]:
        """Failed post-merge Dev acceptance without a human gate: retry, then record the failure and stop on the agent's own decision.

        The final failure is an immutable EVENT (counted by the brake/digest even after a later resume) and the unit is parked as
        `auto_exhausted` keeping `merged_at`, so `agent-autopilot resume` returns it to `awaiting_dev_acceptance`. Nothing waits on a
        person: the failure receipt is already on the issue and the issue stays open. Attempts are counted in `failure_streak`.
        """
        from .models import sanitize_terminal_text

        clean = sanitize_terminal_text(note, 400)
        with self.immediate_tx():
            row = self._conn.execute(
                "SELECT failure_streak FROM work_units WHERE unit_key = ? AND status = 'awaiting_dev_acceptance'", (unit_key,)
            ).fetchone()
            if not row:
                return {"action": "noop"}
            attempt = int(row["failure_streak"]) + 1
            ts = now_iso()
            if attempt < int(max_attempts):
                self._conn.execute(
                    "UPDATE work_units SET failure_streak = ?, last_error = ?, updated_at = ? WHERE unit_key = ?",
                    (attempt, f"Dev acceptance attempt {attempt} failed: {clean}", ts, unit_key),
                )
                return {"action": "retry", "attempt": attempt}
            self._conn.execute(
                """
                UPDATE work_units SET status = 'paused', terminal_state = 'needs-human', pause_reason_kind = 'auto_exhausted',
                    failure_streak = 0, last_error = ?, paused_at = ?, updated_at = ? WHERE unit_key = ?
                """,
                (f"Dev acceptance failed after {attempt} attempts (autopilot stopped on its own; issue left open): {clean}"[:480], ts, ts, unit_key),
            )
            self._conn.execute(
                "INSERT INTO autopilot_events(ts, kind, unit_key, detail) VALUES (?, 'acceptance_failed', ?, ?)", (ts, unit_key, clean[:400])
            )
            return {"action": "recorded", "attempt": attempt}

    def requeue_unit_for_pr_followup(
        self,
        unit_key: str,
        *,
        expected_candidate_sha: str,
        feedback_text: str,
        watermark: str,
        max_cycles: int = 3,
        count_against_budget: bool = True,
    ) -> str:
        """Conditionally re-queue a published unit for PR follow-up (`requeued` | `exhausted` | `stale`)."""
        ts = now_iso()
        clean_fb = str(feedback_text or "")[:4000]
        clean_wm = str(watermark or "")[:240]
        with self.immediate_tx():
            urow = self._conn.execute("SELECT * FROM work_units WHERE unit_key = ?", (unit_key,)).fetchone()
            if (
                urow is None
                or urow["status"] != "published"
                or int(urow["veto_pending"]) != 0
                or int(urow["scope_quarantined"]) != 0
                or str(urow["terminal_state"] or "") != ""
                or str(urow["current_candidate_sha"] or "") != expected_candidate_sha
            ):
                return "stale"
            if clean_wm and str(urow["pr_feedback_watermark"] or "") == clean_wm:
                return "duplicate_watermark"
            cycles = int(urow["pr_followup_cycles"] or 0)
            if count_against_budget and cycles >= max(1, int(max_cycles)):
                self._conn.execute(
                    """
                    UPDATE work_units
                    SET status = 'paused',
                        terminal_state = 'needs-human',
                        pause_reason_kind = 'non_veto_escalation',
                        last_error = ?,
                        updated_at = ?
                    WHERE unit_key = ?
                      AND status = 'published'
                      AND veto_pending = 0
                      AND current_candidate_sha = ?
                    """,
                    (f"PR follow-up exhausted after {cycles} cycles: {clean_fb[:200]}", ts, unit_key, expected_candidate_sha),
                )
                return "exhausted"
            cycle_inc = 1 if count_against_budget else 0
            cur = self._conn.execute(
                """
                UPDATE work_units
                SET status = 'queued',
                    pr_followup_cycles = pr_followup_cycles + ?,
                    pr_feedback_text = ?,
                    pr_feedback_watermark = ?,
                    review_rounds_used = 0,
                    current_approved_attempt_id = NULL,
                    waiting_until = NULL,
                    failure_streak = 0,
                    updated_at = ?
                WHERE unit_key = ?
                  AND status = 'published'
                  AND veto_pending = 0
                  AND scope_quarantined = 0
                  AND current_candidate_sha = ?
                """,
                (cycle_inc, clean_fb, clean_wm, ts, unit_key, expected_candidate_sha),
            )
            return "requeued" if cur.rowcount == 1 else "stale"

    def mark_published_unit_done_if_unchanged(
        self,
        unit_key: str,
        *,
        expected_candidate_sha: str,
        expected_pr_id: str,
    ) -> bool:
        """Atomically settle a published unit to `done` (e.g. its PR and GitHub issue are both closed)
        only if no concurrent veto, quarantine, pending external op, PR swap, or new candidate arrived."""
        ts = now_iso()
        with self.immediate_tx():
            scope = self.resolve_unit_scope_and_pending(unit_key, pr_id=expected_pr_id)
            if scope.any_veto != 0 or scope.pending_cnt != 0:
                return False
            cur = self._conn.execute(
                """
                UPDATE work_units
                SET status = 'done',
                    terminal_state = 'done',
                    failure_streak = 0,
                    updated_at = ?
                WHERE unit_key = ?
                  AND status = 'published'
                  AND pr_id = ?
                  AND current_candidate_sha = ?
                  AND veto_pending = 0
                  AND scope_quarantined = 0
                  AND COALESCE(terminal_state, '') = ''
                """,
                (ts, unit_key, expected_pr_id, expected_candidate_sha),
            )
            return cur.rowcount == 1

    def mark_published_unit_needs_human_if_unchanged(
        self,
        unit_key: str,
        *,
        expected_candidate_sha: str,
        reason: str,
    ) -> bool:
        """Conditionally escalate a published unit without clobbering a concurrent veto or new candidate."""
        ts = now_iso()
        with self.immediate_tx():
            cur = self._conn.execute(
                """
                UPDATE work_units
                SET status = 'paused',
                    terminal_state = 'needs-human',
                    pause_reason_kind = 'non_veto_escalation',
                    last_error = ?,
                    updated_at = ?
                WHERE unit_key = ?
                  AND status = 'published'
                  AND veto_pending = 0
                  AND scope_quarantined = 0
                  AND COALESCE(terminal_state, '') = ''
                  AND current_candidate_sha = ?
                """,
                (str(reason)[:500], ts, unit_key, expected_candidate_sha),
            )
            return cur.rowcount == 1

    def _verify_supervisor_merge_receipts_in_tx(
        self,
        *,
        unit_key: str,
        eff_pr_id: str | None,
        candidate_sha: str,
        expected_attempt_id: str | None,
        live_cfg_tier: str,
        live_merge_paths: tuple[str, ...],
        live_base_ref: str,
        live_merge_method: str,
        max_changed_files: int | None = None,
        max_diff_lines: int | None = None,
    ) -> str:
        """Claim-independent transactional verification before supervised auto-merge.

        Enforces:
        - unit is published, un-vetoed, un-quarantined, non-terminal
        - current_candidate_sha == last_confirmed_head_oid == candidate_sha
        - approved review_attempt & passing verify_receipt bound to the same publish claim
        - zero approved protected paths (migrations NEVER auto-merge)
        - effective tier = min(publish_claim_tier, live_cfg_tier) in ('T3', 'T4')
        - publish claim base_ref and merge_method match live config
        - non-null PR size metrics within limits
        - succeeded_verified mark_pr_ready for (unit_key, eff_pr_id, candidate_sha)
        - T3: touched paths match BOTH frozen and live merge_paths
        """
        tier_rank = {"T1": 1, "T2": 2, "T3": 3, "T4": 4}
        if not eff_pr_id or not candidate_sha:
            raise AutopilotError("supervisor_merge requires non-empty eff_pr_id and candidate_sha")
        urow = self._conn.execute("SELECT * FROM work_units WHERE unit_key = ?", (unit_key,)).fetchone()
        if (
            urow is None
            or urow["status"] != "published"
            or int(urow["veto_pending"]) != 0
            or int(urow["scope_quarantined"]) != 0
            or str(urow["terminal_state"] or "") != ""
        ):
            raise AutopilotError(f"Unit {unit_key} is not eligible for supervisor_merge")
        if str(urow["current_candidate_sha"] or "") != candidate_sha:
            raise AutopilotError("candidate_sha does not match work_units.current_candidate_sha")
        if str(urow["last_confirmed_head_oid"] or "") != candidate_sha:
            raise AutopilotError("last_confirmed_head_oid does not match candidate_sha")

        target_att_id = str(expected_attempt_id or urow["current_approved_attempt_id"] or "")
        if not target_att_id or str(urow["current_approved_attempt_id"] or "") != target_att_id:
            raise AutopilotError(f"Missing approved review_attempt for supervisor_merge ({unit_key})")
        att = self._conn.execute("SELECT * FROM review_attempts WHERE attempt_id = ?", (target_att_id,)).fetchone()
        if (
            att is None
            or att["state"] != "approved"
            or str(att["unit_key"]) != unit_key
            or str(att["candidate_sha"]) != candidate_sha
        ):
            raise AutopilotError(f"Approved review_attempt {target_att_id!r} invalid for supervisor_merge")
        att_claim_epoch = int(att["claim_epoch"])
        pub_claim = self._conn.execute(
            "SELECT * FROM run_claims WHERE claim_epoch = ? AND unit_key = ?",
            (att_claim_epoch, unit_key),
        ).fetchone()
        if pub_claim is None:
            raise AutopilotError(f"Publish claim_epoch={att_claim_epoch} missing for {unit_key}")
        frozen_prot = json.loads(str(pub_claim["frozen_approved_protected_paths_json"] or "[]"))
        if frozen_prot:
            raise AutopilotError("Units with approved protected paths (e.g. migrations) NEVER auto-merge")
        if str(pub_claim["authorized_base_ref"] or "") != str(live_base_ref or ""):
            raise AutopilotError(
                f"authorized_base_ref drift: claim={pub_claim['authorized_base_ref']!r} != live={live_base_ref!r}"
            )
        if str(pub_claim["merge_method"] or "").upper() != str(live_merge_method or "").upper():
            raise AutopilotError(
                f"merge_method drift: claim={pub_claim['merge_method']!r} != live={live_merge_method!r}"
            )
        frozen_tier = str(pub_claim["effective_tier"] or "T1")
        min_rank = min(tier_rank.get(frozen_tier, 1), tier_rank.get(str(live_cfg_tier or "T1"), 1))
        eff_tier = {1: "T1", 2: "T2", 3: "T3", 4: "T4"}[min_rank]
        if eff_tier not in ("T3", "T4"):
            raise AutopilotError(
                f"Effective tier min(frozen={frozen_tier}, live={live_cfg_tier})={eff_tier} does not allow auto-merge"
            )

        att_writer = str(att["writer_family"])
        att_req_refs = tuple(json.loads(str(att["required_referees_json"] or "[]")))
        if not att_req_refs or att_writer not in VALID_MODEL_FAMILIES or att_writer in att_req_refs:
            raise AutopilotError(f"Invalid review_attempt {target_att_id!r} family binding")
        rrows = self._conn.execute(
            """
            SELECT referee_family, verdict, defect_count FROM review_receipts
            WHERE attempt_id = ? AND unit_key = ? AND candidate_sha = ?
            """,
            (target_att_id, unit_key, candidate_sha),
        ).fetchall()
        approvers = {
            str(r["referee_family"])
            for r in rrows
            if str(r["verdict"]) == "APPROVE" and int(r["defect_count"]) == 0
        }
        if not set(att_req_refs).issubset(approvers):
            raise AutopilotError(f"Unanimous referee approval missing for attempt {target_att_id!r}")

        vrow = self._conn.execute(
            "SELECT * FROM verify_receipts WHERE unit_key = ? AND candidate_sha = ?",
            (unit_key, candidate_sha),
        ).fetchone()
        if vrow is None or int(vrow["exit_code"]) != 0 or vrow["claim_epoch"] is None or int(vrow["claim_epoch"]) != att_claim_epoch:
            raise AutopilotError(f"Passing verify_receipt bound to publish claim missing for ({unit_key}, {candidate_sha})")

        cf_cnt = vrow["changed_files_count"] if "changed_files_count" in vrow.keys() else None
        dl_cnt = vrow["diff_lines_count"] if "diff_lines_count" in vrow.keys() else None
        if cf_cnt is None or dl_cnt is None:
            raise AutopilotError("Legacy verify_receipt missing PR size metrics; refusing auto-merge")
        lim_files = int(max_changed_files) if max_changed_files is not None else 25
        lim_lines = int(max_diff_lines) if max_diff_lines is not None else 1200
        if int(cf_cnt) > lim_files or int(dl_cnt) > lim_lines:
            raise AutopilotError(
                f"PR exceeds auto-merge size limit: files={cf_cnt}/{lim_files}, lines={dl_cnt}/{lim_lines}"
            )

        self._check_t3_and_ready_prereqs_in_tx(
            unit_key=unit_key,
            eff_pr_id=eff_pr_id,
            candidate_sha=candidate_sha,
            effective_tier=eff_tier,
            frozen_merge_paths_json=str(pub_claim["frozen_merge_paths_json"] or "[]"),
        )
        if eff_tier == "T3":
            if not live_merge_paths:
                raise AutopilotError("T3 supervisor_merge requires non-empty live merge_paths")
            touched = json.loads(str(vrow["touched_paths_json"] or "[]"))
            ok_m, viol_m = _cd.check_scope(list(touched), list(live_merge_paths), [])
            if not ok_m:
                raise AutopilotError(f"T3 live merge_paths gate rejected files: {viol_m}")
        return target_att_id

    def prepare_supervisor_merge_op(
        self,
        *,
        unit_key: str,
        dispatcher_epoch: int,
        dispatcher_lock_held: bool,
        candidate_sha: str,
        live_cfg_tier: str,
        live_merge_paths: tuple[str, ...],
        live_base_ref: str,
        live_merge_method: str,
        use_merge_token: bool = True,
        merge_login: str = "",
        allow_merge_without_ci: bool = False,
        max_changed_files: int | None = None,
        max_diff_lines: int | None = None,
    ) -> str:
        """Prepare a non-replayable, epoch-bound `supervisor_merge` `merge_pr` op inside `immediate_tx`."""
        if not dispatcher_lock_held:
            raise AutopilotError("prepare_supervisor_merge_op requires holding dispatcher.lock")
        with self.immediate_tx():
            cur_disp = self.get_dispatcher_epoch()
            if dispatcher_epoch != cur_disp:
                raise AutopilotError(f"dispatcher_epoch={dispatcher_epoch} != current={cur_disp}")
            ok_int, _, int_reason = self._inspect_scope_integrity_in_tx(unit_key)
            if not ok_int:
                raise ScopeConflictError(int_reason)
            scope = self.resolve_unit_scope_and_pending(unit_key, statuses=PENDING_OP_STATUSES)
            if scope.any_veto != 0:
                raise AutopilotError(f"Cannot prepare supervisor_merge: veto_pending=1 on {unit_key}")
            if scope.pending_cnt != 0:
                raise AutopilotError(f"Cannot prepare supervisor_merge: {scope.pending_cnt} pending ops on {unit_key}")
            if not scope.eff_pr_id:
                raise AutopilotError(f"Cannot prepare supervisor_merge: no bound pr_id on {unit_key}")
            u_marks = ",".join("?" for _ in scope.scope_units)
            unreleased = self._conn.execute(
                f"SELECT COUNT(*) AS c FROM run_claims WHERE unit_key IN ({u_marks}) AND state IN ('active', 'reclaiming')",
                (*scope.scope_units,),
            ).fetchone()["c"]
            if int(unreleased) != 0:
                raise AutopilotError(f"Cannot prepare supervisor_merge: {unreleased} active/reclaiming claims in scope")
            urow = self._conn.execute("SELECT * FROM work_units WHERE unit_key = ?", (unit_key,)).fetchone()
            assert urow is not None
            att_id = self._verify_supervisor_merge_receipts_in_tx(
                unit_key=unit_key,
                eff_pr_id=scope.eff_pr_id,
                candidate_sha=candidate_sha,
                expected_attempt_id=urow["current_approved_attempt_id"],
                live_cfg_tier=live_cfg_tier,
                live_merge_paths=live_merge_paths,
                live_base_ref=live_base_ref,
                live_merge_method=live_merge_method,
                max_changed_files=max_changed_files,
                max_diff_lines=max_diff_lines,
            )
            op_id = f"op-smrg-{uuid.uuid4().hex[:14]}"
            seq = self._next_counter_in_tx("op_seq")
            ts = now_iso()
            pl = {
                "pullRequestId": scope.eff_pr_id,
                "expectedHeadOid": candidate_sha,
                "mergeMethod": str(live_merge_method or "SQUASH").upper(),
                "use_merge_token": bool(use_merge_token),
                "merge_login": str(merge_login or ""),
                "allow_merge_without_ci": bool(allow_merge_without_ci),
                "live_cfg_tier": str(live_cfg_tier),
                "live_merge_paths": list(live_merge_paths),
                "max_pr_changed_files": max_changed_files,
                "max_pr_diff_lines": max_diff_lines,
            }
            self._conn.execute(
                """
                INSERT INTO external_ops(
                    op_id, op_seq, unit_key, project_id, pr_id, op_type, owner_kind, owner_epoch, claim_epoch,
                    candidate_sha, authorized_base_ref, authorized_head_ref, payload_json, status,
                    send_consumed, authorized_attempt_id, prepared_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'merge_pr', 'supervisor_merge', ?, NULL, ?, ?, NULL, ?, 'prepared_local', 0, ?, ?, ?)
                """,
                (
                    op_id,
                    seq,
                    unit_key,
                    str(urow["project_id"] or ""),
                    scope.eff_pr_id,
                    dispatcher_epoch,
                    candidate_sha,
                    live_base_ref,
                    json.dumps(pl, ensure_ascii=False),
                    att_id,
                    ts,
                    ts,
                ),
            )
            return op_id

    def abort_stale_supervisor_merge_ops(self, current_dispatcher_epoch: int) -> int:
        """Never replay stale-epoch `supervisor_merge` prepared_local ops; abort them cleanly."""
        ts = now_iso()
        with self.immediate_tx():
            seq = self._next_counter_in_tx("op_seq")
            cur = self._conn.execute(
                """
                UPDATE external_ops
                SET status = 'aborted_pre_send', op_seq = ?, updated_at = ?
                WHERE owner_kind = 'supervisor_merge'
                  AND status = 'prepared_local'
                  AND owner_epoch < ?
                """,
                (seq, ts, int(current_dispatcher_epoch)),
            )
            return int(cur.rowcount)
