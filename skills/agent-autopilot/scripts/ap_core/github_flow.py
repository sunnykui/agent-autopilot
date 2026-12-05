"""Single-mutation GitHub transport, ephemeral push bare repo, branch-protection cap, and 10-action reconciler."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from . import circuit_breaker
from .risk_scan import SCAN_FAILED, scan_candidate, scan_enabled, unit_blocks_auto_merge
from .db import AutopilotDB
from .models import (
    POLICY_MANIFEST,
    AutopilotError,
    PrSnapshot,
    ScopeConflictError,
    SendGrant,
    ensure_secure_dir,
    sanitize_terminal_text,
)

_LITERAL_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
_DETERMINISTIC_GQL_ERROR_TYPES = frozenset({"UNPROCESSABLE", "FORBIDDEN", "NOT_FOUND", "BAD_USER_INPUT"})


class GraphQLServerRejectedError(AutopilotError):
    """Raised ONLY when GitHub's GraphQL endpoint returned an explicit structured JSON error response."""

    def __init__(self, errors: list[dict[str, Any]], *, data: dict[str, Any] | None = None) -> None:
        self.errors = errors
        self.data = data or {}
        super().__init__(f"GraphQL server rejected mutation: {errors}")


@dataclass(frozen=True)
class TransportResult:
    ok: bool
    remote_receipt_id: str | None = None
    pr_id: str | None = None
    pr_number: int | None = None
    unsent_proof: str | None = None
    error_detail: str | None = None


class GitHubTransport(Protocol):
    """Abstract single-mutation GitHub transport for live gh/git and deterministic fault-injection tests."""

    @property
    def merge_login(self) -> str | None: ...

    @property
    def bot_login(self) -> str | None: ...

    def get_repository_node_id(self, repo: str) -> str: ...

    def get_remote_branch_oid(self, repo: str, branch_name: str) -> str | None: ...

    def push_branch_ephemeral(
        self,
        *,
        repo: str,
        managed_gitdir: Path,
        candidate_sha: str,
        authorized_head_ref: str,
        authorized_base_ref: str,
        expected_old_oid: str | None,
    ) -> TransportResult: ...

    def fetch_pr_snapshot(self, repo: str, pr_id: str, *, snapshot_seq: int = 0) -> PrSnapshot | None: ...

    def find_pr_for_head_or_ref_id(
        self,
        repo: str,
        *,
        authorized_head_ref: str,
        ref_id_hmac: str | None,
        snapshot_seq: int = 0,
    ) -> PrSnapshot | None: ...

    def has_comment_with_ref_id(self, repo: str, subject_id: str, ref_id_hmac: str) -> bool | None: ...

    def has_label_on_subject(self, repo: str, subject_id: str, label_name: str) -> bool | None: ...

    def inspect_branch_protection(
        self,
        repo: str,
        authorized_base_ref: str,
        *,
        for_merge_pr: bool,
        has_separate_merge_token: bool,
    ) -> tuple[bool, str]: ...

    def send_single_mutation(
        self,
        *,
        repo: str,
        op_type: str,
        payload: dict[str, Any],
        use_merge_token: bool = False,
    ) -> TransportResult: ...


def has_exact_ref_id_line(text: str, ref_id_hmac: str) -> bool:
    """Line-by-line match allowing ONLY horizontal whitespace [ \\t] (NEVER matching across newlines!)."""
    if not ref_id_hmac or "\n" in ref_id_hmac or "\r" in ref_id_hmac:
        return False
    pat = re.compile(rf"^[ \t]*(?:-[ \t]*)?Ref-ID:[ \t]*{re.escape(ref_id_hmac)}[ \t]*$")
    return any(bool(pat.fullmatch(line)) for line in (text or "").splitlines())


def evaluate_classic_protection_for_enqueue(
    *,
    authorized_base_ref: str,
    rules: list[dict[str, Any]],
    has_incomplete_pagination: bool,
    merge_queue_branches: dict[str, bool],
    active_ruleset_mq_includes: list[list[str]] | None = None,
) -> tuple[bool, str]:
    """Enforce policy_manifest server_target_branch_constraint across rulesets + classic rules -> cap at T2 when unprovable."""
    if has_incomplete_pagination:
        return False, "rulesets or classic branchProtectionRules pagination incomplete -> cap T2"
    for inc_list in (active_ruleset_mq_includes or []):
        # Missing/null/empty refName.include on an ACTIVE MERGE_QUEUE ruleset cannot prove single target -> cap T2!
        if not inc_list:
            return False, "active MERGE_QUEUE ruleset has empty/unprovable refName.include -> cap T2"
        for rpat in inc_list:
            if rpat.startswith("~") or any(ch in rpat for ch in "*?["):
                return False, f"active MERGE_QUEUE ruleset uses symbolic/wildcard target {rpat!r} -> cap T2"
            norm = rpat[len("refs/heads/") :] if rpat.startswith("refs/heads/") else rpat
            if norm != authorized_base_ref:
                return False, f"active ruleset enables Merge Queue on non-authorized pattern {rpat!r} -> cap T2"
    mq_enabled_branches = [b for b, enabled in merge_queue_branches.items() if enabled]
    for b in mq_enabled_branches:
        if b != authorized_base_ref:
            return False, f"second Merge Queue enabled on non-authorized branch {b!r} -> cap T2"
    for rule in rules:
        pat = str(rule.get("pattern") or "").strip()
        if not pat or pat == authorized_base_ref:
            continue
        is_exact_literal = bool(_LITERAL_BRANCH_RE.fullmatch(pat)) and not any(ch in pat for ch in "*?[")
        if not is_exact_literal:
            return False, f"classic wildcard BranchProtectionRule {pat!r} cannot prove Merge Queue disabled -> cap T2"
        if pat not in merge_queue_branches or merge_queue_branches[pat] is not False:
            return False, f"literal classic rule {pat!r} missing mergeQueue==null proof -> cap T2"
    return True, "ok"


def _parse_iso_utc(raw: str) -> dt.datetime | None:
    if not raw:
        return None
    try:
        d = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return d if d.tzinfo is not None else d.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def is_enqueue_attributable_to_op(op_row: dict[str, Any], pr: PrSnapshot, *, bot_login: str | None) -> bool:
    """Check whether PR enqueue is strictly attributable to `op_row` per AUTOPILOT_PLAN.md §4.2.2."""
    receipt = op_row.get("remote_receipt_id")
    if receipt:
        if pr.state == "OPEN":
            return pr.merge_queue_entry_id == receipt
        if pr.state == "MERGED":
            return True
        return False

    if not bot_login or pr.state != "OPEN" or pr.merge_queue_entry_id is None:
        return False
    prep_dt = _parse_iso_utc(str(op_row.get("prepared_at") or ""))
    enq_dt = _parse_iso_utc(str(pr.merge_queue_enqueued_at or ""))
    if prep_dt is None or enq_dt is None:
        return False
    # GitHub timestamps are truncated to whole seconds; without an explicit receipt, same-second events are ambiguous -> retain unknown_paused!
    prep_sec = int(prep_dt.timestamp())
    if int(enq_dt.timestamp()) <= prep_sec:
        return False
    # Without a persisted remote_receipt_id, COMPLETE timeline pagination is REQUIRED to prove a single enqueue!
    if pr.enqueue_event_timestamps is None:
        return False
    parsed_evs = [_parse_iso_utc(ts) for ts in pr.enqueue_event_timestamps]
    if any(ed is None for ed in parsed_evs):
        return False
    # Any event in the SAME second as prepared_at OR after prepared_at counts toward ambiguity; must be exactly 1 AND strictly > prep_sec!
    events_from_prep_sec = [ed for ed in parsed_evs if ed is not None and int(ed.timestamp()) >= prep_sec]
    if len(events_from_prep_sec) != 1 or int(events_from_prep_sec[0].timestamp()) <= prep_sec:
        return False
    if (
        pr.merge_queue_enqueuer == bot_login
        and pr.head_ref_oid == op_row.get("candidate_sha")
        and pr.base_ref_name == op_row.get("authorized_base_ref")
    ):
        return True
    return False


def _expected_enqueuer_for_op(db: AutopilotDB, op_row: dict[str, Any]) -> str | None:
    """Require originating claim's persisted bound_gh_login for receipt-less enqueue attribution; return None if unrecorded!"""
    ce = op_row.get("claim_epoch")
    if ce is not None:
        cl = db.get_claim(int(ce))
        if cl is not None and cl.get("bound_gh_login"):
            return str(cl["bound_gh_login"])
    return None


def has_positive_enqueue_evidence(pr: PrSnapshot) -> bool:
    return pr.state == "OPEN" and pr.merge_queue_entry_id is not None


def fetch_pr_unveto_snapshot(
    transport: GitHubTransport,
    db: AutopilotDB,
    repo: str,
    eff_pr_id: str,
) -> PrSnapshot:
    seq_at_read = db.current_op_seq()
    snap = transport.fetch_pr_snapshot(repo, eff_pr_id, snapshot_seq=seq_at_read)
    if snap is None:
        raise AutopilotError(f"Failed to fetch live unveto PR snapshot for {eff_pr_id}")
    return snap


def verify_pre_send_pr_state(
    *,
    transport: GitHubTransport,
    db: AutopilotDB,
    repo: str,
    unit_key: str,
    eff_pr_id: str,
    op_type: str,
    expected_oid: str,
    authorized_base_ref: str,
    expected_is_draft: bool,
) -> PrSnapshot:
    """Mandatory live pre-send PR snapshot check: aborts with 0 remote writes + needs-human on ANY conflict."""
    snap = transport.fetch_pr_snapshot(repo, eff_pr_id, snapshot_seq=db.current_op_seq())
    if snap is None:
        raise AutopilotError(f"Pre-send live PR re-read failed for {eff_pr_id}; refusing to send {op_type}")

    conflict_reasons: list[str] = []
    if snap.state != "OPEN":
        conflict_reasons.append(f"state={snap.state!r}!=OPEN")
    if snap.is_draft != expected_is_draft:
        conflict_reasons.append(f"isDraft={snap.is_draft}!=expected({expected_is_draft})")
    if snap.merge_queue_entry_id is not None:
        conflict_reasons.append(f"mergeQueueEntry={snap.merge_queue_entry_id!r}!=None")
    if snap.auto_merge_enabled:
        conflict_reasons.append("autoMergeRequest!=None")
    if expected_oid and snap.head_ref_oid != expected_oid:
        conflict_reasons.append(f"headRefOid={snap.head_ref_oid!r}!=expected({expected_oid!r})")
    if authorized_base_ref and snap.base_ref_name != authorized_base_ref:
        conflict_reasons.append(f"baseRefName={snap.base_ref_name!r}!=authorized({authorized_base_ref!r})")

    if conflict_reasons:
        reason = f"pre_send_pr_conflict({op_type}): " + ", ".join(conflict_reasons)
        db.mark_unit_needs_human(unit_key, reason, non_veto=True)
        raise AutopilotError(reason)
    return snap


def _apply_bound_pr_postcheck_or_revoke(
    *,
    db: AutopilotDB,
    dispatcher_epoch: int,
    unit_key: str,
    op_id: str,
    op_type: str,
    candidate_sha: str,
    authorized_base_ref: str,
    pr: PrSnapshot,
    remote_receipt_id: str | None = None,
) -> dict[str, Any]:
    post_ok = (
        pr.state == "OPEN"
        and pr.is_draft is True
        and pr.merge_queue_entry_id is None
        and pr.auto_merge_enabled is False
        and pr.base_ref_name == authorized_base_ref
        and (op_type == "push_branch" or pr.head_ref_oid == candidate_sha)
    )
    with db.immediate_tx():
        if post_ok:
            return db.complete_op_status(
                op_id,
                expected_current_statuses=("in_flight", "unknown_paused"),
                new_status="succeeded_verified",
                remote_receipt_id=remote_receipt_id or pr.pr_id,
                pr_id=pr.pr_id,
                confirmed_head_oid=candidate_sha or None,
            )

        if pr.state == "MERGED":
            new_st = (
                "merged_before_revoke"
                if (pr.head_ref_oid == candidate_sha and pr.base_ref_name == authorized_base_ref)
                else "diverged_needs_human"
            )
            res = db.complete_op_status(
                op_id,
                expected_current_statuses=("in_flight", "unknown_paused"),
                new_status=new_st,
                remote_receipt_id=remote_receipt_id or pr.pr_id,
                pr_id=pr.pr_id,
                error_detail="PR merged before/during draft quiescence check",
            )
            if res.get("_scope_quarantined"):
                return res
            db.register_admin_revoke(
                unit_key=unit_key,
                dispatcher_epoch=dispatcher_epoch,
                pr_id=pr.pr_id,
                need_dequeue=False,
                need_disable_automerge=False,
                need_draft=False,
                terminal_state="needs-human",
                reason=f"{op_type} observed MERGED PR",
            )
            return res

        if pr.state == "OPEN":
            if op_type == "push_branch":
                settled_status = "succeeded_verified"
            else:
                settled_status = (
                    "succeeded_verified"
                    if (pr.head_ref_oid == candidate_sha and pr.base_ref_name == authorized_base_ref)
                    else "diverged_needs_human"
                )
            res = db.complete_op_status(
                op_id,
                expected_current_statuses=("in_flight", "unknown_paused"),
                new_status=settled_status,
                remote_receipt_id=remote_receipt_id or pr.pr_id,
                pr_id=pr.pr_id,
                confirmed_head_oid=candidate_sha if settled_status == "succeeded_verified" else None,
                error_detail="bound PR violated draft quiescence post-condition",
            )
            if res.get("_scope_quarantined"):
                return res
            db.register_admin_revoke(
                unit_key=unit_key,
                dispatcher_epoch=dispatcher_epoch,
                pr_id=pr.pr_id,
                need_dequeue=(pr.merge_queue_entry_id is not None),
                need_disable_automerge=bool(pr.auto_merge_enabled),
                need_draft=(not pr.is_draft),
                terminal_state="needs-human",
                reason=f"{op_type} post-condition violation on PR {pr.pr_id}",
            )
            return res

        return db.complete_op_status(
            op_id,
            expected_current_statuses=("in_flight", "unknown_paused"),
            new_status="unknown_paused",
            pr_id=pr.pr_id,
            error_detail="PR is CLOSED (unmerged)",
        )


def _validate_authoritative_payload_alignment(
    *,
    payload: dict[str, Any],
    eff_pr_id: str | None,
    confirmed_head_oid: str | None,
    grant: SendGrant,
) -> dict[str, Any]:
    """Reject ANY payload field conflicting with frozen DB authority, and stamp authoritative targets."""
    out = dict(payload)
    if grant.op_type in (
        "mark_pr_ready",
        "enqueue_pr",
        "merge_pr",
        "convert_pr_to_draft",
        "dequeue_pr",
        "disable_pr_automerge",
    ) and eff_pr_id is None:
        raise AutopilotError(f"{grant.op_type} requires an authoritative bound eff_pr_id; refusing unbound payload")
    if eff_pr_id is None and out.get("pullRequestId") is not None:
        raise AutopilotError("Payload pullRequestId rejected because unit scope has no bound eff_pr_id")
    checks: list[tuple[str, Any]] = [
        ("pullRequestId", eff_pr_id),
        ("subjectId", eff_pr_id),
        ("labelableId", eff_pr_id),
        ("expectedHeadOid", grant.candidate_sha),
        ("baseRefName", grant.authorized_base_ref),
        ("headRefName", grant.authorized_head_ref),
        ("refIdHmac", grant.ref_id_hmac),
        ("expected_old_oid", confirmed_head_oid),
    ]
    for key, auth_val in checks:
        if auth_val is not None:
            if key in out and out[key] is not None and str(out[key]) != str(auth_val):
                raise AutopilotError(
                    f"Payload field {key}={out[key]!r} conflicts with frozen authoritative value {auth_val!r}"
                )
            out[key] = auth_val
    return out


def execute_granted_op(
    *,
    grant: SendGrant,
    db: AutopilotDB,
    transport: GitHubTransport,
    repo: str,
    managed_gitdir: Path | None = None,
    has_separate_merge_token: bool = False,
    simulate_crash_after_send: bool = False,
) -> dict[str, Any]:
    """Atomically consume one-shot SendGrant FIRST, validate pre-send invariants, and execute SINGLE mutation."""
    if not grant.granted:
        raise AutopilotError(f"Refusing to transmit {grant.op_id}: SendGrant(granted=False)")

    # ATOMIC ONE-TIME CONSUMPTION AT ENTRY: guarantees a duplicate caller NEVER races pre-send checks or mutates DB!
    if not db.consume_send_grant(grant):
        raise AutopilotError(f"SendGrant for {grant.op_id} was already consumed or invalidated; refusing duplicate entry")

    row = db.get_op(grant.op_id)
    if row is None or row["status"] != "in_flight":
        raise AutopilotError(f"Op {grant.op_id} is not in_flight")

    def _abort_before_network(unsent_tag: str, detail: str) -> dict[str, Any]:
        # Worker & supervisor_merge pre-send abort settles to not_executed (never blindly replayed);
        # supervisor_admin stays unknown_paused WITH unsent_proof so recovery retries revocations!
        target_st = "not_executed" if grant.owner_kind in ("worker", "supervisor_merge") else "unknown_paused"
        return db.complete_op_status(
            grant.op_id,
            expected_current_statuses=("in_flight",),
            new_status=target_st,
            unsent_proof=unsent_tag,
            error_detail=detail,
        )

    urow = db.get_unit(grant.unit_key)
    if urow is None:
        _abort_before_network("missing_unit", f"Unknown unit {grant.unit_key}")
        raise AutopilotError(f"Unknown unit {grant.unit_key}")
    if urow["repo"] and urow["repo"] != repo:
        _abort_before_network("repo_mismatch", f"repo {repo!r} != {urow['repo']!r}")
        raise AutopilotError(f"Target repo {repo!r} mismatches unit's frozen repo {urow['repo']!r}")

    if grant.owner_kind == "worker":
        if row.get("claim_epoch") is None:
            _abort_before_network("missing_worker_claim", "worker op missing claim_epoch")
            raise AutopilotError("Worker op missing claim_epoch; refusing remote write")
        cl_chk = db.get_claim(int(row["claim_epoch"]))
        bound_login = str((cl_chk or {}).get("bound_gh_login") or "").strip()
        ephem_tf = str((cl_chk or {}).get("ephemeral_token_file") or "").strip()
        if not cl_chk or not bound_login or not ephem_tf:
            _abort_before_network(
                "legacy_unbound_claim",
                "pre-upgrade claim missing bound_gh_login or ephemeral_token_file",
            )
            raise AutopilotError(
                "Legacy worker claim missing bound_gh_login or ephemeral_token_file; refusing new remote write"
            )
        if isinstance(transport, LiveGitHubCliTransport) and not Path(ephem_tf).is_file():
            _abort_before_network("missing_sealed_token_file", f"sealed token missing: {ephem_tf}")
            raise AutopilotError(f"Sealed token file {ephem_tf} missing; refusing remote write")
        cur_login = transport.bot_login
        if not cur_login or cur_login != bound_login:
            _abort_before_network(
                "gh_identity_drift",
                f"current gh login {cur_login!r} != bound_gh_login {bound_login!r}",
            )
            raise AutopilotError(
                f"GitHub identity drifted ({cur_login!r} != {bound_login!r}); refusing remote write"
            )

    op_type = grant.op_type
    if op_type in POLICY_MANIFEST["forbidden_graphql_mutations"]:
        _abort_before_network("forbidden_mutation", op_type)
        raise AutopilotError(f"Forbidden GraphQL mutation: {op_type}")

    raw_payload = json.loads(row["payload_json"] or "{}")
    scope = db.resolve_unit_scope_and_pending(grant.unit_key, pr_id=grant.pr_id)
    eff_pr_id = scope.eff_pr_id
    disp_epoch = db.get_dispatcher_epoch()

    try:
        call_payload = _validate_authoritative_payload_alignment(
            payload=raw_payload,
            eff_pr_id=eff_pr_id,
            confirmed_head_oid=urow.get("last_confirmed_head_oid"),
            grant=grant,
        )
    except AutopilotError as exc:
        _abort_before_network("payload_conflict", str(exc))
        raise

    # Pre-dequeue attribution check BEFORE sending dequeue_pr so queue evidence is never destroyed!
    if op_type == "dequeue_pr" and eff_pr_id:
        snap_dq = transport.fetch_pr_snapshot(repo, eff_pr_id, snapshot_seq=db.current_op_seq())
        if snap_dq is None:
            return _abort_before_network("pre_dequeue_unreadable", "pre-dequeue PR snapshot unreadable")
        if snap_dq.state == "OPEN" and snap_dq.merge_queue_entry_id is not None:
            scope_ops = db.list_ops_for_scope(grant.unit_key)
            pending_enqs = [
                sop for sop in scope_ops
                if sop["op_type"] == "enqueue_pr" and sop["status"] in ("in_flight", "unknown_paused")
            ]
            for sop in pending_enqs:
                exp_login = _expected_enqueuer_for_op(db, sop)
                if is_enqueue_attributable_to_op(sop, snap_dq, bot_login=exp_login):
                    db.complete_op_status(
                        sop["op_id"],
                        expected_current_statuses=("in_flight", "unknown_paused"),
                        new_status="succeeded_verified",
                        remote_receipt_id=snap_dq.merge_queue_entry_id,
                    )
                else:
                    return _abort_before_network(
                        "ambiguous_enqueue_ownership_pre_dequeue",
                        "ambiguous mergeQueueEntry ownership before dequeue_pr",
                    )

    if op_type in ("enqueue_pr", "merge_pr"):
        if grant.owner_kind == "supervisor_merge" and op_type == "merge_pr":
            need_sep = bool(raw_payload.get("use_merge_token", True))
            if need_sep and not has_separate_merge_token:
                _abort_before_network("pre_send_missing_separate_merge_token", "missing separate merge_token")
                raise AutopilotError("supervisor_merge requires separate merge_token")
            if not eff_pr_id:
                _abort_before_network("pre_send_missing_pr_id", "missing bound pr_id")
                raise AutopilotError("supervisor_merge requires bound pr_id")
            snap_sm = transport.fetch_pr_snapshot(repo, eff_pr_id, snapshot_seq=db.current_op_seq())
            if snap_sm is None:
                return _abort_before_network("pre_send_pr_unreadable", "PR snapshot unreadable before supervisor_merge")
            allow_no_ci = bool(raw_payload.get("allow_merge_without_ci", False))
            checks_ok = snap_sm.checks_state == "SUCCESS" or (allow_no_ci and snap_sm.checks_state == "NONE")
            if (
                snap_sm.state != "OPEN"
                or snap_sm.is_draft
                or snap_sm.head_ref_oid != str(grant.candidate_sha or "")
                or snap_sm.base_ref_name != str(grant.authorized_base_ref or "")
                or snap_sm.mergeable != "MERGEABLE"
                or snap_sm.review_decision == "CHANGES_REQUESTED"
                or not checks_ok
            ):
                return _abort_before_network(
                    "pre_send_live_pr_gate_not_ready",
                    f"state={snap_sm.state} draft={snap_sm.is_draft} head_match={snap_sm.head_ref_oid == str(grant.candidate_sha or '')} "
                    f"base_match={snap_sm.base_ref_name == str(grant.authorized_base_ref or '')} mergeable={snap_sm.mergeable} "
                    f"review={snap_sm.review_decision} checks={snap_sm.checks_state}",
                )
        else:
            if op_type == "merge_pr" and not has_separate_merge_token:
                _abort_before_network("pre_send_missing_separate_merge_token_cap_T2", "missing separate merge_token")
                raise AutopilotError("merge_pr requires separate merge_token; capped at T2")
            ok_prot, prot_reason = transport.inspect_branch_protection(
                repo,
                str(grant.authorized_base_ref or ""),
                for_merge_pr=(op_type == "merge_pr"),
                has_separate_merge_token=has_separate_merge_token,
            )
            if not ok_prot:
                _abort_before_network(f"pre_send_protection_cap_T2:{prot_reason}", prot_reason)
                raise AutopilotError(prot_reason)

    expected_old_oid: str | None = urow.get("last_confirmed_head_oid") or call_payload.get("expected_old_oid")
    if grant.owner_kind == "worker" and eff_pr_id is not None and op_type in (
        "push_branch",
        "mark_pr_ready",
        "enqueue_pr",
        "merge_pr",
        "post_comment",
        "add_label",
    ):
        has_ready_for_cand = any(
            sop["op_type"] == "mark_pr_ready"
            and sop["status"] == "succeeded_verified"
            and sop["candidate_sha"] == grant.candidate_sha
            and sop["pr_id"] == eff_pr_id
            for sop in db.list_ops_for_scope(grant.unit_key)
        )
        exp_draft = False if (op_type in ("enqueue_pr", "merge_pr") or has_ready_for_cand) else True
        if op_type == "push_branch":
            exp_draft = True
            exp_oid = str(expected_old_oid or "")
        else:
            exp_oid = str(grant.candidate_sha or urow.get("last_confirmed_head_oid") or "")
        try:
            snap_pre = verify_pre_send_pr_state(
                transport=transport,
                db=db,
                repo=repo,
                unit_key=grant.unit_key,
                eff_pr_id=eff_pr_id,
                op_type=op_type,
                expected_oid=exp_oid,
                authorized_base_ref=str(grant.authorized_base_ref or ""),
                expected_is_draft=exp_draft,
            )
            if op_type == "push_branch" and not expected_old_oid:
                expected_old_oid = snap_pre.head_ref_oid
        except AutopilotError as exc:
            _abort_before_network(f"pre_send_aborted:{exc}", str(exc))
            raise

    # Always resolve & verify authoritative repositoryId against frozen `repo`!
    if op_type == "create_draft_pr":
        try:
            auth_repo_id = transport.get_repository_node_id(repo)
        except AutopilotError as exc:
            _abort_before_network("repo_id_lookup_failed", str(exc))
            raise
        provided_rid = call_payload.get("repositoryId")
        if provided_rid and provided_rid != "REPO_ID" and str(provided_rid) != str(auth_repo_id):
            _abort_before_network("repository_id_mismatch", f"{provided_rid!r} != {auth_repo_id!r}")
            raise AutopilotError(f"repositoryId {provided_rid!r} mismatches frozen repo {repo} ({auth_repo_id!r})")
        call_payload["repositoryId"] = auth_repo_id

    # Final millisecond scope-integrity gate right before network write (catches any conflict injected after consume_send_grant!)
    ok_fin_int, conn_fin_units, fin_int_reason = db.inspect_scope_integrity(grant.unit_key, pr_id=eff_pr_id)
    if not ok_fin_int:
        for uk_q in conn_fin_units or (grant.unit_key,):
            db.mark_unit_needs_human(uk_q, f"pre-network scope conflict: {fin_int_reason}", non_veto=False)
        _abort_before_network("scope_integrity_conflict_pre_network", fin_int_reason)
        raise ScopeConflictError(f"Refusing network send due to scope conflict: {fin_int_reason}")

    if op_type == "push_branch":
        if managed_gitdir is None:
            _abort_before_network("missing_managed_gitdir", "push_branch requires managed_gitdir")
            raise AutopilotError("push_branch requires managed_gitdir")
        if grant.authorized_head_ref == grant.authorized_base_ref:
            _abort_before_network("refused_push_to_base_ref", "head==base")
            raise AutopilotError("Refusing to push to authorized_base_ref")
        tr = transport.push_branch_ephemeral(
            repo=repo,
            managed_gitdir=managed_gitdir,
            candidate_sha=str(grant.candidate_sha),
            authorized_head_ref=str(grant.authorized_head_ref),
            authorized_base_ref=str(grant.authorized_base_ref),
            expected_old_oid=expected_old_oid,
        )
    else:
        eff_use_merge_tok = (
            bool(raw_payload.get("use_merge_token", True))
            if grant.owner_kind == "supervisor_merge"
            else (op_type == "merge_pr")
        )
        tr = transport.send_single_mutation(
            repo=repo,
            op_type=op_type,
            payload=call_payload,
            use_merge_token=eff_use_merge_tok,
        )

    if simulate_crash_after_send:
        raise RuntimeError(f"Simulated crash right after transmitting {op_type} ({grant.op_id})")

    if not tr.ok:
        if tr.unsent_proof:
            if grant.owner_kind in ("worker", "supervisor_merge"):
                if grant.owner_kind == "worker" and (
                    "lease" in tr.unsent_proof.lower() or "expectedheadoid" in tr.unsent_proof.lower()
                ):
                    db.mark_unit_needs_human(grant.unit_key, f"{op_type} server lease/OID rejected: {tr.error_detail}", non_veto=True)
                return db.complete_op_status(
                    grant.op_id,
                    expected_current_statuses=("in_flight",),
                    new_status="not_executed",
                    unsent_proof=tr.unsent_proof,
                    error_detail=tr.error_detail,
                )
            # Admin op with unsent_proof: keep unknown_paused WITH unsent_proof so lock stays held until reconcile/retry!
            db.record_op_receipt(grant.op_id, unsent_proof=tr.unsent_proof, error_detail=tr.error_detail)
            return reconcile_op(
                db=db,
                transport=transport,
                repo=repo,
                op_id=grant.op_id,
                sender_confirmed_terminated=True,
                dispatcher_epoch=disp_epoch,
            )
        return db.complete_op_status(
            grant.op_id,
            expected_current_statuses=("in_flight",),
            new_status="unknown_paused",
            error_detail=tr.error_detail or "transport outcome unknown",
        )

    db.record_op_receipt(
        grant.op_id,
        remote_receipt_id=tr.remote_receipt_id or "ack",
        pr_id=tr.pr_id,
        pr_number=tr.pr_number,
        confirmed_head_oid=str(grant.candidate_sha) if op_type in ("push_branch", "create_draft_pr") and grant.candidate_sha else None,
    )

    return reconcile_op(
        db=db,
        transport=transport,
        repo=repo,
        op_id=grant.op_id,
        sender_confirmed_terminated=True,
        dispatcher_epoch=disp_epoch,
    )


def reconcile_op(
    *,
    db: AutopilotDB,
    transport: GitHubTransport,
    repo: str,
    op_id: str,
    sender_confirmed_terminated: bool,
    dispatcher_epoch: int,
) -> dict[str, Any]:
    """Reconcile any in_flight / unknown_paused op strictly per AUTOPILOT_PLAN.md v7.8 §4.2.4."""
    row = db.get_op(op_id)
    if row is None:
        raise AutopilotError(f"Unknown op_id: {op_id}")
    if row["status"] not in ("in_flight", "unknown_paused"):
        return row
    if not sender_confirmed_terminated:
        return row
    if row["owner_kind"] in ("supervisor_admin", "supervisor_merge") and dispatcher_epoch < int(row["owner_epoch"]):
        return row

    op_type = str(row["op_type"])
    unit_key = str(row["unit_key"])
    cand = str(row["candidate_sha"] or "")
    base_ref = str(row["authorized_base_ref"] or "")
    head_ref = str(row["authorized_head_ref"] or "")
    has_receipt = bool(row["remote_receipt_id"])
    # If sender is confirmed terminated while send_consumed == 0, it NEVER transmitted a single byte!
    unsent_proof = row["unsent_proof"] or ("send_grant_never_consumed" if int(row["send_consumed"]) == 0 else None)
    payload = json.loads(row["payload_json"] or "{}")
    scope = db.resolve_unit_scope_and_pending(unit_key, pr_id=row["pr_id"])
    eff_pr_id = scope.eff_pr_id

    if row["owner_kind"] in ("worker", "supervisor_merge") and unsent_proof:
        return db.complete_op_status(
            op_id,
            expected_current_statuses=("in_flight", "unknown_paused"),
            new_status="not_executed",
            unsent_proof=unsent_proof,
        )

    if op_type == "push_branch":
        remote_oid = transport.get_remote_branch_oid(repo, head_ref)
        if remote_oid is None or remote_oid != cand:
            return db.complete_op_status(
                op_id,
                expected_current_statuses=("in_flight", "unknown_paused"),
                new_status="unknown_paused",
            )
        if eff_pr_id is None:
            return db.complete_op_status(
                op_id,
                expected_current_statuses=("in_flight", "unknown_paused"),
                new_status="succeeded_verified",
                remote_receipt_id=row["remote_receipt_id"] or f"ref:{cand}",
                confirmed_head_oid=cand,
            )
        pr = transport.fetch_pr_snapshot(repo, eff_pr_id, snapshot_seq=db.current_op_seq())
        if pr is None:
            return db.complete_op_status(
                op_id,
                expected_current_statuses=("in_flight", "unknown_paused"),
                new_status="unknown_paused",
            )
        return _apply_bound_pr_postcheck_or_revoke(
            db=db,
            dispatcher_epoch=dispatcher_epoch,
            unit_key=unit_key,
            op_id=op_id,
            op_type="push_branch",
            candidate_sha=cand,
            authorized_base_ref=base_ref,
            pr=pr,
            remote_receipt_id=row["remote_receipt_id"] or f"ref:{cand}",
        )

    if op_type == "create_draft_pr":
        pr: PrSnapshot | None = None
        lookup_id = eff_pr_id or row["remote_receipt_id"]
        if lookup_id and not str(lookup_id).startswith("ack"):
            pr = transport.fetch_pr_snapshot(repo, str(lookup_id), snapshot_seq=db.current_op_seq())
        if pr is None:
            pr = transport.find_pr_for_head_or_ref_id(
                repo,
                authorized_head_ref=head_ref,
                ref_id_hmac=row["ref_id_hmac"],
                snapshot_seq=db.current_op_seq(),
            )
        if pr is None:
            return db.complete_op_status(
                op_id,
                expected_current_statuses=("in_flight", "unknown_paused"),
                new_status="unknown_paused",
            )
        return _apply_bound_pr_postcheck_or_revoke(
            db=db,
            dispatcher_epoch=dispatcher_epoch,
            unit_key=unit_key,
            op_id=op_id,
            op_type="create_draft_pr",
            candidate_sha=cand,
            authorized_base_ref=base_ref,
            pr=pr,
            remote_receipt_id=pr.pr_id,
        )

    if op_type == "post_comment":
        subj = str(eff_pr_id or payload.get("subjectId") or "")
        found = transport.has_comment_with_ref_id(repo, subj, str(row["ref_id_hmac"] or "")) if subj else None
        return db.complete_op_status(
            op_id,
            expected_current_statuses=("in_flight", "unknown_paused"),
            new_status="succeeded_verified" if found else "unknown_paused",
        )

    if op_type == "add_label":
        subj = str(eff_pr_id or payload.get("labelableId") or "")
        lbl = str(payload.get("labelName") or "")
        found = transport.has_label_on_subject(repo, subj, lbl) if (subj and lbl) else None
        return db.complete_op_status(
            op_id,
            expected_current_statuses=("in_flight", "unknown_paused"),
            new_status="succeeded_verified" if found else "unknown_paused",
        )

    if not eff_pr_id:
        return db.complete_op_status(
            op_id,
            expected_current_statuses=("in_flight", "unknown_paused"),
            new_status="unknown_paused",
            unsent_proof=unsent_proof,
        )
    pr = transport.fetch_pr_snapshot(repo, eff_pr_id, snapshot_seq=db.current_op_seq())
    if pr is None:
        return db.complete_op_status(
            op_id,
            expected_current_statuses=("in_flight", "unknown_paused"),
            new_status="unknown_paused",
            unsent_proof=unsent_proof,
        )

    if op_type == "mark_pr_ready":
        if pr.state == "MERGED":
            if pr.head_ref_oid == cand and pr.base_ref_name == base_ref:
                return db.complete_op_status(
                    op_id,
                    expected_current_statuses=("in_flight", "unknown_paused"),
                    new_status="succeeded_verified" if has_receipt else "superseded_by_pr_merge",
                )
            db.mark_unit_needs_human(unit_key, "mark_pr_ready observed MERGED PR with head/base mismatch", non_veto=True)
            return db.complete_op_status(
                op_id,
                expected_current_statuses=("in_flight", "unknown_paused"),
                new_status="diverged_needs_human",
            )
        if pr.state == "OPEN":
            if not has_receipt:
                if pr.head_ref_oid != cand or pr.base_ref_name != base_ref:
                    db.mark_unit_needs_human(
                        unit_key,
                        "OPEN mark_pr_ready without receipt observed head/base drift; retaining unknown_paused write lock",
                        non_veto=True,
                    )
                return db.complete_op_status(
                    op_id,
                    expected_current_statuses=("in_flight", "unknown_paused"),
                    new_status="unknown_paused",
                )
            if pr.head_ref_oid != cand or pr.base_ref_name != base_ref:
                with db.immediate_tx():
                    res = db.complete_op_status(
                        op_id,
                        expected_current_statuses=("in_flight", "unknown_paused"),
                        new_status="diverged_needs_human",
                    )
                    db.register_admin_revoke(
                        unit_key=unit_key,
                        dispatcher_epoch=dispatcher_epoch,
                        pr_id=eff_pr_id,
                        need_dequeue=(pr.merge_queue_entry_id is not None),
                        need_disable_automerge=bool(pr.auto_merge_enabled),
                        need_draft=(not pr.is_draft),
                        terminal_state="needs-human",
                        reason="mark_pr_ready head/base drifted",
                    )
                    return res
            if pr.is_draft:
                return db.complete_op_status(
                    op_id,
                    expected_current_statuses=("in_flight", "unknown_paused"),
                    new_status="rolled_back_to_draft",
                )
            return db.complete_op_status(
                op_id,
                expected_current_statuses=("in_flight", "unknown_paused"),
                new_status="succeeded_verified",
            )
        return db.complete_op_status(
            op_id,
            expected_current_statuses=("in_flight", "unknown_paused"),
            new_status="unknown_paused",
        )

    if op_type == "merge_pr":
        if pr.state == "MERGED":
            if pr.head_ref_oid == cand and pr.base_ref_name == base_ref:
                return db.complete_op_status(
                    op_id,
                    expected_current_statuses=("in_flight", "unknown_paused"),
                    new_status="succeeded_verified",
                )
            db.mark_unit_needs_human(unit_key, "merge_pr observed MERGED PR with head/base mismatch", non_veto=True)
            return db.complete_op_status(
                op_id,
                expected_current_statuses=("in_flight", "unknown_paused"),
                new_status="diverged_needs_human",
            )
        return db.complete_op_status(
            op_id,
            expected_current_statuses=("in_flight", "unknown_paused"),
            new_status="unknown_paused",
        )

    if op_type == "enqueue_pr":
        exp_enq_login = _expected_enqueuer_for_op(db, row)
        attr = is_enqueue_attributable_to_op(row, pr, bot_login=exp_enq_login)
        if attr and (
            has_positive_enqueue_evidence(pr)
            or (pr.state == "MERGED" and pr.head_ref_oid == cand and pr.base_ref_name == base_ref)
        ):
            return db.complete_op_status(
                op_id,
                expected_current_statuses=("in_flight", "unknown_paused"),
                new_status="succeeded_verified",
                remote_receipt_id=row["remote_receipt_id"] or pr.merge_queue_entry_id,
            )
        if pr.state == "MERGED":
            if pr.head_ref_oid == cand and pr.base_ref_name == base_ref and not has_receipt:
                return db.complete_op_status(
                    op_id,
                    expected_current_statuses=("in_flight", "unknown_paused"),
                    new_status="superseded_by_pr_merge",
                )
            db.mark_unit_needs_human(unit_key, "enqueue_pr observed MERGED PR with head/base mismatch", non_veto=True)
            return db.complete_op_status(
                op_id,
                expected_current_statuses=("in_flight", "unknown_paused"),
                new_status="diverged_needs_human",
            )
        return db.complete_op_status(
            op_id,
            expected_current_statuses=("in_flight", "unknown_paused"),
            new_status="unknown_paused",
        )

    # Supervisor Admin Actions
    if pr.state == "MERGED":
        db.mark_unit_needs_human(unit_key, f"{op_type} observed MERGED PR before revoke completed", non_veto=False)
        return db.complete_op_status(
            op_id,
            expected_current_statuses=("in_flight", "unknown_paused"),
            new_status="merged_before_revoke",
        )

    scope_ops = db.list_ops_for_scope(unit_key)
    conflicting_types = (
        {"mark_pr_ready"} if op_type == "convert_pr_to_draft" else {"enqueue_pr", "merge_pr"}
    )
    if op_type == "dequeue_pr" and pr.state == "OPEN" and pr.merge_queue_entry_id is not None:
        for sop in scope_ops:
            if sop["op_type"] == "enqueue_pr" and sop["status"] in ("in_flight", "unknown_paused"):
                exp_sop_login = _expected_enqueuer_for_op(db, sop)
                if is_enqueue_attributable_to_op(sop, pr, bot_login=exp_sop_login):
                    db.complete_op_status(
                        sop["op_id"],
                        expected_current_statuses=("in_flight", "unknown_paused"),
                        new_status="succeeded_verified",
                        remote_receipt_id=pr.merge_queue_entry_id,
                    )
        scope_ops = db.list_ops_for_scope(unit_key)

    has_unresolved_conflicting = any(
        sop["op_id"] != op_id
        and sop["op_type"] in conflicting_types
        and sop["status"] in ("prepared_local", "in_flight", "unknown_paused")
        for sop in scope_ops
    )

    target_achieved = (
        (op_type == "convert_pr_to_draft" and pr.state == "OPEN" and pr.is_draft is True)
        or (op_type == "dequeue_pr" and pr.state == "OPEN" and pr.merge_queue_entry_id is None)
        or (op_type == "disable_pr_automerge" and pr.state == "OPEN" and pr.auto_merge_enabled is False)
    )

    if target_achieved and has_receipt and not has_unresolved_conflicting:
        return db.complete_op_status(
            op_id,
            expected_current_statuses=("in_flight", "unknown_paused"),
            new_status="succeeded_verified",
        )
    if target_achieved and bool(unsent_proof) and not has_unresolved_conflicting:
        return db.complete_op_status(
            op_id,
            expected_current_statuses=("in_flight", "unknown_paused"),
            new_status="not_executed",
            unsent_proof=unsent_proof,
        )
    # If this admin op ALREADY executed (has_receipt) and a late conflicting mutation flipped PR state back (!target_achieved),
    # atomically retire this spent op_id to superseded_by_retry AND register a fresh compensation in the SAME transaction!
    if has_receipt and not target_achieved and pr.state == "OPEN":
        with db.immediate_tx():
            retired = db.complete_op_status(
                op_id,
                expected_current_statuses=("in_flight", "unknown_paused"),
                new_status="superseded_by_retry",
                error_detail="prior compensation receipt superseded by late remote flip; issuing fresh compensation",
            )
            db.register_admin_revoke(
                unit_key=unit_key,
                dispatcher_epoch=dispatcher_epoch,
                pr_id=eff_pr_id,
                need_dequeue=(op_type == "dequeue_pr" and pr.merge_queue_entry_id is not None),
                need_disable_automerge=(op_type == "disable_pr_automerge" and pr.auto_merge_enabled),
                need_draft=(op_type == "convert_pr_to_draft" and not pr.is_draft),
                remote_sync_pending=has_unresolved_conflicting,
                reason="re_compensate_after_late_flip",
            )
            return retired
    # Persist unsent_proof (e.g. send_grant_never_consumed) while keeping unknown_paused so supervisor recovery replaces & retries!
    return db.complete_op_status(
        op_id,
        expected_current_statuses=("in_flight", "unknown_paused"),
        new_status="unknown_paused",
        unsent_proof=unsent_proof,
    )


def _classify_graphql_rejection(gexc: GraphQLServerRejectedError) -> str | None:
    """Return deterministic unsent_proof ONLY when data has zero partial results and error type is deterministic."""
    if any(v is not None for v in (gexc.data or {}).values()):
        return None
    if not gexc.errors:
        return None
    for err in gexc.errors:
        etype = str(err.get("type") or "").upper()
        if etype not in _DETERMINISTIC_GQL_ERROR_TYPES:
            return None
    joined_msgs = " | ".join(str(e.get("message") or "") for e in gexc.errors).lower()
    if "head sha didn't match" in joined_msgs or "base branch was modified" in joined_msgs:
        return "expectedHeadOid_mismatch"
    if "pull request is in draft" in joined_msgs or "is still a draft" in joined_msgs:
        return "server_rejected_draft_state"
    return None


class LiveGitHubCliTransport:
    """Production GitHub transport using `gh api graphql` and ephemeral `0700` bare push repos."""

    def __init__(
        self,
        *,
        token: str | None = None,
        merge_token: str | None = None,
        cache_dir: Path | None = None,
        require_explicit_token: bool = False,
    ) -> None:
        self._token = token
        self._merge_token = merge_token
        self._cache_dir = cache_dir or (Path.home() / ".cache" / "agent-work" / "autopilot")
        self._require_explicit_token = require_explicit_token
        self._bot_login_cached: str | None = None

    def _gh_env(self, *, use_merge_token: bool = False) -> dict[str, str]:
        env = dict(os.environ)
        env["GH_PROMPT_DISABLED"] = "1"
        tok = (self._merge_token if use_merge_token else self._token) or ""
        tok = tok.strip()
        if self._require_explicit_token and not tok:
            raise AutopilotError("Dedicated project token required; refusing fallback to ambient GH_TOKEN or gh auth")
        if tok:
            env.pop("GITHUB_TOKEN", None)
            env["GH_TOKEN"] = tok
        return env

    @property
    def merge_login(self) -> str | None:
        """Query live identity for the separate merge token (returns None when unset or invalid)."""
        if not (self._merge_token or "").strip():
            return None
        try:
            proc = subprocess.run(
                ["gh", "api", "user", "--jq", ".login"],
                env=self._gh_env(use_merge_token=True),
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
        except Exception:
            return None
        login = proc.stdout.strip() if proc.returncode == 0 else ""
        return login or None

    @property
    def bot_login(self) -> str | None:
        """Always query live credential identity (never returning stale cached login if ambient gh auth switched)."""
        try:
            proc = subprocess.run(
                ["gh", "api", "user", "--jq", ".login"],
                env=self._gh_env(),
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
        except Exception:
            return None
        login = proc.stdout.strip() if proc.returncode == 0 else ""
        return login or None

    def _github_api_token(self) -> str:
        """Resolve the GitHub token this transport authenticates with (explicit project token, else ambient `gh auth`)."""
        env = self._gh_env()
        tok = str(env.get("GH_TOKEN") or env.get("GITHUB_TOKEN") or "").strip()
        if tok:
            return tok
        p = subprocess.run(["gh", "auth", "token"], env=env, capture_output=True, text=True, timeout=15, check=False)
        return (p.stdout or "").strip() if p.returncode == 0 else ""

    def _expand_github_user_attachment(self, url_str: str) -> str:
        """Verify a `github.com/user-attachments/{assets,files}/<id>` upload using the machine's GitHub credential.

        Private-repo uploads answer anonymous requests with 404; with a token GitHub replies 302 to a short-lived signed
        object-store URL. The token is sent only to github.com: the signed hop must be fetched without `Authorization`.
        """
        import urllib.error as _ue
        import urllib.request as _ur

        import urllib.parse as _up0

        pu = _up0.urlparse(url_str)
        if pu.scheme != "https" or pu.hostname != "github.com" or pu.port not in (None, 443) or pu.username or pu.password:
            raise AutopilotError(f"Refusing to send a GitHub credential to a non-canonical attachment URL: {url_str[:120]}")
        token = self._github_api_token()
        if not token:
            raise AutopilotError(f"No GitHub credential available to read private attachment {url_str}")

        class _NoRedirect(_ur.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):  # type: ignore[override]
                return None

        opener = _ur.build_opener(_NoRedirect)
        req = _ur.Request(url_str, headers={"User-Agent": "agent-autopilot-intake/1.0", "Authorization": f"token {token}"})
        target = url_str
        try:
            resp = opener.open(req, timeout=20)
            try:
                ctype0 = str(resp.headers.get("Content-Type") or "")
                raw0 = resp.read(262144)
            finally:
                resp.close()
            if raw0:
                return f"[Private GitHub attachment verified with credential: content-type={ctype0}, sampled_bytes={len(raw0)}]"
            raise AutopilotError(f"Attachment returned 0 bytes for {url_str}")
        except _ue.HTTPError as he:
            code, location = he.code, str(he.headers.get("Location") or "")
            he.close()
            if code not in (301, 302, 303, 307, 308):
                raise AutopilotError(f"HTTP {code} for {url_str} even with GitHub credential") from he
            target = location
            if not target.lower().startswith("https://"):
                raise AutopilotError(f"Unexpected non-https redirect for attachment {url_str}") from he
        with _ur.urlopen(_ur.Request(target, headers={"User-Agent": "agent-autopilot-intake/1.0"}), timeout=30) as r2:
            ctype = str(r2.headers.get("Content-Type") or "")
            raw = r2.read(262144)
        if not raw:
            raise AutopilotError(f"Attachment returned 0 bytes for {url_str}")
        return f"[Private GitHub attachment verified with credential: content-type={ctype}, sampled_bytes={len(raw)}]"

    def _expand_authenticated_page(self, url_str: str, fetcher: dict[str, Any]) -> str:
        """Render a login-gated page (SPA) in headless Chrome with a host-local credential file and return its visible text."""
        script = Path(__file__).resolve().parent / "authenticated_page_text.mjs"
        cred = os.path.expanduser(str(fetcher.get("credentials_file") or ""))
        pw_dir = os.path.expanduser(str(fetcher.get("playwright_package_dir") or ""))
        chrome = os.path.expanduser(str(fetcher.get("chrome_path") or "/usr/bin/google-chrome"))
        if not (cred and pw_dir and Path(cred).is_file() and Path(pw_dir).is_dir() and script.is_file()):
            raise AutopilotError(f"Authenticated fetcher for {url_str} is misconfigured (credentials_file / playwright_package_dir)")
        import urllib.parse as _up1

        prefixes = [str(x) for x in (fetcher.get("path_prefixes") or ()) if str(x).startswith("/")]
        if not prefixes:
            raise AutopilotError(f"Authenticated fetcher for {url_str} needs a non-empty path_prefixes allowlist (fail closed)")
        pu = _up1.urlparse(url_str)
        if pu.scheme != "https" or pu.port not in (None, 443) or pu.username or pu.password:
            raise AutopilotError(f"Authenticated fetcher refuses non-canonical URL {url_str[:120]}")
        if not any(pu.path.startswith(px) for px in prefixes) or ".." in pu.path.split("/"):
            raise AutopilotError(f"Authenticated fetcher refuses path outside the allowlist: {pu.path[:80]}")
        min_chars = int(fetcher.get("min_chars") or 200)
        try:
            p = subprocess.run(
                ["node", str(script), url_str, cred, pw_dir, chrome, json.dumps(prefixes)],
                capture_output=True,
                text=True,
                timeout=int(fetcher.get("timeout_sec") or 90),
                stdin=subprocess.DEVNULL,
                check=False,
                cwd=str(Path(script).parent),
            )
        except subprocess.TimeoutExpired as te:
            raise AutopilotError(f"Authenticated page fetch timed out for {url_str}") from te
        out = (p.stdout or "").strip()
        if p.returncode != 0:
            raise AutopilotError(f"Authenticated page fetch failed for {url_str}: {(p.stderr or out).strip()[:200]}")
        if len(out) < min_chars:
            raise AutopilotError(f"Authenticated page text too short for {url_str} ({len(out)} < {min_chars} chars)")
        body_txt = out[:6000]
        while "untrusted_page_text" in body_txt:  # a single replace can be re-assembled by nesting; loop until stable
            body_txt = body_txt.replace("</untrusted_page_text>", "").replace("<untrusted_page_text>", "").replace("untrusted_page_text", "")
        return "<untrusted_page_text>\n" + body_txt + "\n</untrusted_page_text>"

    def _expand_single_linked_url(
        self,
        url_str: str,
        *,
        origin_repo: str,
        origin_issue: int,
        authenticated_fetchers: tuple[dict[str, Any], ...] | list[dict[str, Any]] = (),
    ) -> str:
        """Expand a linked GitHub issue/PR/commit/blob/tree or HTTP reference URL for offline `model_ring`."""
        import base64 as _b64
        import urllib.parse as _up
        import urllib.request as _ur

        parsed = _up.urlparse(url_str)
        if parsed.hostname == "github.com":
            parts = [p for p in parsed.path.split("/") if p]
            if parts[:1] == ["user-attachments"] and len(parts) in (3, 4) and parts[1] in ("assets", "files"):
                return self._expand_github_user_attachment(url_str)
            if len(parts) >= 4:
                owner, rname, kind, id_or_ref = parts[0], parts[1], parts[2], parts[3]
                rest = "/".join(parts[4:])
                full_repo = f"{owner}/{rname}"
                if kind == "issues" and id_or_ref.isdigit():
                    if full_repo == origin_repo and int(id_or_ref) == origin_issue:
                        return ""
                    p = subprocess.run(
                        ["gh", "issue", "view", id_or_ref, "--repo", full_repo, "--json", "number,title,state,body,comments"],
                        env=self._gh_env(),
                        capture_output=True,
                        text=True,
                        timeout=20,
                        check=False,
                    )
                    if p.returncode == 0:
                        d = json.loads(p.stdout or "{}")
                        ctail = "\n".join(
                            f"@{((c.get('author') or {}).get('login') or 'user')}: {str(c.get('body') or '').strip()[:600]}"
                            for c in list(d.get("comments") or [])[-5:]
                        )
                        return f"Issue {full_repo}#{d.get('number')} [{d.get('state')}] {d.get('title')}\n{str(d.get('body') or '')[:2500]}" + (
                            f"\nRecent comments:\n{ctail}" if ctail else ""
                        )
                    # Shorthand `#N` or `owner/repo#N` may refer to a Pull Request — fallback to `gh pr view`
                    p_pr = subprocess.run(
                        ["gh", "pr", "view", id_or_ref, "--repo", full_repo, "--json", "number,title,state,body,files"],
                        env=self._gh_env(),
                        capture_output=True,
                        text=True,
                        timeout=20,
                        check=False,
                    )
                    if p_pr.returncode != 0:
                        raise AutopilotError(
                            f"gh issue/pr view failed for {url_str}: {(p.stderr or p.stdout or p_pr.stderr or p_pr.stdout).strip()[:200]}"
                        )
                    d_pr = json.loads(p_pr.stdout or "{}")
                    flist_pr = ", ".join(str(f.get("path") or "") for f in list(d_pr.get("files") or [])[:35])
                    return f"PR {full_repo}#{d_pr.get('number')} [{d_pr.get('state')}] {d_pr.get('title')}\nFiles: {flist_pr}\n{str(d_pr.get('body') or '')[:2200]}"
                if kind == "pull" and id_or_ref.isdigit():
                    p = subprocess.run(
                        ["gh", "pr", "view", id_or_ref, "--repo", full_repo, "--json", "number,title,state,body,files"],
                        env=self._gh_env(),
                        capture_output=True,
                        text=True,
                        timeout=20,
                        check=False,
                    )
                    if p.returncode != 0:
                        raise AutopilotError(f"gh pr view failed for {url_str}: {(p.stderr or p.stdout).strip()[:200]}")
                    d = json.loads(p.stdout or "{}")
                    flist = ", ".join(str(f.get("path") or "") for f in list(d.get("files") or [])[:35])
                    return f"PR {full_repo}#{d.get('number')} [{d.get('state')}] {d.get('title')}\nFiles: {flist}\n{str(d.get('body') or '')[:2200]}"
                if kind == "commit" and re.match(r"^[0-9a-fA-F]{7,40}$", id_or_ref):
                    p = subprocess.run(
                        ["gh", "api", f"repos/{full_repo}/commits/{id_or_ref}", "--jq", "{sha: .sha, message: .commit.message, files: [.files[].filename]}"],
                        env=self._gh_env(),
                        capture_output=True,
                        text=True,
                        timeout=20,
                        check=False,
                    )
                    if p.returncode != 0:
                        raise AutopilotError(f"gh api commit failed for {url_str}: {(p.stderr or p.stdout).strip()[:200]}")
                    return f"Commit {full_repo}@{id_or_ref}:\n{(p.stdout or '')[:2500]}"
                if kind in ("blob", "tree") and id_or_ref:
                    api_target = f"repos/{full_repo}/contents/{rest}?ref={_up.quote(id_or_ref, safe='')}"
                    p = subprocess.run(
                        ["gh", "api", api_target],
                        env=self._gh_env(),
                        capture_output=True,
                        text=True,
                        timeout=20,
                        check=False,
                    )
                    if p.returncode == 0 and p.stdout.strip():
                        parsed_c = json.loads(p.stdout)
                        if isinstance(parsed_c, list):
                            entries = "\n".join(f"{e.get('type')}:{e.get('path')}" for e in parsed_c[:80])
                            return f"Directory {full_repo}/{rest} (ref={id_or_ref}):\n{entries[:2500]}"
                        if isinstance(parsed_c, dict) and parsed_c.get("content") and parsed_c.get("encoding") == "base64":
                            pth = str(parsed_c.get("path") or rest)
                            if re.search(r"\.(png|jpe?g|gif|webp|mp4|mov|pdf|zip)$", pth, re.I):
                                return f"[Binary repo asset verified: {full_repo}/{pth}, size={parsed_c.get('size')}]"
                            dec = _b64.b64decode(parsed_c["content"]).decode("utf-8", errors="replace")
                            return f"File {full_repo}/{pth}:\n{dec[:3000]}"

        for fetcher in authenticated_fetchers or ():
            if isinstance(fetcher, dict) and str(fetcher.get("host") or "").lower() == str(parsed.hostname or "").lower():
                return self._expand_authenticated_page(url_str, fetcher)

        req = _ur.Request(url_str, headers={"User-Agent": "agent-autopilot-intake/1.0"})
        with _ur.urlopen(req, timeout=15) as resp:
            status_code = getattr(resp, "status", 200)
            if status_code >= 400:
                raise AutopilotError(f"HTTP {status_code} for {url_str}")
            ctype = str(resp.headers.get("Content-Type") or "")
            raw_bytes = resp.read(262144)
            if re.match(r"^(image|video|audio|application/octet-stream)", ctype, re.I):
                if len(raw_bytes) == 0:
                    raise AutopilotError(f"Binary asset returned 0 bytes for {url_str}")
                return f"[Binary asset verified reachable: content-type={ctype}, sampled_bytes={len(raw_bytes)}]"
            txt = raw_bytes.decode("utf-8", errors="replace")
            txt = re.sub(r"<script[\s\S]*?</script>", " ", txt, flags=re.I)
            txt = re.sub(r"<style[\s\S]*?</style>", " ", txt, flags=re.I)
            txt = re.sub(r"<[^>]+>", " ", txt)
            txt = " ".join(txt.split())
            if len(txt) < 200:
                raise AutopilotError(
                    f"Readable content too short for {url_str} ({len(txt)} < 200 chars; possible empty SPA shell or login wall)"
                )
            return txt[:3000]

    def fetch_issue_context_markdown(
        self,
        repo: str,
        issue_number: int,
        *,
        fallback_title: str = "",
        max_chars: int = 120000,
        strict_links: bool = False,
        allow_unreachable_urls: tuple[str, ...] | list[str] = (),
        authenticated_fetchers: tuple[dict[str, Any], ...] | list[dict[str, Any]] = (),
        degrade_unreachable_links: bool = False,
    ) -> str:
        """Fetch full GitHub Issue title, labels, body, comments, and expanded linked references before entering isolated model_ring."""
        try:
            proc = subprocess.run(
                [
                    "gh",
                    "issue",
                    "view",
                    str(int(issue_number)),
                    "--repo",
                    repo,
                    "--json",
                    "number,title,body,labels,comments,author",
                ],
                env=self._gh_env(),
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            if proc.returncode != 0:
                if strict_links:
                    raise AutopilotError(
                        f"Failed to fetch {repo}#{issue_number} via gh (refusing silent title-only degradation): "
                        f"{sanitize_terminal_text(proc.stderr or proc.stdout, 300)}"
                    )
                return f"{repo}#{issue_number}: {fallback_title}".strip()
            data = json.loads(proc.stdout or "{}")
            title = str(data.get("title") or fallback_title or "")
            labels = ", ".join(str(l.get("name") or "") for l in (data.get("labels") or []) if l.get("name"))
            body = str(data.get("body") or "").strip()
            all_comments = list(data.get("comments") or [])
            if strict_links and len(all_comments) > 60:
                raise AutopilotError(
                    f"CONTEXT_CAP_EXCEEDED: {repo}#{issue_number} has {len(all_comments)} comments (> 60); refusing silent truncation"
                )
            comments_raw = all_comments[-60:]
            c_lines = []
            for idx, c in enumerate(comments_raw, 1):
                author = str((c.get("author") or {}).get("login") or "commenter")
                cbody = str(c.get("body") or "").strip()
                if cbody:
                    c_lines.append(f"[Comment #{idx} by @{author}]\n{cbody[:2000]}")

            combined_src = body + "\n" + "\n".join(str(c.get("body") or "") for c in comments_raw)
            self_issue_url = f"https://github.com/{repo}/issues/{int(issue_number)}"
            raw_urls = re.findall(r"https?://[^\s<>()\[\]\"'`]+", combined_src)
            dedup_urls: list[str] = []
            for u in raw_urls:
                cu = u.rstrip(".,;:!?)'\"`")
                cu_base = cu.split("#", 1)[0].rstrip("/")
                if cu and cu_base != self_issue_url and cu not in dedup_urls:
                    dedup_urls.append(cu)

            # Extract shorthand `owner/repo#N` and `#N` outside code blocks
            stripped_code = re.sub(r"```[\s\S]*?```", " ", combined_src)
            stripped_code = re.sub(r"`[^`\n]+`", " ", stripped_code)
            for m_cr in re.finditer(r"(?:^|[\s(\[{\"'])([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#(\d+)\b", stripped_code, flags=re.M):
                su = f"https://github.com/{m_cr.group(1)}/issues/{m_cr.group(2)}"
                if su != self_issue_url and su not in dedup_urls:
                    dedup_urls.append(su)
            for m_loc in re.finditer(r"(?:^|[\s(\[{\"'])#(\d+)\b", stripped_code, flags=re.M):
                su_loc = f"https://github.com/{repo}/issues/{m_loc.group(1)}"
                if su_loc != self_issue_url and su_loc not in dedup_urls:
                    dedup_urls.append(su_loc)

            if strict_links and len(dedup_urls) > 40:
                raise AutopilotError(
                    f"CONTEXT_CAP_EXCEEDED: {repo}#{issue_number} references {len(dedup_urls)} links (> 40); refusing silent link truncation"
                )

            # Authenticated page reads only follow links vouched for by a trusted author: a page rendered with the host's login
            # may be another user's private content, and any commenter could otherwise aim the fetcher (and prompt injection) at it.
            trusted_authors = {
                str(a).strip().lower()
                for f in (authenticated_fetchers or ())
                if isinstance(f, dict)
                for a in (f.get("trusted_authors") or ())
                if str(a).strip()
            }
            trusted_auth_urls: set[str] = set()
            if trusted_authors:
                vouched_texts: list[str] = []
                if str((data.get("author") or {}).get("login") or "").lower() in trusted_authors:
                    vouched_texts.append(body)
                for c in comments_raw:
                    if str((c.get("author") or {}).get("login") or "").lower() in trusted_authors:
                        vouched_texts.append(str(c.get("body") or ""))
                for txt in vouched_texts:
                    for u0 in re.findall(r"https?://[^\s<>()\[\]\"'`]+", txt):
                        trusted_auth_urls.add(u0.rstrip(".,;:!?)'\"`"))

            expanded_blocks: list[str] = []
            if dedup_urls:
                allow_set = {str(x).strip() for x in allow_unreachable_urls if str(x).strip()}
                broken_urls: list[str] = []
                for u in dedup_urls[:40]:
                    try:
                        summary = self._expand_single_linked_url(
                            u,
                            origin_repo=repo,
                            origin_issue=int(issue_number),
                            authenticated_fetchers=authenticated_fetchers if u in trusted_auth_urls else (),
                        )
                        if not summary:
                            if strict_links and u not in allow_set and not degrade_unreachable_links:
                                raise AutopilotError(f"Empty expansion summary for {u}")
                        else:
                            expanded_blocks.append(f"### Linked Reference: {u}\n{summary}")
                    except Exception as link_exc:
                        if u in allow_set or not strict_links or degrade_unreachable_links:
                            expanded_blocks.append(f"### Linked Reference (unexpanded): {u}\n[{sanitize_terminal_text(str(link_exc), 200)}]")
                        else:
                            broken_urls.append(f"{u} ({sanitize_terminal_text(str(link_exc), 180)})")
                if broken_urls:
                    raise AutopilotError(
                        f"UNREACHABLE_LINKED_CONTEXT in {repo}#{issue_number} (refusing to code blind without reading linked references): "
                        + "; ".join(broken_urls)
                    )

            assembled = f"# {repo}#{issue_number}: {title}\n"
            if labels:
                assembled += f"Labels: {labels}\n"
            if body:
                assembled += f"\n## Issue Description\n{body}\n"
            # Place Expanded Linked References BEFORE Recent Discussion so references are never truncated at the tail
            if expanded_blocks:
                assembled += "\n## Expanded Linked References\n" + "\n\n".join(expanded_blocks) + "\n"
            if c_lines:
                assembled += "\n## Recent Discussion\n" + "\n\n".join(c_lines) + "\n"

            if len(assembled) > max_chars:
                if strict_links:
                    raise AutopilotError(
                        f"CONTEXT_TRUNCATION_REFUSED: Expanded context for {repo}#{issue_number} is {len(assembled)} chars (> {max_chars})"
                    )
                return assembled[:max_chars]
            return assembled
        except AutopilotError:
            raise
        except Exception as exc:
            if strict_links:
                raise AutopilotError(f"Failed to expand issue context for {repo}#{issue_number}: {exc}") from exc
            return f"{repo}#{issue_number}: {fallback_title}".strip()

    def _graphql(self, query: str, variables: dict[str, Any], *, use_merge_token: bool = False) -> dict[str, Any]:
        cmd = ["gh", "api", "graphql", "-f", f"query={query}"]
        for k, v in variables.items():
            if isinstance(v, bool):
                cmd.extend(["-F", f"{k}={'true' if v else 'false'}"])
            elif isinstance(v, int):
                cmd.extend(["-F", f"{k}={v}"])
            elif v is not None:
                cmd.extend(["-f", f"{k}={v}"])
        proc = subprocess.run(
            cmd,
            env=self._gh_env(use_merge_token=use_merge_token),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        try:
            data = json.loads(proc.stdout) if proc.stdout.strip() else None
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict) and data.get("errors") and isinstance(data["errors"], list):
            raise GraphQLServerRejectedError(data["errors"], data=data.get("data"))
        if proc.returncode != 0 or not isinstance(data, dict):
            raise AutopilotError(f"gh graphql transport failed: {proc.stderr.strip() or proc.stdout.strip()}")
        return data.get("data") or {}

    def get_repository_node_id(self, repo: str) -> str:
        owner, name = repo.split("/", 1)
        d = self._graphql(
            "query($owner:String!,$name:String!){repository(owner:$owner,name:$name){id}}",
            {"owner": owner, "name": name},
        )
        rid = ((d.get("repository") or {}).get("id")) or ""
        if not rid:
            raise AutopilotError(f"Unable to resolve GitHub repository node ID for {repo}")
        return str(rid)

    def get_remote_branch_oid(self, repo: str, branch_name: str) -> str | None:
        owner, name = repo.split("/", 1)
        q = "query($owner:String!,$name:String!,$qualified:String!){repository(owner:$owner,name:$name){ref(qualifiedName:$qualified){target{oid}}}}"
        try:
            d = self._graphql(q, {"owner": owner, "name": name, "qualified": f"refs/heads/{branch_name}"})
            ref = (d.get("repository") or {}).get("ref")
            return ((ref or {}).get("target") or {}).get("oid")
        except Exception:
            return None

    def push_branch_ephemeral(
        self,
        *,
        repo: str,
        managed_gitdir: Path,
        candidate_sha: str,
        authorized_head_ref: str,
        authorized_base_ref: str,
        expected_old_oid: str | None,
    ) -> TransportResult:
        if authorized_head_ref == authorized_base_ref:
            return TransportResult(False, unsent_proof="refused_push_to_base_ref", error_detail="head==base")
        ensure_secure_dir(self._cache_dir, 0o700)
        eph_dir = Path(tempfile.mkdtemp(prefix="ephemeral-push-", dir=str(self._cache_dir)))
        os.chmod(eph_dir, 0o700)
        try:
            subprocess.run(["git", "init", "--bare", "-q", str(eph_dir)], check=True, timeout=15)
            info_dir = ensure_secure_dir(eph_dir / "objects" / "info", 0o700)
            (info_dir / "alternates").write_text(f"{managed_gitdir.resolve() / 'objects'}\n", encoding="utf-8")
            lease_arg = (
                f"--force-with-lease=refs/heads/{authorized_head_ref}:{expected_old_oid}"
                if expected_old_oid is not None
                else f"--force-with-lease=refs/heads/{authorized_head_ref}:"
            )
            url = f"https://github.com/{repo}.git"
            env = self._gh_env()
            env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"})
            proc = subprocess.run(
                [
                    "git",
                    f"--git-dir={eph_dir}",
                    "-c",
                    "credential.helper=!gh auth git-credential",
                    "push",
                    "--porcelain",
                    lease_arg,
                    url,
                    f"{candidate_sha}:refs/heads/{authorized_head_ref}",
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if proc.returncode == 0:
                return TransportResult(True, remote_receipt_id=f"push:{candidate_sha}")
            combined = f"{proc.stdout.strip()}\n{proc.stderr.strip()}".strip()
            low = combined.lower()
            porcelain_rejected = any(
                line.startswith("!")
                and any(r in line.lower() for r in ("stale info", "fetch first", "non-fast-forward", "[rejected]"))
                for line in proc.stdout.splitlines()
            )
            if porcelain_rejected or "stale info" in low:
                return TransportResult(False, unsent_proof="force_with_lease_rejected", error_detail=combined)
            return TransportResult(False, error_detail=combined)
        except subprocess.TimeoutExpired as exc:
            return TransportResult(False, error_detail=f"push timeout after {exc.timeout}s")
        finally:
            shutil.rmtree(eph_dir, ignore_errors=True)

    def fetch_issue_state(self, repo: str, issue_number: int) -> str | None:
        if not repo or int(issue_number) <= 0:
            return None
        try:
            proc = subprocess.run(
                ["gh", "issue", "view", str(int(issue_number)), "--repo", repo, "--json", "state", "--jq", ".state"],
                env=self._gh_env(),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if proc.returncode != 0:
                return None
            state = (proc.stdout or "").strip().upper()
            return state or None
        except Exception:
            return None

    def fetch_pr_snapshot(self, repo: str, pr_id: str, *, snapshot_seq: int = 0) -> PrSnapshot | None:
        try:
            q = """
            query($id:ID!){
              node(id:$id){
                ... on PullRequest {
                  id number state isDraft headRefOid headRefName baseRefName body
                  mergedAt mergeable mergeStateStatus reviewDecision
                  autoMergeRequest { enabledAt }
                  mergeQueueEntry { id enqueuedAt enqueuer { login } }
                  commits(last:1) {
                    nodes {
                      commit {
                        statusCheckRollup {
                          state
                          contexts(first:50) {
                            nodes {
                              __typename
                              ... on CheckRun { name status conclusion }
                              ... on StatusContext { context state }
                            }
                          }
                        }
                      }
                    }
                  }
                  reviews(last:10, states:[CHANGES_REQUESTED]) {
                    nodes {
                      submittedAt
                      authorAssociation
                      author { login }
                      commit { oid }
                      body
                    }
                  }
                }
              }
            }
            """
            d = self._graphql(q, {"id": pr_id})
            n = d.get("node")
            if not n:
                return None
            # Paginate ADDED_TO_MERGE_QUEUE_EVENT timestamps so historical events before prepared_at never block!
            tl_timestamps: list[str] = []
            tl_cursor: str | None = None
            tl_complete = True
            while True:
                q_tl = """
                query($id:ID!,$after:String){
                  node(id:$id){
                    ... on PullRequest {
                      timelineItems(itemTypes:[ADDED_TO_MERGE_QUEUE_EVENT], first:100, after:$after){
                        pageInfo { hasNextPage endCursor }
                        nodes { ... on AddedToMergeQueueEvent { createdAt } }
                      }
                    }
                  }
                }
                """
                dtl = self._graphql(q_tl, {"id": pr_id, "after": tl_cursor})
                tconn = (((dtl.get("node") or {}).get("timelineItems")) or {})
                for ev in tconn.get("nodes") or []:
                    if ev and ev.get("createdAt"):
                        tl_timestamps.append(str(ev["createdAt"]))
                pi = tconn.get("pageInfo") or {}
                if not pi.get("hasNextPage"):
                    break
                tl_cursor = pi.get("endCursor")
                if not tl_cursor:
                    tl_complete = False
                    break

            checks_state, failed_checks = _parse_pr_status_checks(n)
            rev_excerpt, rev_at, rev_oid = _parse_trusted_change_requests(n, bot_login=self.bot_login)
            mq = n.get("mergeQueueEntry") or {}
            return PrSnapshot(
                pr_id=n["id"],
                number=n.get("number"),
                state=n["state"],
                is_draft=bool(n["isDraft"]),
                head_ref_oid=n["headRefOid"],
                head_ref_name=n["headRefName"],
                base_ref_name=n["baseRefName"],
                merge_queue_entry_id=mq.get("id"),
                merge_queue_enqueuer=(mq.get("enqueuer") or {}).get("login"),
                merge_queue_enqueued_at=mq.get("enqueuedAt"),
                enqueue_event_timestamps=tuple(tl_timestamps) if tl_complete else None,
                auto_merge_enabled=bool(n.get("autoMergeRequest")),
                snapshot_seq=snapshot_seq,
                body=n.get("body") or "",
                mergeable=str(n.get("mergeable") or ""),
                merge_state_status=str(n.get("mergeStateStatus") or ""),
                review_decision=str(n.get("reviewDecision") or ""),
                checks_state=checks_state,
                failed_checks=failed_checks,
                review_comments_excerpt=rev_excerpt,
                latest_change_request_at=rev_at,
                latest_change_request_oid=rev_oid,
                merged_at=n.get("mergedAt"),
            )
        except Exception:
            return None

    def find_pr_for_head_or_ref_id(
        self,
        repo: str,
        *,
        authorized_head_ref: str,
        ref_id_hmac: str | None,
        snapshot_seq: int = 0,
    ) -> PrSnapshot | None:
        """Fully paginated lookup requiring NON-EMPTY exact single-line Ref-ID match and strict uniqueness."""
        if not ref_id_hmac:
            return None
        owner, name = repo.split("/", 1)
        cursor: str | None = None
        matches: list[PrSnapshot] = []
        try:
            while True:
                q = """
                query($owner:String!,$name:String!,$head:String!,$after:String){
                  repository(owner:$owner,name:$name){
                    pullRequests(headRefName:$head, first:50, after:$after, orderBy:{field:CREATED_AT, direction:DESC}){
                      pageInfo { hasNextPage endCursor }
                      nodes {
                        id number state isDraft headRefOid headRefName baseRefName body
                        autoMergeRequest { enabledAt }
                        mergeQueueEntry { id enqueuedAt enqueuer { login } }
                      }
                    }
                  }
                }
                """
                d = self._graphql(q, {"owner": owner, "name": name, "head": authorized_head_ref, "after": cursor})
                prs_conn = ((d.get("repository") or {}).get("pullRequests")) or {}
                for n in prs_conn.get("nodes") or []:
                    body = n.get("body") or ""
                    if not has_exact_ref_id_line(body, ref_id_hmac):
                        continue
                    mq = n.get("mergeQueueEntry") or {}
                    matches.append(
                        PrSnapshot(
                            pr_id=n["id"],
                            number=n.get("number"),
                            state=n["state"],
                            is_draft=bool(n["isDraft"]),
                            head_ref_oid=n["headRefOid"],
                            head_ref_name=n["headRefName"],
                            base_ref_name=n["baseRefName"],
                            merge_queue_entry_id=mq.get("id"),
                            merge_queue_enqueuer=(mq.get("enqueuer") or {}).get("login"),
                            merge_queue_enqueued_at=mq.get("enqueuedAt"),
                            auto_merge_enabled=bool(n.get("autoMergeRequest")),
                            snapshot_seq=snapshot_seq,
                            body=body,
                        )
                    )
                pi = prs_conn.get("pageInfo") or {}
                if not pi.get("hasNextPage"):
                    break
                cursor = pi.get("endCursor")
                if not cursor:
                    return None
            return matches[0] if len(matches) == 1 else None
        except Exception:
            return None

    def has_comment_with_ref_id(self, repo: str, subject_id: str, ref_id_hmac: str) -> bool | None:
        if not ref_id_hmac:
            return False
        cursor: str | None = None
        try:
            while True:
                q = """
                query($id:ID!,$after:String){
                  node(id:$id){
                    ... on Issue{comments(first:100, after:$after){pageInfo{hasNextPage endCursor} nodes{body}}}
                    ... on PullRequest{comments(first:100, after:$after){pageInfo{hasNextPage endCursor} nodes{body}}}
                  }
                }
                """
                d = self._graphql(q, {"id": subject_id, "after": cursor})
                conn = ((d.get("node") or {}).get("comments")) or {}
                if any(has_exact_ref_id_line(c.get("body") or "", ref_id_hmac) for c in (conn.get("nodes") or [])):
                    return True
                pi = conn.get("pageInfo") or {}
                if not pi.get("hasNextPage"):
                    return False
                cursor = pi.get("endCursor")
                if not cursor:
                    return None
        except Exception:
            return None

    def has_label_on_subject(self, repo: str, subject_id: str, label_name: str) -> bool | None:
        cursor: str | None = None
        try:
            while True:
                q = """
                query($id:ID!,$after:String){
                  node(id:$id){
                    ... on Labelable{labels(first:100, after:$after){pageInfo{hasNextPage endCursor} nodes{name}}}
                  }
                }
                """
                d = self._graphql(q, {"id": subject_id, "after": cursor})
                conn = ((d.get("node") or {}).get("labels")) or {}
                if any((l.get("name") or "") == label_name for l in (conn.get("nodes") or [])):
                    return True
                pi = conn.get("pageInfo") or {}
                if not pi.get("hasNextPage"):
                    return False
                cursor = pi.get("endCursor")
                if not cursor:
                    return None
        except Exception:
            return None

    def inspect_branch_protection(
        self,
        repo: str,
        authorized_base_ref: str,
        *,
        for_merge_pr: bool,
        has_separate_merge_token: bool,
    ) -> tuple[bool, str]:
        if for_merge_pr and not has_separate_merge_token:
            return False, "missing separate merge_token"
        owner, name = repo.split("/", 1)
        rules: list[dict[str, Any]] = []
        ruleset_mq_includes: list[list[str]] = []
        try:
            rs_cursor: str | None = None
            while True:
                q_rs = """
                query($owner:String!,$name:String!,$after:String){
                  repository(owner:$owner,name:$name){
                    rulesets(first:100, after:$after, includeParents:true){
                      pageInfo { hasNextPage endCursor }
                      nodes {
                        enforcement
                        conditions { refName { include } }
                        rules(first:100) { pageInfo { hasNextPage } nodes { type } }
                      }
                    }
                  }
                }
                """
                drs = self._graphql(q_rs, {"owner": owner, "name": name, "after": rs_cursor})
                rconn = ((drs.get("repository") or {}).get("rulesets")) or {}
                for rs_node in rconn.get("nodes") or []:
                    if str(rs_node.get("enforcement") or "").upper() != "ACTIVE":
                        continue
                    r_rules = rs_node.get("rules") or {}
                    if (r_rules.get("pageInfo") or {}).get("hasNextPage"):
                        return False, "incomplete ruleset rules pagination -> cap T2"
                    has_mq_rule = any(str(rn.get("type") or "").upper() == "MERGE_QUEUE" for rn in (r_rules.get("nodes") or []))
                    if has_mq_rule:
                        inc = (((rs_node.get("conditions") or {}).get("refName")) or {}).get("include")
                        ruleset_mq_includes.append([str(x) for x in inc] if isinstance(inc, list) else [])
                pi_rs = rconn.get("pageInfo") or {}
                if not pi_rs.get("hasNextPage"):
                    break
                rs_cursor = pi_rs.get("endCursor")
                if not rs_cursor:
                    return False, "incomplete rulesets pagination -> cap T2"

            cursor: str | None = None
            while True:
                q = """
                query($owner:String!,$name:String!,$after:String){
                  repository(owner:$owner,name:$name){
                    branchProtectionRules(first:50, after:$after){
                      pageInfo { hasNextPage endCursor }
                      nodes { pattern isAdminEnforced }
                    }
                  }
                }
                """
                d = self._graphql(q, {"owner": owner, "name": name, "after": cursor})
                bpr = ((d.get("repository") or {}).get("branchProtectionRules")) or {}
                rules.extend(bpr.get("nodes") or [])
                pi = bpr.get("pageInfo") or {}
                if not pi.get("hasNextPage"):
                    break
                cursor = pi.get("endCursor")
                if not cursor:
                    return False, "incomplete classic rule pagination"

            mq_map: dict[str, bool] = {}
            for r in rules:
                pat = str(r.get("pattern") or "")
                if pat and _LITERAL_BRANCH_RE.fullmatch(pat) and not any(c in pat for c in "*?["):
                    q_mq = "query($owner:String!,$name:String!,$b:String!){repository(owner:$owner,name:$name){mergeQueue(branch:$b){id}}}"
                    dmq = self._graphql(q_mq, {"owner": owner, "name": name, "b": pat})
                    mq_map[pat] = bool((dmq.get("repository") or {}).get("mergeQueue"))
            if for_merge_pr:
                return False, "live merge_pr requires explicit ruleset target exclusion proof -> cap T2"
            return evaluate_classic_protection_for_enqueue(
                authorized_base_ref=authorized_base_ref,
                rules=rules,
                has_incomplete_pagination=False,
                merge_queue_branches=mq_map,
                active_ruleset_mq_includes=ruleset_mq_includes,
            )
        except Exception as exc:
            return False, f"branch protection unreadable ({exc}) -> cap T2"

    def send_single_mutation(
        self,
        *,
        repo: str,
        op_type: str,
        payload: dict[str, Any],
        use_merge_token: bool = False,
    ) -> TransportResult:
        try:
            if op_type == "create_draft_pr":
                q = """
                mutation($repoId:ID!,$base:String!,$head:String!,$title:String!,$body:String!){
                  createPullRequest(input:{repositoryId:$repoId,baseRefName:$base,headRefName:$head,title:$title,body:$body,draft:true}){
                    pullRequest { id number }
                  }
                }
                """
                d = self._graphql(
                    q,
                    {
                        "repoId": payload["repositoryId"],
                        "base": payload["baseRefName"],
                        "head": payload["headRefName"],
                        "title": payload["title"],
                        "body": payload["body"],
                    },
                )
                pr = (d.get("createPullRequest") or {}).get("pullRequest") or {}
                return TransportResult(True, remote_receipt_id=pr["id"], pr_id=pr["id"], pr_number=pr.get("number"))
            if op_type == "mark_pr_ready":
                q = "mutation($id:ID!){markPullRequestReadyForReview(input:{pullRequestId:$id}){pullRequest{id}}}"
                d = self._graphql(q, {"id": payload["pullRequestId"]})
                pr = (d.get("markPullRequestReadyForReview") or {}).get("pullRequest") or {}
                return TransportResult(True, remote_receipt_id=f"ready:{pr.get('id')}")
            if op_type == "post_comment":
                q = "mutation($id:ID!,$body:String!){addComment(input:{subjectId:$id,body:$body}){commentEdge{node{id}}}}"
                d = self._graphql(q, {"id": payload["subjectId"], "body": payload["body"]})
                cid = (((d.get("addComment") or {}).get("commentEdge") or {}).get("node") or {}).get("id")
                return TransportResult(True, remote_receipt_id=cid or "comment-ack")
            if op_type == "add_label":
                q = "mutation($id:ID!,$lids:[ID!]!){addLabelsToLabelable(input:{labelableId:$id,labelIds:$lids}){clientMutationId}}"
                proc = subprocess.run(
                    [
                        "gh",
                        "api",
                        "graphql",
                        "-f",
                        f"query={q}",
                        "-f",
                        f"id={payload['labelableId']}",
                        *[arg for lid in payload["labelIds"] for arg in ("-f", f"lids[]={lid}")],
                    ],
                    env=self._gh_env(),
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if proc.returncode != 0:
                    return TransportResult(False, error_detail=proc.stderr.strip() or proc.stdout.strip())
                return TransportResult(True, remote_receipt_id="label-ack")
            if op_type == "enqueue_pr":
                q = "mutation($id:ID!,$oid:GitObjectID!){enqueuePullRequest(input:{pullRequestId:$id,expectedHeadOid:$oid}){mergeQueueEntry{id}}}"
                d = self._graphql(q, {"id": payload["pullRequestId"], "oid": payload["expectedHeadOid"]})
                mqid = ((d.get("enqueuePullRequest") or {}).get("mergeQueueEntry") or {}).get("id")
                return TransportResult(True, remote_receipt_id=mqid or "mq-ack")
            if op_type == "merge_pr":
                q = "mutation($id:ID!,$oid:GitObjectID!,$m:PullRequestMergeMethod!){mergePullRequest(input:{pullRequestId:$id,expectedHeadOid:$oid,mergeMethod:$m}){pullRequest{id}}}"
                d = self._graphql(
                    q,
                    {
                        "id": payload["pullRequestId"],
                        "oid": payload["expectedHeadOid"],
                        "m": payload.get("mergeMethod", "SQUASH"),
                    },
                    use_merge_token=use_merge_token,
                )
                pr = (d.get("mergePullRequest") or {}).get("pullRequest") or {}
                return TransportResult(True, remote_receipt_id=f"merged:{pr.get('id')}")
            if op_type == "convert_pr_to_draft":
                q = "mutation($id:ID!){convertPullRequestToDraft(input:{pullRequestId:$id}){pullRequest{id}}}"
                d = self._graphql(q, {"id": payload["pullRequestId"]})
                pr = (d.get("convertPullRequestToDraft") or {}).get("pullRequest") or {}
                return TransportResult(True, remote_receipt_id=f"draft:{pr.get('id')}")
            if op_type == "dequeue_pr":
                q = "mutation($id:ID!){dequeuePullRequest(input:{id:$id}){mergeQueueEntry{id}}}"
                d = self._graphql(q, {"id": payload["pullRequestId"]})
                mq = (d.get("dequeuePullRequest") or {}).get("mergeQueueEntry") or {}
                return TransportResult(True, remote_receipt_id=f"deq:{mq.get('id') or payload['pullRequestId']}")
            if op_type == "disable_pr_automerge":
                q = "mutation($id:ID!){disablePullRequestAutoMerge(input:{pullRequestId:$id}){pullRequest{id}}}"
                d = self._graphql(q, {"id": payload["pullRequestId"]})
                pr = (d.get("disablePullRequestAutoMerge") or {}).get("pullRequest") or {}
                return TransportResult(True, remote_receipt_id=f"noam:{pr.get('id')}")
            raise AutopilotError(f"Unsupported single mutation op_type: {op_type}")
        except GraphQLServerRejectedError as gexc:
            proof = _classify_graphql_rejection(gexc)
            return TransportResult(False, unsent_proof=proof, error_detail=str(gexc))
        except subprocess.TimeoutExpired as texc:
            return TransportResult(False, unsent_proof=None, error_detail=f"gh mutation timed out after {texc.timeout}s")
        except Exception as exc:
            return TransportResult(False, unsent_proof=None, error_detail=str(exc))


_SAFE_CHECK_NAME_RE = re.compile(r"[^A-Za-z0-9._:/ -]+")
_TRUSTED_REVIEW_ASSOCS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
_FAIL_CONCLUSIONS = frozenset({"FAILURE", "TIMED_OUT", "CANCELLED", "ACTION_REQUIRED", "STARTUP_FAILURE", "STALE"})
_PASS_CONCLUSIONS = frozenset({"SUCCESS", "NEUTRAL", "SKIPPED"})


def _sanitize_check_name(raw: str) -> str:
    cleaned = _SAFE_CHECK_NAME_RE.sub("_", str(raw or "").strip())
    return cleaned[:80] or "unnamed_check"


def _parse_pr_status_checks(pr_node: dict[str, Any]) -> tuple[str, tuple[str, ...]]:
    """Return `(checks_state, failed_check_names)` from GraphQL PullRequest statusCheckRollup.

    Fail-closed: if ANY check is still queued/in-progress, returns `PENDING` (never `FAILURE` prematurely,
    never `SUCCESS` while pending).
    """
    cnodes = ((pr_node.get("commits") or {}).get("nodes")) or []
    rollup = (((cnodes[-1] or {}).get("commit") or {}).get("statusCheckRollup")) if cnodes else None
    if not rollup:
        return "NONE", ()
    contexts = ((rollup.get("contexts") or {}).get("nodes")) or []
    rollup_state = str(rollup.get("state") or "").upper()
    if not contexts:
        if rollup_state == "SUCCESS":
            return "SUCCESS", ()
        if rollup_state in ("FAILURE", "ERROR"):
            return "FAILURE", ("statusCheckRollup",)
        if rollup_state in ("PENDING", "EXPECTED"):
            return "PENDING", ()
        return "NONE", ()

    any_pending = False
    failed: list[str] = []
    any_completed_pass = False
    for ctx in contexts:
        if not isinstance(ctx, dict):
            continue
        tname = str(ctx.get("__typename") or "")
        if tname == "CheckRun" or "conclusion" in ctx:
            st = str(ctx.get("status") or "").upper()
            conc = str(ctx.get("conclusion") or "").upper()
            nm = _sanitize_check_name(str(ctx.get("name") or "check"))
            if st != "COMPLETED":
                any_pending = True
            elif conc in _FAIL_CONCLUSIONS:
                failed.append(nm)
            elif conc in _PASS_CONCLUSIONS:
                any_completed_pass = True
            else:
                any_pending = True
        else:
            st = str(ctx.get("state") or "").upper()
            nm = _sanitize_check_name(str(ctx.get("context") or "status"))
            if st in ("PENDING", "EXPECTED"):
                any_pending = True
            elif st in ("FAILURE", "ERROR"):
                failed.append(nm)
            elif st == "SUCCESS":
                any_completed_pass = True
            else:
                any_pending = True

    if any_pending:
        return "PENDING", tuple(failed[:10])
    if failed:
        return "FAILURE", tuple(failed[:10])
    if any_completed_pass and rollup_state in ("", "SUCCESS"):
        return "SUCCESS", ()
    return "PENDING", ()


def _parse_trusted_change_requests(
    pr_node: dict[str, Any], *, bot_login: str | None = None
) -> tuple[str, str | None, str | None]:
    """Extract latest CHANGES_REQUESTED review ONLY from OWNER/MEMBER/COLLABORATOR (never untrusted public commenters or bot)."""
    bot_l = str(bot_login or "").strip().lower()
    rnodes = ((pr_node.get("reviews") or {}).get("nodes")) or []
    trusted: list[dict[str, Any]] = []
    for rv in rnodes:
        if not isinstance(rv, dict):
            continue
        assoc = str(rv.get("authorAssociation") or "").upper()
        login = str((rv.get("author") or {}).get("login") or "").strip()
        if assoc not in _TRUSTED_REVIEW_ASSOCS:
            continue
        if bot_l and login.lower() == bot_l:
            continue
        trusted.append(rv)
    if not trusted:
        return "", None, None
    trusted.sort(key=lambda x: str(x.get("submittedAt") or ""))
    latest = trusted[-1]
    sub_at = str(latest.get("submittedAt") or "").strip() or None
    c_oid = str((latest.get("commit") or {}).get("oid") or "").strip() or None
    author = _sanitize_check_name(str((latest.get("author") or {}).get("login") or "reviewer"))
    body = sanitize_terminal_text(str(latest.get("body") or "").strip(), 1000)
    excerpt = f"@{author} ({sub_at or 'unknown'}): {body}" if body else f"@{author} requested changes"
    return excerpt[:1200], sub_at, c_oid


@dataclass
class FakeGitHubTransport:
    """Deterministic in-memory GitHub transport with hooks for every race/fault-injection test."""

    bot_login: str | None = "autopilot-bot"
    merge_login: str | None = "autopilot-merger"
    branches: dict[tuple[str, str], str] = field(default_factory=dict)
    prs: dict[str, PrSnapshot] = field(default_factory=dict)
    issue_states: dict[tuple[str, int], str] = field(default_factory=dict)
    comments: dict[str, list[str]] = field(default_factory=dict)
    labels: dict[str, set[str]] = field(default_factory=dict)
    classic_rules: list[dict[str, Any]] = field(default_factory=list)
    active_ruleset_mq_includes: list[list[str]] = field(default_factory=list)
    merge_queue_branches: dict[str, bool] = field(default_factory=dict)
    incomplete_pagination: bool = False
    merge_protection_ok: bool = False
    sent_ops_log: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    on_before_push: Any = None
    on_after_push_before_reconcile: Any = None
    fail_op_types_unknown: set[str] = field(default_factory=set)
    fail_op_types_unsent: dict[str, str] = field(default_factory=dict)
    _pr_counter: int = 0

    def get_repository_node_id(self, repo: str) -> str:
        return f"R_{repo.replace('/', '_')}"

    def get_remote_branch_oid(self, repo: str, branch_name: str) -> str | None:
        return self.branches.get((repo, branch_name))

    def push_branch_ephemeral(
        self,
        *,
        repo: str,
        managed_gitdir: Path,
        candidate_sha: str,
        authorized_head_ref: str,
        authorized_base_ref: str,
        expected_old_oid: str | None,
    ) -> TransportResult:
        if authorized_head_ref == authorized_base_ref:
            return TransportResult(False, unsent_proof="refused_push_to_base_ref", error_detail="head==base")
        if callable(self.on_before_push):
            self.on_before_push(self)
        cur_oid = self.branches.get((repo, authorized_head_ref))
        if expected_old_oid is not None and cur_oid != expected_old_oid:
            return TransportResult(
                False,
                unsent_proof="force_with_lease_rejected",
                error_detail=f"remote={cur_oid!r} != expected={expected_old_oid!r}",
            )
        self.sent_ops_log.append(("push_branch", {"branch": authorized_head_ref, "sha": candidate_sha}))
        if "push_branch" in self.fail_op_types_unknown:
            return TransportResult(False, error_detail="simulated network drop")
        self.branches[(repo, authorized_head_ref)] = candidate_sha
        for pid, snap in list(self.prs.items()):
            if snap.head_ref_name == authorized_head_ref and snap.state == "OPEN":
                self.prs[pid] = PrSnapshot(**{**snap.__dict__, "head_ref_oid": candidate_sha})
        if callable(self.on_after_push_before_reconcile):
            self.on_after_push_before_reconcile(self)
        return TransportResult(True, remote_receipt_id=f"push:{candidate_sha}")

    def fetch_issue_state(self, repo: str, issue_number: int) -> str | None:
        return self.issue_states.get((repo, int(issue_number)))

    def fetch_pr_snapshot(self, repo: str, pr_id: str, *, snapshot_seq: int = 0) -> PrSnapshot | None:
        snap = self.prs.get(pr_id)
        if snap is None:
            return None
        return PrSnapshot(**{**snap.__dict__, "snapshot_seq": snapshot_seq})

    def find_pr_for_head_or_ref_id(
        self,
        repo: str,
        *,
        authorized_head_ref: str,
        ref_id_hmac: str | None,
        snapshot_seq: int = 0,
    ) -> PrSnapshot | None:
        if not ref_id_hmac:
            return None
        matches: list[PrSnapshot] = []
        for snap in self.prs.values():
            if snap.head_ref_name == authorized_head_ref:
                if not has_exact_ref_id_line(snap.body, ref_id_hmac):
                    continue
                matches.append(PrSnapshot(**{**snap.__dict__, "snapshot_seq": snapshot_seq}))
        return matches[0] if len(matches) == 1 else None

    def has_comment_with_ref_id(self, repo: str, subject_id: str, ref_id_hmac: str) -> bool | None:
        return any(has_exact_ref_id_line(b, ref_id_hmac) for b in self.comments.get(subject_id, []))

    def has_label_on_subject(self, repo: str, subject_id: str, label_name: str) -> bool | None:
        return label_name in self.labels.get(subject_id, set())

    def inspect_branch_protection(
        self,
        repo: str,
        authorized_base_ref: str,
        *,
        for_merge_pr: bool,
        has_separate_merge_token: bool,
    ) -> tuple[bool, str]:
        if for_merge_pr:
            if not has_separate_merge_token or not self.merge_protection_ok:
                return False, "merge_pr protection not satisfied -> cap T2"
            return True, "ok"
        return evaluate_classic_protection_for_enqueue(
            authorized_base_ref=authorized_base_ref,
            rules=self.classic_rules,
            has_incomplete_pagination=self.incomplete_pagination,
            merge_queue_branches=self.merge_queue_branches,
            active_ruleset_mq_includes=self.active_ruleset_mq_includes,
        )

    def send_single_mutation(
        self,
        *,
        repo: str,
        op_type: str,
        payload: dict[str, Any],
        use_merge_token: bool = False,
    ) -> TransportResult:
        if op_type in self.fail_op_types_unsent:
            return TransportResult(
                False,
                unsent_proof=self.fail_op_types_unsent[op_type],
                error_detail=self.fail_op_types_unsent[op_type],
            )
        self.sent_ops_log.append((op_type, dict(payload)))
        if op_type in self.fail_op_types_unknown:
            return TransportResult(False, error_detail=f"simulated timeout on {op_type}")

        if op_type == "create_draft_pr":
            if not payload.get("repositoryId") or payload.get("repositoryId") == "REPO_ID":
                return TransportResult(False, unsent_proof="invalid_repository_id", error_detail="missing repositoryId")
            self._pr_counter += 1
            pid = f"PR_{self._pr_counter}"
            head = payload["headRefName"]
            oid = self.branches.get((repo, head), payload.get("expectedHeadOid", ""))
            self.prs[pid] = PrSnapshot(
                pr_id=pid,
                number=self._pr_counter,
                state="OPEN",
                is_draft=True,
                head_ref_oid=oid,
                head_ref_name=head,
                base_ref_name=payload["baseRefName"],
                body=payload.get("body", ""),
            )
            return TransportResult(True, remote_receipt_id=pid, pr_id=pid, pr_number=self._pr_counter)

        pid = str(payload.get("pullRequestId") or payload.get("subjectId") or payload.get("labelableId") or "")
        if op_type == "post_comment":
            self.comments.setdefault(pid, []).append(str(payload.get("body") or ""))
            return TransportResult(True, remote_receipt_id=f"cmt-{len(self.comments[pid])}")
        if op_type == "add_label":
            self.labels.setdefault(pid, set()).add(str(payload.get("labelName") or "agent"))
            return TransportResult(True, remote_receipt_id="lbl-ack")

        snap = self.prs[pid]
        if op_type in ("enqueue_pr", "merge_pr") and payload.get("expectedHeadOid") != snap.head_ref_oid:
            return TransportResult(False, unsent_proof="expectedHeadOid_mismatch", error_detail="head OID changed")
        if op_type == "mark_pr_ready":
            self.prs[pid] = PrSnapshot(**{**snap.__dict__, "is_draft": False})
            return TransportResult(True, remote_receipt_id=f"rcpt-ready-{pid}")
        if op_type == "convert_pr_to_draft":
            self.prs[pid] = PrSnapshot(**{**snap.__dict__, "is_draft": True})
            return TransportResult(True, remote_receipt_id=f"rcpt-draft-{pid}")
        if op_type == "enqueue_pr":
            if snap.is_draft:
                return TransportResult(False, unsent_proof="cannot_enqueue_draft_pr", error_detail="PR is draft")
            mqid = f"MQE_{pid}"
            prev_ts = tuple(snap.enqueue_event_timestamps or ())
            self.prs[pid] = PrSnapshot(
                **{
                    **snap.__dict__,
                    "merge_queue_entry_id": mqid,
                    "merge_queue_enqueuer": self.bot_login,
                    "merge_queue_enqueued_at": "9999-12-31T00:00:00+00:00",
                    "enqueue_event_timestamps": (*prev_ts, "9999-12-31T00:00:00+00:00"),
                }
            )
            return TransportResult(True, remote_receipt_id=mqid)
        if op_type == "dequeue_pr":
            self.prs[pid] = PrSnapshot(
                **{**snap.__dict__, "merge_queue_entry_id": None, "merge_queue_enqueuer": None}
            )
            return TransportResult(True, remote_receipt_id=f"rcpt-deq-{pid}")
        if op_type == "disable_pr_automerge":
            self.prs[pid] = PrSnapshot(**{**snap.__dict__, "auto_merge_enabled": False})
            return TransportResult(True, remote_receipt_id=f"rcpt-noam-{pid}")
        if op_type == "merge_pr":
            self.prs[pid] = PrSnapshot(
                **{
                    **snap.__dict__,
                    "state": "MERGED",
                    "merge_queue_entry_id": None,
                    "merged_at": snap.merged_at or "2026-11-29T12:00:00+00:00",
                }
            )
            return TransportResult(True, remote_receipt_id=f"rcpt-merge-{pid}")
        raise AutopilotError(f"Unknown op_type in FakeGitHubTransport: {op_type}")


def _parse_iso_utc_safe(raw: Any) -> dt.datetime | None:
    if not raw:
        return None
    try:
        parsed = dt.datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def reconcile_published_prs_for_project(
    *,
    db: AutopilotDB,
    cfg: Any,
    transport: GitHubTransport,
    dispatcher_epoch: int,
    dispatcher_lock_held: bool,
    snapshots_by_unit: dict[str, PrSnapshot],
    closed_issue_states_by_unit: dict[str, str] | None = None,
    managed_gitdir_by_repo: dict[str, tuple[Path, str]] | None = None,
    now: dt.datetime | None = None,
    max_merges: int = 1,
    has_separate_merge_token: bool = False,
    merge_login: str = "",
) -> dict[str, Any]:
    """Zero-token PR follow-up & safe supervised auto-merge state machine for `published` issue units."""
    from .models import now_iso, now_utc
    from .onboard import inspect_repo_prod_cd_risk

    ref_now = now or now_utc()
    merged_units: list[str] = []
    closed_issue_units: list[str] = []
    auto_merged_units: list[str] = []
    requeued_units: list[str] = []
    escalated_units: list[str] = []
    deferred_merges: list[dict[str, str]] = []
    merges_done = 0

    extra = dict(getattr(cfg, "extra", None) or {})
    raw_max_cycles = extra.get("max_pr_followup_cycles")
    max_cycles = min(5, max(1, int(raw_max_cycles))) if isinstance(raw_max_cycles, int) and not isinstance(raw_max_cycles, bool) else 3
    raw_soak = extra.get("auto_merge_min_soak_sec")
    min_soak_sec = max(0, int(raw_soak)) if isinstance(raw_soak, int) and not isinstance(raw_soak, bool) else 300
    raw_stale_h = extra.get("pr_stale_timeout_hours")
    stale_timeout_hours = max(1, int(raw_stale_h)) if isinstance(raw_stale_h, int) and not isinstance(raw_stale_h, bool) else 24
    allow_no_ci = bool(extra.get("allow_merge_without_ci", False))
    auto_merge_configured = bool(extra.get("auto_merge_pr", False)) and str(cfg.trust_tier) in ("T3", "T4")
    # The autonomy brake: when recent quality dropped, auto-MERGE pauses host-wide (PRs are still produced and stay open).
    breaker_open = auto_merge_configured and circuit_breaker.is_open(db.db_path.parent)
    auto_merge_enabled = auto_merge_configured and not breaker_open
    allow_single_tok = bool(extra.get("allow_single_token_auto_merge", False))
    raw_mf = extra.get("max_pr_changed_files")
    max_files = int(raw_mf) if isinstance(raw_mf, int) and not isinstance(raw_mf, bool) else 25
    raw_ml = extra.get("max_pr_diff_lines")
    max_lines = int(raw_ml) if isinstance(raw_ml, int) and not isinstance(raw_ml, bool) else 1200
    behind_synced_this_tick = 0
    behind_inflight_in_db = db.has_inflight_behind_sync_for_project(cfg.project_id)
    has_up_to_date_ready_pr = any(
        s is not None
        and s.state == "OPEN"
        and not s.is_draft
        and s.mergeable == "MERGEABLE"
        and s.merge_state_status not in ("BEHIND", "DIRTY", "BLOCKED")
        and s.checks_state != "FAILURE"
        for s in snapshots_by_unit.values()
    )

    for unit in db.list_published_units_for_followup(cfg.project_id, limit=20):
        uk = str(unit["unit_key"])
        repo = str(unit.get("repo") or "")
        pr_id = str(unit.get("pr_id") or "")
        cand = str(unit.get("current_candidate_sha") or "")
        if not repo or not pr_id or not cand:
            continue
        snap = snapshots_by_unit.get(uk)
        if snap is None:
            continue
        scope = db.resolve_unit_scope_and_pending(uk, pr_id=pr_id)
        if scope.any_veto != 0 or scope.pending_cnt != 0:
            continue

        if snap.state == "MERGED":
            req_dev_acc = bool(cfg.extra.get("require_dev_acceptance"))
            if db.mark_unit_merged(
                uk,
                merged_at=snap.merged_at or now_iso(),
                merged_head_oid=snap.head_ref_oid,
                require_dev_acceptance=req_dev_acc,
            ):
                merged_units.append(uk)
            continue

        if snap.state == "CLOSED":
            if snap.pr_id != pr_id:
                continue
            ino = int(unit.get("issue_number") or 0)
            issue_state: str | None = None
            if closed_issue_states_by_unit is not None and uk in closed_issue_states_by_unit:
                issue_state = closed_issue_states_by_unit[uk]
            elif ino > 0:
                fetch_issue_state = getattr(transport, "fetch_issue_state", None)
                if callable(fetch_issue_state):
                    issue_state = fetch_issue_state(repo, ino)
            if str(issue_state or "").upper() == "CLOSED":
                if db.mark_published_unit_done_if_unchanged(
                    uk, expected_candidate_sha=cand, expected_pr_id=pr_id
                ):
                    closed_issue_units.append(uk)
                continue
            if db.mark_published_unit_needs_human_if_unchanged(
                uk, expected_candidate_sha=cand, reason="PR closed without merging"
            ):
                escalated_units.append(uk)
            continue

        if snap.state != "OPEN":
            continue

        if snap.head_ref_oid != cand:
            if db.mark_published_unit_needs_human_if_unchanged(
                uk,
                expected_candidate_sha=cand,
                reason=f"External commit pushed to PR branch ({snap.head_ref_oid[:12]} != {cand[:12]}); refusing overwrite",
            ):
                escalated_units.append(uk)
            continue

        pub_at_str = str(unit.get("published_at") or unit.get("updated_at") or "")
        pub_dt = _parse_iso_utc_safe(pub_at_str)
        cr_dt = _parse_iso_utc_safe(snap.latest_change_request_at)
        has_fresh_cr = bool(
            snap.latest_change_request_at
            and (
                (snap.latest_change_request_oid and snap.latest_change_request_oid == cand)
                or (cr_dt is not None and pub_dt is not None and cr_dt > pub_dt)
            )
        )
        is_conflict = snap.mergeable == "CONFLICTING" or snap.merge_state_status == "DIRTY"
        is_ci_fail = snap.checks_state == "FAILURE"
        risk_block_pre = unit_blocks_auto_merge(unit)
        if risk_block_pre == [SCAN_FAILED]:
            risk_block_pre = []
        is_behind_strict = (
            auto_merge_enabled
            and bool(extra.get("pr_followup_enabled", False))
            and not risk_block_pre
            and not breaker_open
            and not snap.is_draft
            and snap.mergeable == "MERGEABLE"
            and snap.merge_state_status == "BEHIND"
        )
        is_pure_behind = is_behind_strict and not (is_conflict or is_ci_fail or has_fresh_cr)
        if is_pure_behind and (
            behind_synced_this_tick >= 1 or merges_done >= 1 or behind_inflight_in_db or has_up_to_date_ready_pr
        ):
            # Sync at most ONE head-of-queue BEHIND PR at a time (and wait if an already-synced Ready PR is ahead running CI/soak)
            # so advancing main never triggers an O(N^2) CI stampede across ticks!
            deferred_merges.append({"unit_key": uk, "reason": "behind_base_queued"})
            continue

        if is_conflict or is_ci_fail or has_fresh_cr or is_behind_strict:
            tags: list[str] = []
            fb_parts: list[str] = [f"PR follow-up triggered for head `{cand[:12]}` against `{cfg.authorized_base_ref}`:"]
            if is_conflict:
                tags.append("conflict")
                fb_parts.append(
                    f"- Merge conflict detected (mergeable={snap.mergeable}, mergeStateStatus={snap.merge_state_status}); "
                    "rebase cleanly onto latest base branch and resolve all conflicts."
                )
            elif is_behind_strict:
                tags.append("behind_base")
                fb_parts.append(
                    f"- [BEHIND_BASE_FAST_SYNC:{cand}] Base branch `{cfg.authorized_base_ref}` advanced under strict branch protection "
                    "(mergeStateStatus=BEHIND); rebase cleanly onto latest base branch so auto-merge can proceed."
                )
            if is_ci_fail:
                tags.append("ci_failure")
                chk_list = ", ".join(snap.failed_checks) if snap.failed_checks else "CI check failed"
                fb_parts.append(f"- GitHub CI checks failed on commit `{cand[:12]}`: {chk_list}")
            if has_fresh_cr:
                tags.append("changes_requested")
                fb_parts.append(f"- Trusted reviewer requested changes:\n{snap.review_comments_excerpt}")
            cur_base_sha = str((managed_gitdir_by_repo or {}).get(repo, (None, ""))[1] or "")
            wm_extra = f":base-{cur_base_sha[:16]}" if (is_pure_behind and cur_base_sha) else ""
            watermark = f"{cand}:{'+'.join(tags)}:{','.join(snap.failed_checks)}:{snap.latest_change_request_at or ''}{wm_extra}"[:240]
            # Check duplicate watermark BEFORE reverting Ready -> Draft so a repeated tick never strands a Ready PR in Draft!
            if watermark and str(unit.get("pr_feedback_watermark") or "") == watermark:
                continue
            # push_branch strictly enforces that an existing PR is Draft; revert Ready -> Draft BEFORE re-queuing!
            reverted_to_draft = False
            if not snap.is_draft:
                tr_d = transport.send_single_mutation(
                    repo=repo,
                    op_type="convert_pr_to_draft",
                    payload={"pullRequestId": pr_id},
                )
                if not tr_d.ok:
                    deferred_merges.append({"unit_key": uk, "reason": f"draft_revert_failed:{tr_d.error_detail}"})
                    continue
                reverted_to_draft = True
            if is_ci_fail and db.get_candidate_verify_status(uk, cand) == 0:
                db.record_event("ci_parity_miss", uk, f"{cfg.project_id}|{cand[:12]}|{', '.join(snap.failed_checks) or 'CI check failed'}")
            # Only waive follow-up budget when we have a concrete new base_sha that differs from cand; otherwise cap normally to prevent infinite loops.
            waive_budget = bool(is_pure_behind and cur_base_sha and cur_base_sha != cand)
            rq_st = db.requeue_unit_for_pr_followup(
                uk,
                expected_candidate_sha=cand,
                feedback_text="\n".join(fb_parts),
                watermark=watermark,
                max_cycles=max_cycles,
                count_against_budget=not waive_budget,
            )
            if rq_st == "requeued":
                requeued_units.append(uk)
                if is_pure_behind:
                    behind_synced_this_tick += 1
            elif rq_st == "exhausted":
                escalated_units.append(uk)
            elif reverted_to_draft and is_pure_behind:
                # Requeue raced (stale/duplicate): restore Ready state so a healthy PR is never left stranded in Draft!
                transport.send_single_mutation(
                    repo=repo,
                    op_type="mark_pr_ready",
                    payload={"pullRequestId": pr_id},
                )
            continue

        checks_ok = snap.checks_state == "SUCCESS" or (allow_no_ci and snap.checks_state == "NONE")
        # High-risk classes (money / access control / privacy / prod / supply chain / destructive data ...) are never auto-merged.
        if breaker_open and not snap.is_draft and snap.mergeable == "MERGEABLE" and snap.state == "OPEN":
            deferred_merges.append({"unit_key": uk, "reason": "circuit_breaker_open"})
        risk_block = unit_blocks_auto_merge(unit)
        if risk_block == [SCAN_FAILED]:
            risk_block = []  # a failed scan is retried at merge time (step 3b); it never becomes a permanent verdict
        if risk_block and auto_merge_enabled:
            deferred_merges.append({"unit_key": uk, "reason": f"high_risk_requires_human:{','.join(risk_block)}"})
            continue  # a risky PR waits for its human; it must not fall into the 24h stale-escalation below
        if (
            auto_merge_enabled
            and not risk_block
            and not snap.is_draft
            and snap.mergeable == "MERGEABLE"
            and snap.base_ref_name == cfg.authorized_base_ref
            and snap.review_decision != "CHANGES_REQUESTED"
            and checks_ok
        ):
            # 0. Enforce per-tick auto-merge budget INSIDE this branch so healthy PRs NEVER fall through to stale timeout!
            if int(max_merges) <= 0 or merges_done >= int(max_merges):
                deferred_merges.append({"unit_key": uk, "reason": "merge_budget_exhausted"})
                continue
            # 1. Enforce soak window fail-closed so CI checks finish registering and humans have a veto window.
            if min_soak_sec > 0:
                if pub_dt is None:
                    deferred_merges.append({"unit_key": uk, "reason": "soak_window:unparseable_published_at"})
                    continue
                elapsed_sec = (ref_now - pub_dt).total_seconds()
                if elapsed_sec < min_soak_sec:
                    deferred_merges.append({"unit_key": uk, "reason": f"soak_window:{int(elapsed_sec)}s/{min_soak_sec}s"})
                    continue

            # 2. Enforce separate merge token unless operator explicitly opted into single-token auto-merge.
            use_sep_tok = bool(str(getattr(cfg, "merge_token_file", "") or "").strip())
            if use_sep_tok:
                if not has_separate_merge_token or not merge_login:
                    deferred_merges.append({"unit_key": uk, "reason": "waiting_merge_token"})
                    continue
                bot_l = str(transport.bot_login or "").strip()
                if bot_l and merge_login == bot_l:
                    deferred_merges.append({"unit_key": uk, "reason": "merge_token_same_login_as_worker"})
                    continue
            elif not allow_single_tok:
                deferred_merges.append({"unit_key": uk, "reason": "missing_merge_token_or_single_token_opt_in"})
                continue

            # 3. Enforce Production CD Gate strictly from authoritative managed_gitdir@base_sha (NEVER fall back to local workspace!)
            mg_info = (managed_gitdir_by_repo or {}).get(repo)
            if mg_info is None:
                deferred_merges.append({"unit_key": uk, "reason": "prod_cd_gate_base_unavailable"})
                continue
            cd_gate = inspect_repo_prod_cd_risk(
                managed_gitdir=mg_info[0], base_sha=mg_info[1], base_ref=cfg.authorized_base_ref
            )
            attested_sha = str(extra.get("prod_cd_gate_workflows_sha") or "").strip()
            if cd_gate["auto_prod_deploy_on_base"]:
                deferred_merges.append(
                    {"unit_key": uk, "reason": f"prod_cd_gate_veto:{cd_gate['flagged_workflows']}"}
                )
                continue
            if not attested_sha or attested_sha != str(cd_gate["workflows_tree_sha"]):
                deferred_merges.append(
                    {
                        "unit_key": uk,
                        "reason": f"prod_cd_gate_attestation_mismatch:expected={cd_gate['workflows_tree_sha']},got={attested_sha or 'unset'}",
                    }
                )
                continue

            # 3b. A unit published before the risk scan existed (or by an older worker) was never scanned: scan it NOW, fail closed.
            if unit.get("risk_classes_json") is None or unit_blocks_auto_merge(unit) == [SCAN_FAILED]:
                if scan_enabled(extra):
                    scanned = scan_candidate(mg_info[0], mg_info[1], cand, extra, triple_dot=True)
                    if SCAN_FAILED in scanned:
                        # Transient (missing object, timeout ...): do NOT persist the failure; block this tick, retry next tick.
                        deferred_merges.append({"unit_key": uk, "reason": "risk_scan_failed_retry_next_tick"})
                        continue
                    db.set_unit_risk_classes(uk, scanned)
                    if scanned:
                        deferred_merges.append({"unit_key": uk, "reason": f"high_risk_requires_human:{','.join(sorted(scanned))}"})
                        continue

            # 3c. Re-read the brake right before the merge: an owner `breaker hold` made after this tick started must still win.
            if circuit_breaker.is_open():
                deferred_merges.append({"unit_key": uk, "reason": "circuit_breaker_open"})
                continue

            # 4. Re-fetch LIVE PR snapshot inside dispatcher.lock right before preparing supervisor_merge op!
            live_snap = transport.fetch_pr_snapshot(repo, pr_id, snapshot_seq=db.current_op_seq())
            live_checks_ok = bool(
                live_snap is not None
                and (live_snap.checks_state == "SUCCESS" or (allow_no_ci and live_snap.checks_state == "NONE"))
            )
            if (
                live_snap is None
                or live_snap.state != "OPEN"
                or live_snap.is_draft
                or live_snap.head_ref_oid != cand
                or live_snap.base_ref_name != cfg.authorized_base_ref
                or live_snap.mergeable != "MERGEABLE"
                or live_snap.review_decision == "CHANGES_REQUESTED"
                or not live_checks_ok
            ):
                deferred_merges.append({"unit_key": uk, "reason": "live_snapshot_changed_before_merge"})
                continue

            try:
                op_id = db.prepare_supervisor_merge_op(
                    unit_key=uk,
                    dispatcher_epoch=dispatcher_epoch,
                    dispatcher_lock_held=dispatcher_lock_held,
                    candidate_sha=cand,
                    live_cfg_tier=str(cfg.trust_tier),
                    live_merge_paths=tuple(cfg.merge_paths),
                    live_base_ref=str(cfg.authorized_base_ref),
                    live_merge_method=str(cfg.merge_method),
                    use_merge_token=use_sep_tok,
                    merge_login=merge_login if use_sep_tok else str(transport.bot_login or ""),
                    allow_merge_without_ci=allow_no_ci,
                    max_changed_files=max_files,
                    max_diff_lines=max_lines,
                )
                grant = db.promote_op_to_in_flight(
                    op_id,
                    caller_owner_kind="supervisor_merge",
                    caller_epoch=dispatcher_epoch,
                    dispatcher_lock_held=dispatcher_lock_held,
                    all_scope_workers_terminated=True,
                )
                if not grant.granted:
                    deferred_merges.append({"unit_key": uk, "reason": "supervisor_merge_grant_denied"})
                    continue
                m_res = execute_granted_op(
                    grant=grant,
                    db=db,
                    transport=transport,
                    repo=repo,
                    has_separate_merge_token=has_separate_merge_token if use_sep_tok else False,
                )
                if m_res.get("status") == "succeeded_verified":
                    req_dev_acc = bool(cfg.extra.get("require_dev_acceptance"))
                    db.mark_unit_merged(
                        uk,
                        merged_at=now_iso(),
                        merged_head_oid=cand,
                        require_dev_acceptance=req_dev_acc,
                    )
                    merged_units.append(uk)
                    auto_merged_units.append(uk)
                    merges_done += 1
                else:
                    deferred_merges.append({"unit_key": uk, "reason": f"merge_status:{m_res.get('status')}"})
            except AutopilotError as exc:
                deferred_merges.append({"unit_key": uk, "reason": sanitize_terminal_text(str(exc), 200)})
            continue

        # 5. Stale/stuck PR timeout exit (non-draft PRs stuck in BEHIND/BLOCKED/PENDING beyond stale_timeout_hours)
        if (
            not snap.is_draft
            and pub_dt is not None
            and (ref_now - pub_dt).total_seconds() >= stale_timeout_hours * 3600
            and (
                snap.merge_state_status in ("BEHIND", "BLOCKED")
                or snap.checks_state == "PENDING"
                or auto_merge_enabled
            )
        ):
            if db.mark_published_unit_needs_human_if_unchanged(
                uk,
                expected_candidate_sha=cand,
                reason=(
                    f"PR stalled >={stale_timeout_hours}h "
                    f"(mergeable={snap.mergeable}, mergeState={snap.merge_state_status}, checks={snap.checks_state}, review={snap.review_decision})"
                ),
            ):
                escalated_units.append(uk)

    return {
        "project_id": cfg.project_id,
        "merged_units": merged_units,
        "closed_issue_units": closed_issue_units,
        "auto_merged_units": auto_merged_units,
        "requeued_units": requeued_units,
        "escalated_units": escalated_units,
        "deferred_merges": deferred_merges,
    }
