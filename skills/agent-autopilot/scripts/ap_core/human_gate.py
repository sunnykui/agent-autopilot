"""Single source of truth for 'when MUST autopilot wait for a human?'.

Policy `extra.human_gate`:
  * "strict"          (library default) - every escalation parks the unit for a human, as before.
  * "high_risk_only"  - ONLY irreversible/high-blast-radius actions wait for a human; every other situation is decided by the
                        agent itself (retry, adapt, drop the forbidden edit, proceed with its own recommended choice, record
                        the outcome). The human gate stays at the PR (Draft, merged by a person) and on these four classes:
                          db_migration      schema / migration changes
                          destructive_data  dropping/truncating/deleting databases or data
                          secret_change     creating or changing secrets, keys, credentials
                          integrity         safety-invariant anomalies of autopilot's own state (vetoes, lease/OID mismatch,
                                            MERGED-PR mismatch ...). Never auto-decided: they mean state may be corrupt.

Every call site that is about to park a unit for a human goes through `needs_human()`; the contract test enforces that no
escalation bypasses this module.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

HIGH_RISK_CATEGORIES = frozenset({"db_migration", "destructive_data", "secret_change", "prod_change", "integrity"})
POLICIES = ("strict", "high_risk_only")

_SECRET_DIR_RE = re.compile(r"(^|/)(\.ssh|\.aws|certs|certificates|keys|secrets)/")
_SECRET_FILE_RE = re.compile(r"(^|/)(\.netrc|\.git-credentials|\.pypirc|\.npmrc|\.envrc)$")
_MIGRATION_RE = re.compile(r"(^|/)(prisma|migrations)(/|$)")
_PROD_RE = re.compile(r"(^|/)apps/[^/]*prod[^/]*/|(^|/)apps/[^/]+/prod(/|$)|(^|/)apps/argocd/|argocd", re.I)
_BASENAME_SUFFIX = "(matches case-insensitive global_hard_stop_basenames)"
_ANCHORED_SUFFIX = "(matches global_hard_stop_anchored)"


def policy_of(extra: Mapping[str, Any] | None) -> str:
    raw = (extra or {}).get("human_gate", "strict")
    return raw if raw in POLICIES else "strict"


def needs_human(extra: Mapping[str, Any] | None, category: str) -> bool:
    """True when this situation must park the unit for a human under the project's policy."""
    if policy_of(extra) == "strict":
        return True
    return category in HIGH_RISK_CATEGORIES


def classify_hard_stop_hit(violation: str) -> str:
    """Classify one `ScopeViolationError` entry about a hard-stop path.

    Returns a high-risk category, or 'harness_or_ci' for CI/agent-config/verifier/prod-deploy paths that the writer simply may
    not edit (those are dropped and the writer is told so, never escalated).
    """
    v = str(violation)
    if v.endswith(_BASENAME_SUFFIX):
        return "secret_change"
    path = v[: -len(_ANCHORED_SUFFIX)].strip() if v.endswith(_ANCHORED_SUFFIX) else v.split(" (", 1)[0].strip()
    if _MIGRATION_RE.search(path):
        return "db_migration"
    if _SECRET_DIR_RE.search(path) or _SECRET_FILE_RE.search(path):
        return "secret_change"
    if _PROD_RE.search(path):
        return "prod_change"
    return "harness_or_ci"


def hard_stop_requires_human(extra: Mapping[str, Any] | None, violations: list[str]) -> bool:
    """A hard-stop hit waits for a human only if ANY of its paths is high-risk (or the policy is strict)."""
    if policy_of(extra) == "strict":
        return True
    return any(classify_hard_stop_hit(v) in HIGH_RISK_CATEGORIES for v in violations)


# Autonomous recovery budget when the pipeline cannot converge (review/verify/retry exhaustion): full fresh cycles with growing
# back-off. The failures are already recorded as pitfalls, so each cycle starts better informed. Only after the last cycle does
# the agent stop on its own decision and leave a factual report - it does not ask a human to review.
AUTO_RECOVERY_MAX_CYCLES = 2
AUTO_RECOVERY_BASE_BACKOFF_SEC = 1800


def auto_recovery_backoff_sec(cycle: int) -> int:
    """30 min, 60 min for cycles 1, 2."""
    return AUTO_RECOVERY_BASE_BACKOFF_SEC * (2 ** max(0, int(cycle) - 1))
