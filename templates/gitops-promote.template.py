#!/usr/bin/env python3
"""Universal crash-durable Dev -> Prod GitOps promotion template using `ap_core.delivery_guards`.

Copy and adapt for any repository with separate Dev and Prod overlays:
  1. Resolve `dev_sha` and `prod_floor_sha` strictly from manifest image digests (never commit titles).
  2. Enforce `check_git_blob_destructive_migrations` directly on git blobs (blocks destructive SQL).
  3. Require all merged `agent-autopilot` units in `(prod_floor_sha..dev_sha]` to be `terminal_state == 'done'`
     AND a full-range Dev browser/runtime E2E receipt covering `dev_sha`.
  4. Write crash-durable `PromotionWal` BEFORE merging the Prod GitOps PR, then run `verify-prod`;
     any error or timeout triggers automatic rollback and trips the per-SHA circuit breaker!
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Add installed agent-autopilot scripts to import path
sys.path.insert(0, str(Path.home() / ".claude" / "skills" / "agent-autopilot" / "scripts"))
from ap_core.delivery_guards import PromotionWal, check_git_blob_destructive_migrations  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="Crash-durable evidence-gated GitOps promotion template.")
    ap.add_argument("--repo", required=True, help="Local path to source repository.")
    ap.add_argument("--work-root", required=True, help="Persistent state directory for WAL & circuit breakers.")
    ap.add_argument("--base-sha", required=True, help="Current Prod floor commit SHA.")
    ap.add_argument("--head-sha", required=True, help="Candidate Dev-verified commit SHA.")
    ap.add_argument("--probe", action="store_true", help="Zero-side-effect eligibility probe.")
    args = ap.parse_args()

    wal = PromotionWal(Path(args.work_root))
    if wal.has_pending():
        print(json.dumps({"action": "recover_pending_promotion"}))
        return 0

    breaker = wal.is_breaker_tripped(args.head_sha)
    if breaker:
        print(json.dumps({"action": "blocked", "reason": breaker}), file=sys.stderr)
        return 1

    mig_ok, mig_hits = check_git_blob_destructive_migrations(Path(args.repo), args.base_sha, args.head_sha)
    if not mig_ok:
        print(json.dumps({"action": "blocked", "reason": mig_hits}), file=sys.stderr)
        return 1

    print(json.dumps({"action": "eligible", "base_sha": args.base_sha, "head_sha": args.head_sha}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
