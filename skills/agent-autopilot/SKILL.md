---
name: agent-autopilot
description: >-
  Universal 24x7 self-evolving autonomous issue-fixing and scheduled routine engine (`agent-autopilot`)
  with zero-token precheck probes, multi-ring bwrap + Landlock sandboxes, cross-family Claude <-> Codex
  referee loops, executable DoD gates, and single-mutation transactional GitHub reconciliation.
license: MIT
metadata:
  version: "0.1.0"
---

# agent-autopilot (24x7 Self-Evolving Issue & Routine Engine)

`agent-autopilot` turns any repository or recurring operational workflow into a safe, token-efficient, self-improving autonomous loop built on the 6 Chef Principles:

1. **Look at What AI Did (`01 看它做的`)**: `Scout` produces an executable `dod_check` BEFORE coding; `verify_ring` executes it offline on an immutable `$CLEAN_TREE` copy (plus optional headless Chrome UI check) with mandatory `uncertainties` slots.
2. **Give AI a 5-Second Map (`02 给张地图`)**: Human-authoritative `~/.config/agent-autopilot/projects/<id>/WORKFLOW.md` (`0600`) is physically separated from non-authoritative `~/.local/state/agent-autopilot/advisory/<id>/{PROJECT_MAP.md,feature-map.json}`.
3. **Turn Mistakes into Rules & Self-Evolving Risk Routing (`03 写进规矩`)**: `dream` distills defects into per-project `PITFALLS.md`, cross-project `advisory/GLOBAL_LESSONS.md` (automatically injected into Writers across all projects including cold-start repos, never shown to Referees), and `learned_risk_areas.json` (hotspots with `hits >= 2` automatically escalate to tri-family flagship review until 30 clean days elapse), alongside `proposals/<sig>/` and safe zero-risk cache cleanup. Reusable delivery guards (`scan_sql_for_destructive_ops`, `scan_python_static_safety`, `PromotionWal`) live in `ap_core/delivery_guards.py` and `templates/`.
4. **Dynamic Risk-Tiered & Model-Judged Cross-Family Referee Loop (`04 换 AI 当裁判`)**: With `extra.dynamic_multi_referee: true`, low-risk copy/docs/test changes (`<=4` files, `<=120` lines) use fast single-Claude (`claude-sonnet-5-5`), standard changes use single-Claude (`claude-opus-5-5`), and high-risk paths or model-emitted `ESCALATE_MULTI_REFEREE` fan out in parallel to all three independent families: Claude (`claude-fable-5-2`) + Codex (`gpt-6.2-astra`) + AGY (`gemini-4-carbon-high`) on symmetric read-only `/ap-review-bundle` up to 3 rounds (`N -> M -> 0`). Ambiguous/contradictory issues emit `NEEDS_HUMAN_DECISION:` on Round 1 to halt immediately and notify once.
5. **Shortcut = Right Answer (`05 捷径即答案`)**: Per-module `exemplar_files` + strict fill-in JSON schemas (`<= 300` char summary, 3-column defect table).
6. **Specialized Roles & Staircase Rollout (`06 分工干活，阶梯铺开`)**: `Scout -> Writer -> Referee`, starting at `max_in_progress = 1` (`T1`/`T2`) and stepping `[1, 2, 3]` only after `>= 10` 48h-matured clean runs + human `approve-promotion`.

## Common CLI Commands

```bash
# 1. Verify sandbox, linger, native C binaries, and onboarded projects
agent-autopilot doctor
agent-autopilot selftest --live

# 2. Onboard any GitHub repository (including cold-start stranger repos with zero SOP) or recurring routine
agent-autopilot onboard --project-id my-app --kind issue \
  --workspace /path/to/repo --repos org/my-app --base-ref main --tier T1 \
  --dynamic-multi-referee --bootstrap-repo-sop

agent-autopilot onboard --project-id my-cron --kind routine \
  --workspace /path/to/repo --interval-sec 1800 \
  --precheck-cmd "python3 scripts/has_todo.py" \
  --routine-prompt "Process pending items and update STATUS.md"

# 3. Zero-LLM-token precheck probe across all projects
agent-autopilot probe

# 4. Run a single deterministic cycle manually before enabling timer, or run host batch Dev acceptance
agent-autopilot run-once --project my-app
agent-autopilot accept-dev --project my-app

# 5. Inspect live systemd/cgroup & SQLite status (incl. active evolution experiments), run audit/dream, or apply/dismiss experiments
agent-autopilot top
agent-autopilot audit --readonly
agent-autopilot evolution list
agent-autopilot evolution apply <exp_id>
agent-autopilot dream
agent-autopilot veto org/my-app#42 --reason "hold for schema review"
agent-autopilot clear-veto org/my-app#42
```

## Operator Recovery & Dedicated Token Paths

- **Dedicated GitHub Tokens (Never in Repo or Chat)**: Write project-scoped tokens locally with `0600` permissions under `~/.config/agent-autopilot/tokens/<project_id>.gh_token` (e.g., `~/.config/agent-autopilot/tokens/my-app.gh_token`). Until present, zero-token precheck records `waiting_dedicated_token` without waking any model.
- **Ambiguous Remote Mutation (`unknown_paused`)**: Inspect `agent-autopilot top` (`pending_external_ops`), verify the original sender process has exited and inspect GitHub PR/branch state, then settle via `agent-autopilot resolve-op <op_id> --status succeeded_verified --receipt-id <id>` or `--status not_executed --unsent-proof <reason>`.
- **Stuck `reclaiming` Lease (`cred_ledger_tracked=2`)**: Indicates frozen cache storage is unmounted or a foreign backup entry was placed inside `runs/claim-<epoch>`. Check `last_error` in `agent-autopilot top`, inspect `~/.cache/agent-work/agent-autopilot/<project>/`, and re-run `agent-autopilot dispatch` once resolved.

## Delegated Thin Guard (`extra.delegated_isolation: thin`, default off)

Runs a `delegated` project's `delegated_cmd` with **no GitHub credential inside**: bwrap with an allowlisted home (shell profile not shown, only PATH and toolchain directories are taken from it; `~/.gitconfig` and `~/.cargo/config.toml` rebuilt from allowlisted settings without credentials, `url.*`, `http.*` or signing; model-CLI dirs rebuilt each run from allowlisted config only, host transcripts/state/sockets never visible, copied JSON/TOML config and `~/.claude.json` stripped of MCP servers, project state and key-like entries; package caches copy-on-write; model logins copied in without other logins such as MCP OAuth tokens, and after the run only their token fields are written back, when the account fields are present and unchanged and the host did not refresh that login meanwhile), Landlock TCP limited to `delegated_tcp_ports` (default 22/443) plus the broker, a seccomp filter against other stream transports such as MPTCP, `/var` masked, env allowlisted. `gh` and git reach GitHub only through a host broker holding the token: one repository, gh's own flag table (unknown/repeated flags refused), pushes only to `branch_prefix` branches whose `.github` equals the current base, merges only of verified agent PRs pinned with `--match-head-commit`; no PR reviews (an approval would count as the owner's). Only this repository's GitHub URLs are rewritten to the broker; other public GitHub dependencies are fetched directly without credentials.

- Host requirements, checked before a run is claimed: bubblewrap 0.11+ (overlay support; Ubuntu 24.04 ships 0.9), Linux 6.12+ (Landlock ABI 6), x86_64 or aarch64. 32-bit programs do not run inside.
- Port 80 is closed by default: on a cloud host `http://169.254.169.254` would hand the guard the instance's credentials. Add 80 to `delegated_tcp_ports` only where there is no such service. UDP is not limited.
- `~/.ssh/config` must not use `Include` when `delegated_ssh_hosts` is set (key sharing could not be checked).
- Keys: `delegated_rw_paths` (extra writable dirs; the workspace is always writable), `delegated_ro_paths`, `delegated_ssh_hosts` (plain Host aliases with explicit HostName; never GitHub; keys must be dedicated: not default `id_*` names, not used by any other Host block, not in this host's `authorized_keys`), `delegated_dispatch_workflows` (workflow files `gh workflow run` may dispatch, on the base or an agent branch), `delegated_tcp_ports`.
- The workspace must be a repository of its own: a `.git` shared with a worktree outside the guard is refused.
- Temporary files in `delegated_cmd` belong in `/tmp` (guard-private); `XDG_RUNTIME_DIR` and token-like variables are not passed in.
- Broker audit: `$STATE/delegated-broker/<project>/audit-<claim>.jsonl`; overlay/private state per slot: `$STATE/delegated-guard/<project>/slot-<n>/`.

## Universal Execution & Throughput Rules (Cross-Project Lessons)

These rules apply to every onboarded repository regardless of stack:

1. **Decouple Parallel Work from Exclusive Resources (Batch-Train Verification)**: Within approved project (`max_in_progress`) and host (`max_global_in_progress`) concurrency limits (preserving shared-PR write locks), run coding, local tests, independent review, and cloud CI in parallel across isolated worktrees; serialize ONLY truly exclusive physical resources (e.g., a single interactive desktop testbed). Batch heavy post-merge regression suites into unified train runs instead of running full regression after every small merge.
2. **Never Hold a Concurrency Slot Waiting on Cloud CI**: Complete branch push **and** PR creation/update first, then release the slot immediately. Native `issue` units finish upon reaching `published`; for `delegated` runners that implement multi-step resume prechecks, record project-local `wake_after` and let CI-aware zero-token precheck resume the unit once checks finish and schedule/cooldown gates allow.
3. **Front-Load Quick Review Before Expensive External E2E**: Keep mandatory local DoD / configured UI checks ahead of the formal referee unchanged; run an extra fast code review before expensive **external / real-machine / slow cloud-build** E2E outside local DoD so logic and boundary defects are fixed in minutes instead of forcing a second full E2E cycle.
4. **Probe Unverified Platform or External Behavior First**: Before implementing against OS internals, UI/accessibility events, or external services, run a fast read-only diagnostic probe to confirm the expected events/paths actually occur.
5. **Safe Process Waiting & Timeout-Gated Hang Recovery**: Wait on same-shell children with `wait "$pid"` (preserving exit status). For cross-shell tasks, prefer explicit PID/receipt checks; never use `pgrep -f <cmd>` self-matching loops, brittle line-start `^rc=`/`done=` polling, or bare `tail --pid` without `-f` (note: `tail --pid=<pid> -f /dev/null` requires GNU `tail`, is unsupported on macOS, does not propagate exit codes, and hangs on unreaped zombies — always pair with a timeout and inspect the task receipt separately). Do NOT kill a worker solely because it is idle in `ep_poll` after a `Stop` hook (hooks may trigger continued turns awaiting network I/O); terminate only after supervisor timeout confirmation and worker-identity verification, releasing the slot through normal cgroup exit/reclaim.
6. **Two-Phase Issue Closure (`Refs #N` + Host Batch Dev Acceptance) & Transactional 5xx Reconciliation**: Candidate PRs use `Refs #<N>` (never auto-closing `Fixes/Closes #<N>`). Before entering `model_ring`, host intake recursively expands all linked GitHub issues/PRs/commits/files and reference URLs (`strict_issue_links: true`), halting as `needs-human` (`needs_context`) if any reference cannot be read. Authoritative `WORKFLOW.md` Markdown invariants (`prompt_body`) are injected into Scout, Writer (enforcing `Red -> Green` test-first + owning-boundary root-cause fixes), and `/ap-review-bundle/workflow_invariants.md` for Referees. When `extra.require_dev_acceptance: true` is set, merged PRs park in `awaiting_dev_acceptance` until host-side batch E2E (`agent-autopilot accept-dev --project <id>`) verifies the deployed app in a real browser and posts an auditable receipt (feeding live E2E failures back into `pitfalls` + `dream` self-evolution). On HTTP 5xx during remote merge, reconcile by the original `op_id`.
7. **Closed-Loop Zero-Token Self-Evolution Experiments (`evolution_experiments`)**: `agent-autopilot audit` (and `autopilot-dream`, running outside `dispatcher.lock` with full fault isolation) evaluates ratio + own-7d-baseline metrics (`null_outcome_rate`, `<3m` `short_spin_rate`, `needs_human_or_failure_rate`, `throughput_burn_stall`, healthy-only `slot_underutilization`, `delegated_telemetry_missing`, `cost_or_turns_regression`, `high_review_rework`, `cross_family_gap`, and deep stale cache) without polluting code `pitfalls`. Active experiments surface directly in `agent-autopilot top` and can be executed via `agent-autopilot evolution apply <exp_id>` (or dismissed). After `review_after`, the next audit re-measures the metric against its baseline and either marks `verified_better` or automatically executes `rollback_payload` (`rolled_back`). Delegated runners report token/cost telemetry to `AUTOPILOT_TELEMETRY_OUT` so `delegated-exec` ingests them into `turn_usage_ledger`.
8. **Verification-as-CLI & Risk-Tiered Gates**: Package recurring runtime/UI/device checks into deterministic, self-cleaning project CLIs returning structured JSON evidence + exit codes instead of letting agents re-invent ad-hoc test scripts each turn. Match verification depth to reversibility: fast unit/lint + daily commit sampling for low-risk reversible work; real runtime `verify_cli` execution for runtime/interactive changes; hard path gates + explicit human approval for irreversible changes (migrations, billing, auth, external sends).
9. **Accumulate & Upgrade Repeated Mistakes into Hard Constraints**: Log non-blocking code smells, flaky tests, and repeated review rejections into an observation buffer before launching piecemeal patch PRs; once a pattern repeats (`hits >= 2`), fix the root cause once via directory structure, type narrowing, lint rules, file-size ratchets, or shared test fixtures.
10. **Mine Real Human Interventions & Keep Skills Thin**: Treat every manual intervention (`veto`, manual branch takeover, chat correction) as a primary evolution signal to identify missing deterministic tools or guardrails; periodically prune overly prescriptive command details from Skills as models improve, keeping Skills focused on goals, decision criteria, and hard boundaries. Full methodology: [`docs/BEST_PRACTICES.md`](../../docs/BEST_PRACTICES.md).
