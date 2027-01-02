# Changelog

Sanitized milestone history distilled from repository history and prior operational handoff notes. Private repository names, internal hosts, and staging domains are intentionally omitted.

## 2027-01-02
- **Documentation system upgrade**: Added root `AGENTS.md` / `CLAUDE.md`, `docs/README.md`, `docs/ROADMAP.md`, `docs/adr/` (ADR-0001..0003), sanitized `docs/SPEC.md`, split live `docs/STATUS.md` from this changelog, and added `tools/check_docs.py` + `config/` offline checks to `./check.sh`.
- **Retired custom Command Deck UI (PR #52)**: Removed 9 custom UI files (`-6,179` lines) after moving daily workflows to external orchestration/chat UIs; kept `autopilot/coordinator/` as a read-only, disabled-by-default package.

## 2027-01-01
- **Acceptance handoff reporting fix (PR #50)**: Separated `handed_off_to_acceptance` from delivered counts in `autopilot/gate/report.py` with unit test coverage.
- **URL ingest isolation (PR #51)**: Ran the coordinator's URL ingest in an empty directory with an allowlisted environment and stopped it failing on labels a repository lacks; verified on an isolated public testbed repository. The module it changed was removed with the Command Deck UI in PR #52.

## 2026-12-31
- **Portable agent config integration (`config/`)**: Migrated MIT-licensed shared rules, sync/validation/rollback scripts, client adapters, and 6 first-party skills into `config/`, isolated from `install/app.sh` engineering gate deployment.

## 2026-12-27
- **Single-branch repository layout**: Moved runtime code to the repository root with `master` as the sole production branch and deployment source.
- **Leak rate, live site verification & rule tickets**: Added 7-day leak-rate calculation (`gate/report.py`), post-merge browser verification (`gate/live.py` + reference `install/live_browser.py`), repeat-lesson rule tickets (`gate/rules.py`, default off), and historical review exam runner (`gate/exam.py`).
- **Self-releasing local review commands**: Allowed omitting `release_comment` when the host local-review command posts its own check signal.

## 2026-12-20
- **Cost pre-check, active stop & multi-host fixes**: Blocked expensive family resets when remaining budget is below `$3.0`; stopped running worker process groups promptly on `hold_labels` or issue closure; recorded `referee_retry` instead of hard deny when referee login/quota is unavailable; reused open PRs on hand-back; persisted `adopted_branch_head` across hosts; added `writer_format` auto-formatting before exit gates.

## 2026-12-18
- **Local review release gate**: Added `gate/local_review.py`, wired into `gate/flow.py`, so PR-only checks can be satisfied by a host-configured local command before falling back to cloud checks, with optional `max_reworks`.

## 2026-12-09
- **Unattended hardening**: Reopened closed issues on failed post-merge acceptance; disabled late-stage downgrade for high-risk/security findings; added 24h circuit-breaking for repeatedly failing model families; skipped spawning a second reviewer once the first emits blocking findings; added pre-push base sync, conflict fast-path sync, per-project dependency copying, Chinese HTML daily reports, and third-family convergence triage.

## 2026-12-08
- **Throughput, dispute loop & investigation**: Added read-only `investigate` command loop to pre-work analysis, `DISPUTE` adjudication by an independent family, `writer_family_reset` on repeated identical blockers, load-aware multi-host claiming, latest-run CI status selection, and `brake-auto` window reset on owner sign-off.

## 2026-12-07
- **Cutover & pre-work analysis**: Replaced legacy runner with v2 gate, added dependency caching (`/var/cache/ap2-deps`), added pre-work scope/feasibility analysis with external-link reading and redaction, and completed three-family adversarial review fixes.

## 2026-12-06
- **Initial architecture & Steps 1–6**: Completed `SPEC.md` v1.0, `METRICS.md`, 4-room OS isolation (`gate`, `workspace`, `exec`, `review`) with stdin/stdout launcher, kernel/broker/delivery/reconciliation layers, host probes (identity isolation, launcher, end-to-end flow), and shadow-mode runner.
