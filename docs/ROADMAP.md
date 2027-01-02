# agent-autopilot — Goals & Roadmap

## Mission

Turn an assigned GitHub issue into a verified production release while involving the owner only for irreversible actions, rule changes, or non-converging work ([`SPEC.md`](SPEC.md) §1). Target: `<= 2` owner interventions per week without trading away quality.

## Milestones

Milestones group the work; the order in which open items are picked up is set in [`STATUS.md`](STATUS.md) §2.

### Done
- [x] **M1 · Normative spec & OS isolation foundation**: [`SPEC.md`](SPEC.md) v1.0, [`METRICS.md`](METRICS.md), 4-room privilege separation, stdin/stdout launcher, and host probe suite.
- [x] **M2 · End-to-end engineering gate**: Intake, pre-work analysis & investigation, patch validation, cross-family review, `DISPUTE` adjudication, CI wait, delivery, rollback/fix-forward, and multi-host claim coordination.
- [x] **M3 · Hardening & quality loops**: Cost pre-check, active hold/close stop, `adopted_branch_head`, `writer_format`, local review release, leak-rate metrics, live browser verification (`report` mode), rule tickets (default off), and review exam runner.
- [x] **M4 · Portable `config/` & UI retirement**: Integrated MIT multi-client config toolkit under `config/`; retired custom web Command Deck UI (PR #52), keeping `autopilot/coordinator/` strictly read-only.
- [x] **M5 · Documentation system baseline**: Root `AGENTS.md`/`CLAUDE.md`, sanitized `STATUS.md`/`CHANGELOG.md`, `ROADMAP.md`, 3 core ADRs, and automated `tools/check_docs.py` in `./check.sh`.

### Now
- [ ] **N1 · Live verification `enforce` validation**: Prove post-merge fix-forward triggered by `acceptance.live` on a controlled staging target.
- [ ] **N2 · Review exam calibration**: Establish precision/recall baseline using private historical issues via `autopilot exam`.

### Next
- [ ] **X1 · Pilot `retro.rule_tickets`**: Turn recurring multi-ticket lessons into deterministic lint/CI checks starting in `open` mode.
- [ ] **X2 · Multi-host observability**: Consolidate daily reports and per-ticket spend across multiple gate hosts; add immediate service-failure alerting.

### Later
- [ ] **L1 · Approved destructive migrations**: Revisit automated execution of owner-signed schema migrations (`SPEC.md` §6.4 deferred items).
- [ ] **L2 · Launcher resource quotas**: Enforce disk quotas inside isolated workspaces and forensic rooms.

## Explicit Non-Goals

From [`SPEC.md`](SPEC.md) §1:
- General-purpose workflow engine or multi-tenant console.
- Replacing existing CI/CD systems or deploying third-party runtimes.
- Requiring GitHub Apps, bot accounts, fine-grained tokens, or org-owner approvals.
- Bundling private host inventories, credentials, personal context, or custom web UIs into this public repository.
