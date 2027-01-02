# Documentation Map (`docs/`)

This directory follows a minimal **Diátaxis + MADR + progressive-disclosure** layout sized for a single-package Python platform with an adjacent `config/` subtree.

## Document Taxonomy

| Document | Type | Purpose |
| :--- | :--- | :--- |
| [`../AGENTS.md`](../AGENTS.md) | Entry contract | Always-loaded rules, commands, invariants, and pointers for AI agents |
| [`../README.md`](../README.md) / [`../README.zh-CN.md`](../README.zh-CN.md) | Overview | Human-facing quick start and directory table |
| [`SPEC.md`](SPEC.md) | Normative reference | Single authoritative specification for gate behavior, isolation, and acceptance |
| [`METRICS.md`](METRICS.md) | Normative reference | Metric formulas and fixed-minute rescue table (changing it is a rule change) |
| [`adr/README.md`](adr/README.md) | Decisions (Why) | Short MADR records explaining non-obvious architecture choices and rejected options |
| [`STATUS.md`](STATUS.md) | Live handoff | Current verified state on `master`, ordered next TODOs, and non-Git host state |
| [`ROADMAP.md`](ROADMAP.md) | Goals & plan | Mission, Done/Now/Next/Later milestones, and explicit non-goals |
| [`CHANGELOG.md`](CHANGELOG.md) | History | Sanitized reverse-chronological log of shipped milestones |
| [`STEWARD.md`](STEWARD.md) | Runbook / guide | Setup and usage for the optional read-only `autopilot/coordinator` inbox |
| [`../config/README.md`](../config/README.md) | Subsystem guide | Scope, layout, and offline validation commands for portable `config/` |

## Conflict Resolution Order

When two documents disagree, follow this precedence (highest first):

1. [`SPEC.md`](SPEC.md) (normative specification)
2. [`adr/`](adr/README.md) (accepted architecture decision records)
3. [`METRICS.md`](METRICS.md) (metric definitions and quotas)
4. [`STATUS.md`](STATUS.md) (current verified state)
5. [`../README.md`](../README.md) / [`../README.zh-CN.md`](../README.zh-CN.md)

Fix stale lower-precedence docs in the same PR when code or decisions change.
