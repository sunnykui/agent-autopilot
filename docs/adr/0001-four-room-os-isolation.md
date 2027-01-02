# ADR-0001: Four-Room OS User Isolation & Stdin/Stdout Patch Streaming

- **Status**: Accepted · **Date**: 2026-12-06

## Context
Running autonomous coding agents on the same OS account that holds GitHub tokens, cloud credentials, and merge authority allows buggy or prompt-injected candidate code to forge test/review receipts or push unreviewed commits.

## Decision
Split execution into separate Linux system identities (`gate`, `workspace`, `exec`, `review`, plus per-environment verification identities) as specified in [`../SPEC.md`](../SPEC.md) §4.1. Pass snapshots into isolated rooms over `stdin` and receive candidate patches over `stdout` through `install/launch.py`, with no persistent unix socket.

## Consequences
- Credentials never enter workspace or forensic rooms; no model CLI runs under the gate user.
- The gate independently validates test collection, exits, and review verdicts before pushing remote branches.
- Operational setup requires dedicated Linux users (`install/identities.sh`) and host-side checks (`install/service_check.py`, `install/probe_deps_cache.py`).

## Rejected Alternatives
- **Single-user execution with prompt-level rules**: Cannot prevent accidental or adversarial access to credentials or receipt files.
- **Persistent unix socket between workspace and gate**: Larger attack surface and stale-socket lifecycle bugs compared to scoped stdin/stdout streaming.
