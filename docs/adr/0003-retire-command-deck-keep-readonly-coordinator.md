# ADR-0003: Retire Custom Command Deck UI; Keep Read-Only `coordinator/` Kernel

- **Status**: Accepted · **Date**: 2027-01-02

## Context
A custom web Command Deck UI (`deck.html`, `deck_server.py`, and related bridge modules) accumulated ~6,179 lines of bespoke frontend/server code duplicating capabilities better handled by dedicated orchestration and chat clients.

## Decision
Remove the custom Command Deck UI and related bridge/test files (PR #52). Retain `autopilot/coordinator/` as a minimal, strictly read-only, opt-in personal inbox package that stays disabled by default and documented in [`../STEWARD.md`](../STEWARD.md).

## Consequences
- Dramatically smaller maintenance surface and clearer boundary between engineering gate and personal UI tools.
- Daily triage, review, and content workflows live outside this public repository in the owner's chosen orchestration client.
- No hidden background web server or write-capable personal bridge remains in `agent-autopilot`.

## Rejected Alternatives
- **Continuing to evolve a custom web UI inside `agent-autopilot`**: High UI/UX polish cost and duplicated session/automation primitives.
- **Deleting `autopilot/coordinator/` entirely**: Unnecessarily removes the already-audited, isolated read-only inbox core.
