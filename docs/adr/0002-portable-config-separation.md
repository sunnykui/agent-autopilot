# ADR-0002: Co-locate Portable MIT `config/` Without Coupling Gate Deployment

- **Status**: Accepted · **Date**: 2026-12-31

## Context
General-purpose multi-client agent rules, first-party MIT skills, and offline sync/validation scripts were previously maintained in a separate config repository alongside private host inventories and personal notes, causing drift and duplication.

## Decision
Keep the MIT-licensed portable engine and skills under `config/` in this public repository, while strictly isolating them from the gate runtime: `install/app.sh` deploys only `autopilot/` into `/opt/ap2/app`. Private host policies, MCP endpoints, personal overlays, and credentials remain in an external private repository.

## Consequences
- Single public source of truth for shared agent rules and offline sync/rollback tooling.
- `autopilot-gate.service` gains zero extra runtime surface or dependencies from `config/`.
- `./check.sh` validates both `autopilot/` and `config/` offline without touching `HOME`.

## Rejected Alternatives
- **Merging private context and host policies into this repo**: Violates public MIT open-source boundary and risks leaking personal/internal data.
- **Keeping `config/` in a third standalone repo**: Adds maintenance overhead for shared Python validation/hygiene tooling without improving isolation.
