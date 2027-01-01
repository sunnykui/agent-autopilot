# Portable Agent Configuration (`config/`)

Standard-library toolkit, shared collaboration contract, client adapters, and portable first-party Skills for multi-client coding agents (Codex, Claude Code, Antigravity, Cursor, Pi, OpenCode, and optional compatible roots).

## Scope & Boundary

- **Zero external Python dependencies**: Python 3.12+ standard library only.
- **Separate from engineering service deployment**: `install/app.sh` deploys only `autopilot/` for the engineering gate. Nothing under `config/` is copied into `/opt/ap2/app` or loaded by `autopilot-gate.service`.
- **No private state or credentials**: Host inventories, MCP endpoints, model routing, OAuth tokens, session transcripts, and private memory repositories remain outside this tree in private user configuration.

## Layout

| Path | Responsibility |
| :--- | :--- |
| `config/scripts/` | Offline source validator, provenance manifest builder, scoped transactional installer (`sync.py`), and schema-v2 rollback receipts (`transaction_receipt.py`) |
| `config/shared/context/core.md` | Shared collaboration, parallelism, authorization, verification, and handoff rules |
| `config/shared/templates/task-state.md` | Durable `.agent/tasks/<task-id>/state.md` template validated by `validate_task_state.py` |
| `config/shared/playbook/references/` | On-demand engineering workflow and cross-client handoff capability matrix |
| `config/shared/skills/` | First-party MIT Agent Skills with self-contained scripts and references |
| `config/clients/` | Client-specific loading adapters (`adapter.md`) and generated entrypoints (`AGENTS.md`, `CLAUDE.md`, `global-agents.mdc`) |
| `config/manifests/` | Skill provenance (`installed-skills.json`), client routing (`skill-routing.json`), and host policy schema (`host-policy.json`, `host-policy.example.json`) |

## Usage

Validate the source tree offline (never reads `HOME` or touches live installations):

```bash
python3 config/scripts/manifest.py --check
python3 config/scripts/validate_source.py
```

Preview or apply a scoped context-and-skills installation into an isolated or user `HOME`:

```bash
python3 config/scripts/sync.py apply --repo-root config --home "$TARGET_HOME" --dry-run
python3 config/scripts/sync.py apply --repo-root config --home "$TARGET_HOME"
```

Preview or execute a transactional rollback from a recorded receipt:

```bash
python3 config/scripts/transaction_receipt.py "$BACKUP_DIR/transaction.json"
python3 config/scripts/transaction_receipt.py "$BACKUP_DIR/transaction.json" --apply
```
