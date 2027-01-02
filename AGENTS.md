# agent-autopilot — Agent Operating Contract

- **Repo**: `agent-autopilot` (public MIT) · **Default branch**: `master` · **Runtime**: Python 3.12+, stdlib only (Linux host for gate deployment).
- **Goal**: Turn an assigned GitHub issue into a verified production release with minimal owner involvement, while hosting an optional read-only personal inbox (`autopilot/coordinator`) and a portable MIT multi-client agent configuration subtree (`config/`).

## Commands
- Full gate (mandatory before commit): `./check.sh`
- Targeted unit test: `python3 -m unittest tests.test_<name>`
- Portable config check: `python3 config/scripts/manifest.py --check && python3 config/scripts/validate_source.py`
- Config inspection: `python3 -m autopilot config show|check|describe`
- Production deploy (merged `master` only, authorized host): `sudo install/app.sh install /opt/ap2/app`

## Escalation Boundaries (Pause Only On)
1. Irreversible external side-effects (destructive DB migrations, deleting data/cloud resources, unapproved prod changes, remote push).
2. Changing rules, gates, protected paths, or verification criteria (`docs/SPEC.md` §3).
3. Two consecutive failed fix attempts on the same blocker without new evidence.

## Hard Invariants
1. **Public repo privacy**: Never commit private repository names, internal hostnames, staging domains, personal emails, credentials, or local home paths in code or docs (`tools/check_private.py`, `tools/check_docs.py`).
2. **Four-room OS isolation** (`docs/SPEC.md` §4.1): GitHub/cloud/deploy credentials never enter workspace or forensic rooms; no model CLI runs under the gate user; patches stream over stdin/stdout without a persistent unix socket.
3. **Read-only personal inbox boundary** (`docs/STEWARD.md`): `autopilot/coordinator` stays disabled by default, isolated from the engineering gate, and cannot create engineering issues or modify repos.
4. **`config/` deployment boundary** (`config/README.md`): `install/app.sh` deploys only `autopilot/`. Nothing under `config/` is copied into `/opt/ap2/app` or loaded by `autopilot-gate.service`.
5. **Code hygiene** (`tools/check_code_hygiene.py`, `pyproject.toml`): `mypy --strict` and `ruff` clean; no runtime `assert` or `# type: ignore` in `autopilot/` or `config/`; production code must not import `tests`.

## Context Pointers (Load on Demand)
- **Doc map & conflict order** → [`docs/README.md`](docs/README.md)
- **Live state, checks & next TODOs** → [`docs/STATUS.md`](docs/STATUS.md), then [`docs/ROADMAP.md`](docs/ROADMAP.md)
- **Normative spec & metric formulas** → [`docs/SPEC.md`](docs/SPEC.md), [`docs/METRICS.md`](docs/METRICS.md)
- **Decision rationale & rejected alternatives** → [`docs/adr/README.md`](docs/adr/README.md)
- **History of shipped milestones** → [`docs/CHANGELOG.md`](docs/CHANGELOG.md)
- **Optional read-only Steward inbox** → [`docs/STEWARD.md`](docs/STEWARD.md)
- **Portable multi-client agent config** → [`config/README.md`](config/README.md)
