# agent-autopilot

[中文](README.zh-CN.md)

Turns an assigned GitHub issue into a verified production release, with the owner involved only where it matters. Python 3.12+, standard library only, Linux.

An optional [read-only personal inbox](docs/STEWARD.md) runs separately. It is disabled by default and has its own package and state.

| Path | What |
| :--- | :--- |
| `autopilot/` | The gate (scheduler), kernel, plugins, and optional read-only `coordinator/` package |
| `config/` | [Portable MIT agent config](config/README.md), shared rules, skills, and sync toolkit (not deployed by `install/app.sh`) |
| `install/` | Host installation: users, launcher, logins, service, and probes |
| `tests/`, `tools/`, `check.sh` | Automated checks (`mypy`, `ruff`, hygiene, privacy, docs, config, unit tests) |
| [`AGENTS.md`](AGENTS.md) | Agent operating contract, hard invariants, and context pointers |
| [`docs/README.md`](docs/README.md) | Documentation map, conflict order, roadmap, ADRs, and changelog |
| [`docs/SPEC.md`](docs/SPEC.md) | The specification (normative) |
| [`docs/STATUS.md`](docs/STATUS.md) | Live status and operations handoff |
| [`docs/METRICS.md`](docs/METRICS.md) | Metric formulas |

```bash
./check.sh                                       # full gate: types, lint, hygiene, private, docs, config, tests
python3 config/scripts/validate_source.py        # offline check for portable config/
sudo install/app.sh install /opt/ap2/app         # deploy, from a checkout of merged master
python3 -m autopilot config show|check|describe  # configuration
```

## License

[MIT](LICENSE)
