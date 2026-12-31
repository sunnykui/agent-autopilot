# agent-autopilot

[中文](README.zh-CN.md)

Turns an assigned GitHub issue into a verified production release, with the owner involved only where it matters. Python 3.12+, standard library only, Linux.

An optional [read-only personal inbox](docs/STEWARD.md) runs separately. It is disabled by default and has its own package and state.

| Path | What |
| :--- | :--- |
| `autopilot/` | The gate (scheduler), kernel and plugins |
| `install/` | Host installation: users, launcher, logins, service |
| `tests/`, `tools/`, `check.sh` | Checks (needs `mypy` and `ruff`) |
| [`docs/SPEC.md`](docs/SPEC.md) | The specification (normative) |
| [`docs/STATUS.md`](docs/STATUS.md) | Current state and operations handoff |
| [`docs/METRICS.md`](docs/METRICS.md) | Metric formulas |

```bash
./check.sh                                       # type check, lint, hygiene, tests
sudo install/app.sh install /opt/ap2/app         # deploy, from a checkout of merged master
python3 -m autopilot config show|check|describe  # configuration
```

## License

[MIT](LICENSE)
