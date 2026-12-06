#!/usr/bin/env bash
# One command for local runs and CI: type check, lint, import rules, tests.
# MYPY and RUFF may point at executables outside PATH.
set -euo pipefail
cd "$(dirname "$0")"
"${MYPY:-mypy}"
"${RUFF:-ruff}" check .
python3 tools/check_imports.py
python3 -m unittest discover -s tests -t . -q
