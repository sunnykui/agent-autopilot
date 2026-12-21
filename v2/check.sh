#!/usr/bin/env bash
# One command for local runs and CI: type check, lint, import rules, install scripts, private names, tests.
# MYPY and RUFF may point at executables outside PATH.
set -euo pipefail
cd "$(dirname "$0")"
"${MYPY:-mypy}"
"${RUFF:-ruff}" check .
python3 tools/check_code_hygiene.py
python3 tools/check_install.py
python3 tools/check_private.py  # set PRIVATE_WORDS to a list kept outside the repository
python3 -m unittest discover -s tests -t . -q
