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
python3 tools/check_docs.py
python3 config/scripts/manifest.py --check
python3 config/scripts/validate_source.py
python3 - <<'PY'
import concurrent.futures, glob, os, subprocess, sys

mods = sorted(f"tests.{os.path.splitext(os.path.basename(p))[0]}" for p in glob.glob("tests/test_*.py"))
workers = max(2, min(6, os.cpu_count() or 4))

def run_one(mod: str) -> tuple[str, int, str]:
    proc = subprocess.run([sys.executable, "-m", "unittest", "-q", mod], capture_output=True, text=True, timeout=300)
    return mod, proc.returncode, proc.stdout + proc.stderr

failed = []
with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
    for mod, rc, out in pool.map(run_one, mods):
        if rc != 0:
            failed.append((mod, rc, out))
for mod, rc, out in failed:
    sys.stderr.write(f"\n=== FAILED: {mod} (exit {rc}) ===\n{out}\n")
print(f"Ran {len(mods)} test modules across {workers} workers; failed={len(failed)}")
sys.exit(1 if failed else 0)
PY
