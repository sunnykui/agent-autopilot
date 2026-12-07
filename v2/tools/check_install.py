"""Install-script check: every ``install/*.sh`` is valid shell that stops on the first error, and every
Python program it carries in a here-document compiles.

A here-document is the easy place for a mistake nobody runs until install day: a delimiter that ends the
text early, a quote that breaks the program. Exit code 1 and one line per finding.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

HEREDOC = re.compile(r"python3\b[^\n]*<<\s*'(\w+)'\n(.*?)\n\1\n", re.S)


def problems(script: Path) -> list[str]:
    text = script.read_text(encoding="utf-8")
    found = []
    syntax = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
    if syntax.returncode:
        found.append(f"{script.name}: bash -n: {syntax.stderr.strip()}")
    # -e may be left out only with the reason written next to it ("# no -e: ..."), as a probe does whose
    # every attempt is meant to fail.
    if "\nset -euo pipefail\n" not in text and not ("\nset -uo pipefail" in text and "# no -e: " in text):
        found.append(f"{script.name}: needs set -euo pipefail (or set -uo pipefail with a '# no -e: ' reason)")
    for match in HEREDOC.finditer(text):
        line = text[: match.start(2)].count("\n") + 1
        try:
            compile(match.group(2), f"{script.name}:{line}", "exec")
        except SyntaxError as error:
            found.append(f"{script.name}:{line + (error.lineno or 1) - 1}: Python here-document: {error.msg}")
    return found


def main() -> int:
    root = Path(__file__).resolve().parent.parent / "install"
    found = [p for script in sorted(root.glob("*.sh")) for p in problems(script)]
    for line in found:
        print(line)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
