"""Hot-patch check for ``app.sh install``: has anyone changed the installed code since it was installed?

    app_drift.py write APP_DIR            record the hash of every file under APP_DIR/autopilot
    app_drift.py check LIVE SOURCE        compare the live copy with its record and with SOURCE (the tree
                                          about to be installed); exit 0 when the live copy is what was
                                          installed (or is already identical to SOURCE), 4 when it is not

A copy edited in place (a quick fix on the host) would be silently thrown away by the next install, and
its fix with it, so the install stops until someone has looked at the differences (FORCE_DRIFT=1 in
app.sh goes on anyway). A live copy with no record (installed before records existed) counts as
edited unless it equals SOURCE. Python caches are not part of the code.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

RECORD = ".installed-manifest.json"
DRIFT = 4


def _hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def files_of(top: Path) -> dict[str, str]:
    """Relative path -> content hash (or ``link:TARGET``) of everything under ``top/autopilot``."""
    found: dict[str, str] = {}
    base = top / "autopilot"
    for folder, names, files in os.walk(base):
        names[:] = sorted(n for n in names if n != "__pycache__")
        for name in sorted(files):
            if name.endswith((".pyc", ".pyo")):
                continue
            path = Path(folder, name)
            rel = path.relative_to(top).as_posix()
            found[rel] = f"link:{os.readlink(path)}" if path.is_symlink() else _hash(path)
    return found


def differences(before: dict[str, str], after: dict[str, str]) -> list[str]:
    """One line per file that is not the same in both: changed, only in ``before``, only in ``after``."""
    lines = []
    for path in sorted(before.keys() | after.keys()):
        if path not in after:
            lines.append(f"  only in the first: {path}")
        elif path not in before:
            lines.append(f"  only in the second: {path}")
        elif before[path] != after[path]:
            lines.append(f"  changed: {path}")
    return lines


def write(app: Path) -> None:
    (app / RECORD).write_text(json.dumps(files_of(app), indent=0, sort_keys=True) + "\n", encoding="utf-8")


def check(live: Path, source: Path) -> int:
    if not (live / "autopilot").is_dir():
        return 0  # nothing installed yet
    now, wanted = files_of(live), files_of(source)
    try:
        recorded: dict[str, str] | None = json.loads((live / RECORD).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        recorded = None
    if recorded is None:
        if now == wanted:
            return 0
        print(f"{live} has no install record (installed before records existed) and differs from {source}:")
        print("\n".join(differences(now, wanted)))
        print("Look at these (diff the live copy against the source) and keep what must be kept.")
        return DRIFT
    edited = differences(recorded, now)
    if edited:
        print(f"{live} was changed after it was installed (first = as installed, second = live now):")
        print("\n".join(edited))
        print("An install would throw these changes away. Differences to the tree being installed:")
        print("\n".join(differences(now, wanted)) or "  none")
        return DRIFT
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[1] == "write":
        write(Path(argv[2]))
        return 0
    if len(argv) == 4 and argv[1] == "check":
        return check(Path(argv[2]), Path(argv[3]))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
