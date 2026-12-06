"""Read v1's state for the shadow run and print it as one JSON document (run as v1's own user).

    python3 -I shadow_copy.py V1_DB V1_PROJECTS > snapshot.json

The caller (root) writes stdout into a new file it owns, so nothing v1 can write is ever touched with
more rights than v1 has. What is printed:

* ``projects``: rows of v1's ``projects`` table; ``units``: the columns of ``work_units`` the shadow
  compares, read in one transaction;
* ``workflows``: each ``<project>/WORKFLOW.md`` as text, never read through a symbolic link;
* the settings files are read before and after the database; if any changed, exit 3 (try next hour).
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import sys
import time
from pathlib import Path

NAME = re.compile(r"[A-Za-z0-9._-]{1,100}")
UNIT_COLUMNS = ("repo", "issue_number", "status", "pr_number", "risk_classes_json", "merged_at")


def read_plain(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"{path} is not a plain file")
        with os.fdopen(fd, "rb", closefd=False) as f:
            return f.read(1_000_000).decode("utf-8")
    finally:
        os.close(fd)


def workflows(projects: Path) -> dict[str, str]:
    out = {}
    for entry in sorted(projects.iterdir()):
        if not NAME.fullmatch(entry.name) or entry.is_symlink() or not entry.is_dir():
            continue
        file = entry / "WORKFLOW.md"
        if file.exists() or file.is_symlink():
            out[entry.name] = read_plain(file)
    return out


def snapshot(db: str, projects: str) -> dict[str, object] | None:
    before = workflows(Path(projects))
    connection = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        connection.execute("begin")
        rows = connection.execute("select project_id, kind, enabled from projects").fetchall()
        units = connection.execute(f"select {', '.join(UNIT_COLUMNS)} from work_units").fetchall()
        connection.execute("commit")
    finally:
        connection.close()
    after = workflows(Path(projects))
    if before != after:
        return None
    return {
        "version": 1,
        "copied_at": time.time(),
        "projects": [{"name": n, "kind": k, "enabled": bool(e)} for n, k, e in rows],
        "units": [dict(zip(UNIT_COLUMNS, row, strict=True)) for row in units],
        "workflows": after,
    }


def main(db: str, projects: str) -> int:
    data = snapshot(db, projects)
    if data is None:
        print("v1's settings changed while reading; try again next hour", file=sys.stderr)
        return 3
    json.dump(data, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
