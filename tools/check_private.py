"""Private-name check: the code stays free of real repositories and private names (open-sourceable).

* A repository written in code (``owner/repo#12``, ``github.com/owner/repo``, ``repos/owner/repo``)
  must use a placeholder owner: real ones belong in host configuration, outside the repository.
* Words in the file ``PRIVATE_WORDS`` names (one per line, ``#`` comments; kept outside the repository,
  since the list itself is private) must not appear anywhere in the tracked files, case-insensitively.
  Without ``PRIVATE_WORDS`` only the first and the last rule run.
* No personal mail address anywhere, prose included: an address at a personal mail service, or at a domain
  that contains a private word. Examples use example.com, *.invalid and the like.

Exit code 1 and one line per finding.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

PLACEHOLDER_OWNERS = {"o", "a", "owner", "org", "example"}
SLUG = re.compile(
    r"(?:(?<![\w/.-])([A-Za-z0-9][A-Za-z0-9-]{0,38})/[A-Za-z0-9][A-Za-z0-9._-]{0,99}#\d+)"
    r"|(?:github\.com/([A-Za-z0-9-]+)/[A-Za-z0-9._-]+)"
    r"|(?:\brepos/([A-Za-z0-9-]+)/[A-Za-z0-9._-]+)"
)

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})")
PERSONAL_MAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com",
                 "me.com", "privaterelay.appleid.com", "qq.com", "163.com", "126.com", "foxmail.com", "proton.me",
                 "protonmail.com", "aol.com", "sina.com", "yeah.net"}  # fmt: skip


def personal_mail(domain: str, words: list[str]) -> bool:
    domain = domain.lower()
    return domain in PERSONAL_MAIL or any(w in domain for w in words)


def tracked(root: Path) -> list[Path]:
    # Files not added yet too (2026-12-08: a new script passed every check until it was committed).
    out = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=root,
                         capture_output=True, check=True).stdout  # fmt: skip
    return [root / name for name in out.decode().split("\0") if name]


def private_words(path: str | None) -> list[str]:
    if not path:
        return []
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return [w.strip().lower() for w in lines if w.strip() and not w.lstrip().startswith("#")]


def findings(files: list[Path], root: Path, words: list[str]) -> list[str]:
    found = []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError):
            continue
        name = path.relative_to(root)
        lower = text.lower()
        for word in words:
            if word in lower:
                at = lower[: lower.index(word)].count("\n") + 1
                found.append(f"{name}: a private word from PRIVATE_WORDS (line {at})")
        for n, line in enumerate(text.splitlines(), 1):
            for match in EMAIL.finditer(line):
                if personal_mail(match.group(1), words):
                    found.append(f"{name}:{n}: a personal mail address: use an example.com or .invalid one")
        if path.suffix == ".md":
            continue  # prose may name example repositories; code may not
        for n, line in enumerate(text.splitlines(), 1):
            for match in SLUG.finditer(line):
                owner = next(g for g in match.groups() if g)
                if owner.lower() not in PLACEHOLDER_OWNERS:
                    found.append(f"{name}:{n}: repository {match.group(0)!r}: use a placeholder owner")
    return found


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    problems = findings(tracked(root), root, private_words(os.environ.get("PRIVATE_WORDS")))
    for line in problems:
        print(line)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
