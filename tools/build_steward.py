"""Reproducible source release. Never include host settings or a whole checkout."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import subprocess
import tarfile
from pathlib import Path

_COMPONENTS = (
    "__init__",
    "__main__",
    "bridge",
    "commands",
    "isolation",
    "lark",
    "operations",
    "private",
    "routing",
    "runtime",
    "service",
    "sources",
    "store",
    "verify",
)
_SHARED = ("__init__.py", "gate/__init__.py", "gate/pagefetch.py", "kernel/__init__.py", "kernel/interfaces.py")


def build(root: Path, destination: Path, revision: str) -> None:
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("full revision required")
    sources = {f"autopilot/{p}": root / "autopilot" / p for p in _SHARED}
    for component in _COMPONENTS:
        name = f"autopilot/coordinator/{component}.py"
        sources[name] = root / name
    page = "autopilot/coordinator/phone.html"
    sources[page] = root / page
    for example in ("binding.json", "policy.json", "private.json"):
        sources["examples/" + example] = root / "docs" / "steward" / example
    sources["LICENSE"] = root / "LICENSE"
    sources["README.md"] = root / "docs" / "STEWARD.md"
    files = {}
    for name, path in sources.items():
        if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
            raise ValueError("symlink or external file")
        files[name] = path.read_bytes()
    manifest = {"revision": revision, "files": {n: hashlib.sha256(b).hexdigest() for n, b in files.items()}}
    files["RELEASE.json"] = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    with (
        destination.open("xb") as out,
        gzip.GzipFile(filename="", fileobj=out, mode="wb", mtime=0) as gz,
        tarfile.open(mode="w", fileobj=gz, format=tarfile.USTAR_FORMAT) as package,
    ):
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            package.addfile(info, io.BytesIO(data))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=normal"], cwd=root):
        parser.error("build from a clean worktree")
    rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    build(root, args.output, rev)
    print(json.dumps({"revision": rev, "sha256": hashlib.sha256(args.output.read_bytes()).hexdigest()}))


if __name__ == "__main__":
    main()
