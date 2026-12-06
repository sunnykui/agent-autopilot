"""Builder: the artifact of a commit is the archive of its files (``git archive``), named by its hash.

For repositories whose deployable thing is their source tree (interpreted languages, static sites).
The same commit always gives the same bytes, so the same digest. No repository code runs.
Artifacts land in ``store`` as ``<hex>.tar``; the digest is ``sha256:<hex>``.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

_SHA = re.compile(r"[0-9a-f]{40}([0-9a-f]{24})?")


class BuildError(RuntimeError):
    pass


@dataclass
class GitArchiveBuilder:
    store: Path | str
    mirrors: Callable[[str], Path]  # repository -> the gate's bare mirror of it
    max_bytes: int = 500_000_000
    name: str = "git-archive"

    def build(self, repo: str, sha: str) -> str:
        if not _SHA.fullmatch(sha):
            raise ValueError("bad commit id")
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_DIR": str(self.mirrors(repo)),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "LC_ALL": "C",
        }
        done = subprocess.run(
            ["git", "-c", "tar.umask=0022", "archive", "--format=tar", sha],
            env=env,
            capture_output=True,
            timeout=600,
            check=False,
        )
        if done.returncode != 0:
            raise BuildError(f"git archive {sha[:12]}: {done.stderr.decode('utf-8', 'replace')[-300:]}")
        if len(done.stdout) > self.max_bytes:
            raise BuildError(f"the artifact of {sha[:12]} is larger than {self.max_bytes} bytes")
        digest = hashlib.sha256(done.stdout).hexdigest()
        store = Path(self.store)
        target = store / f"{digest}.tar"
        if not target.exists():
            scratch = store / f".{digest}.{os.getpid()}.part"
            scratch.write_bytes(done.stdout)
            scratch.chmod(0o644)
            scratch.replace(target)  # atomic: a reader never sees half an artifact
        return f"sha256:{digest}"
