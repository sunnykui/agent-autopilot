"""The gate's own bare mirror of a repository.

Candidate changes arrive as patch text and are applied here, to the index of a
bare repository — never to a working tree, and never by reading the
workspace's files. Git is run with hooks, system and user configuration
switched off, so nothing from the repository's content gets executed.
"""

from __future__ import annotations

import io
import os
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path

REGULAR, EXECUTABLE, SYMLINK, SUBMODULE = "100644", "100755", "120000", "160000"
ABSENT = "000000"


class GitError(RuntimeError):
    pass


class PatchDoesNotApply(GitError):
    pass


@dataclass(frozen=True)
class Change:
    path: str
    old_mode: str
    new_mode: str
    old_blob: str
    new_blob: str
    status: str  # A, M, D, T


@dataclass(frozen=True)
class Identity:
    name: str
    email: str


class Mirror:
    def __init__(self, git_dir: Path) -> None:
        self.git_dir = git_dir

    @classmethod
    def init(cls, git_dir: Path) -> Mirror:
        git_dir.mkdir(parents=True, exist_ok=True)
        mirror = cls(git_dir)
        mirror._git("init", "--bare", "--quiet", str(git_dir))
        return mirror

    # -- plumbing ---------------------------------------------------------

    def _git(self, *args: str, stdin: bytes | None = None, env: dict[str, str] | None = None) -> bytes:
        base_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_DIR": str(self.git_dir),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "LC_ALL": "C",
        }
        command = ["git", "-c", f"core.hooksPath={os.devnull}", "-c", "core.fsmonitor=false", *args]
        done = subprocess.run(command, input=stdin, capture_output=True, env={**base_env, **(env or {})}, check=False)
        if done.returncode != 0:
            raise GitError(f"git {args[0]} failed: {done.stderr.decode('utf-8', 'replace').strip()[-400:]}")
        return done.stdout

    def resolve(self, rev: str) -> str:
        """Full commit id of ``rev``; raises if it is not a commit in the mirror."""
        return self._git("rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}").decode().strip()

    def tree_of(self, commit: str) -> str:
        return self._git("rev-parse", "--verify", "--quiet", f"{commit}^{{tree}}").decode().strip()

    # -- candidates -------------------------------------------------------

    def apply_patch(self, base_commit: str, patch: bytes) -> str:
        """Apply ``patch`` on top of ``base_commit`` in a scratch index; returns the new tree."""
        with tempfile.TemporaryDirectory(prefix="index.", dir=self.git_dir) as scratch:
            env = {"GIT_INDEX_FILE": str(Path(scratch) / "index")}
            self._git("read-tree", base_commit, env=env)
            try:
                self._git("apply", "--cached", "--whitespace=nowarn", "--binary", "-", stdin=patch, env=env)
            except GitError as error:
                raise PatchDoesNotApply(str(error)) from error
            return self._git("write-tree", env=env).decode().strip()

    def changes(self, base_commit: str, tree: str) -> list[Change]:
        """What differs between the base and the new tree, as git itself sees it."""
        raw = self._git("diff-tree", "-r", "-z", "--raw", "--no-renames", "--no-abbrev", base_commit, tree)
        fields = raw.split(b"\0")
        out: list[Change] = []
        for meta, path in zip(fields[0::2], fields[1::2], strict=False):
            if not meta:
                continue
            old_mode, new_mode, old_blob, new_blob, status = meta.decode().lstrip(":").split(" ")
            out.append(Change(path.decode("utf-8", "surrogateescape"), old_mode, new_mode, old_blob, new_blob, status))
        return out

    def added_lines(self, base_commit: str, tree: str) -> list[tuple[str, str]]:
        """(path, line) for every added text line."""
        text = self._git("diff-tree", "-r", "-p", "--no-renames", "--unified=0", "--no-color", base_commit, tree)
        path = ""
        out: list[tuple[str, str]] = []
        for raw in text.decode("utf-8", "replace").splitlines():
            if raw.startswith("+++ "):
                path = raw[6:] if raw.startswith("+++ b/") else ""
            elif raw.startswith("+") and not raw.startswith("+++"):
                out.append((path, raw[1:]))
        return out

    def blob(self, blob: str, *, max_bytes: int) -> bytes:
        size = int(self._git("cat-file", "-s", blob).decode().strip())
        if size > max_bytes:
            raise GitError(f"blob {blob} is larger than {max_bytes} bytes")
        return self._git("cat-file", "blob", blob)

    def commit(self, tree: str, parent: str, message: str, identity: Identity, *, when: int) -> str:
        stamp = f"@{when} +0000"
        env = {
            "GIT_AUTHOR_NAME": identity.name,
            "GIT_AUTHOR_EMAIL": identity.email,
            "GIT_AUTHOR_DATE": stamp,
            "GIT_COMMITTER_NAME": identity.name,
            "GIT_COMMITTER_EMAIL": identity.email,
            "GIT_COMMITTER_DATE": stamp,
        }
        sha = self._git("commit-tree", tree, "-p", parent, stdin=message.encode(), env=env).decode().strip()
        # Keep it reachable so it is not garbage-collected before it is pushed.
        self._git("update-ref", f"refs/candidates/{sha}", sha)
        return sha

    def snapshot(self, commit: str, *, max_bytes: int) -> bytes:
        """A tar of the commit's files for a judging room.

        Built entry by entry from the object store: symlinks stay symlinks (never
        followed), submodules are skipped, and in-tree attributes cannot hide a
        file from the snapshot the way ``git archive`` would let them.
        """
        listing = self._git("ls-tree", "-r", "-z", "--full-tree", commit)
        buffer = io.BytesIO()
        total = 0
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for entry in listing.split(b"\0"):
                if not entry:
                    continue
                meta, raw_path = entry.split(b"\t", 1)
                mode, kind, blob = meta.decode().split(" ")
                if kind != "blob":
                    continue
                data = self._git("cat-file", "blob", blob)
                total += len(data)
                if total > max_bytes:
                    raise GitError(f"snapshot is larger than {max_bytes} bytes")
                info = tarfile.TarInfo(raw_path.decode("utf-8", "surrogateescape"))
                info.mtime = 0
                if mode == SYMLINK:
                    info.type = tarfile.SYMTYPE
                    info.linkname = data.decode("utf-8", "surrogateescape")
                    tar.addfile(info)
                else:
                    info.mode = 0o755 if mode == EXECUTABLE else 0o644
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
        return buffer.getvalue()
