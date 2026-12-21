"""The gate's own bare mirror of a repository.

Candidate changes arrive as patch text and are applied here, to the index of a
bare repository — never to a working tree, and never by reading the
workspace's files. Git is run with hooks, system and user configuration
switched off, so nothing from the repository's content gets executed.
"""

from __future__ import annotations

import io
import os
import re
import resource
import subprocess
import tarfile
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from autopilot.kernel import locks
from autopilot.kernel.interfaces import Forge, ForgeTemporaryError

FETCH_TURN_SECONDS = 600  # a fetch waits this long for another process's fetch, then counts as the host busy

REGULAR, EXECUTABLE, SYMLINK, SUBMODULE = "100644", "100755", "120000", "160000"
ABSENT = "000000"
_TAR_BLOCK = 512


GIT_TIMEOUT_SECONDS = 300
GIT_MEMORY_BYTES = 4 << 30


def _limit_git() -> None:
    """Runs in the git child before it starts: cap its memory and CPU time."""
    resource.setrlimit(resource.RLIMIT_AS, (GIT_MEMORY_BYTES, GIT_MEMORY_BYTES))
    resource.setrlimit(resource.RLIMIT_CPU, (GIT_TIMEOUT_SECONDS, GIT_TIMEOUT_SECONDS))


class GitError(RuntimeError):
    pass


class PatchDoesNotApply(GitError):
    pass


class TooLarge(GitError):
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
        self._snap_cache: dict[tuple[str, int], bytes] = {}

    @classmethod
    def init(cls, git_dir: Path) -> Mirror:
        git_dir.parent.mkdir(parents=True, exist_ok=True)
        mirror = cls(git_dir)
        with locks.held(mirror._refs_lock()):
            git_dir.mkdir(exist_ok=True)
            mirror._git("init", "--bare", "--quiet", str(git_dir))
        return mirror

    def _refs_lock(self) -> Path:
        return self.git_dir.with_name(self.git_dir.name + ".refs.lock")

    def fetch(self, forge: Forge, repo: str, branch: str) -> str:
        """Fetch ``branch`` into the mirror and return its commit. The only way to fetch: the gate's
        processes share the mirror, and another fetch between the update and the read of the branch would
        hand back someone else's commit."""
        try:
            with locks.held(self._refs_lock(), wait=FETCH_TURN_SECONDS):
                return forge.fetch(repo, branch, self.git_dir)
        except locks.Busy:
            raise ForgeTemporaryError(f"fetch {repo} {branch}: the mirror is busy") from None

    # -- plumbing ---------------------------------------------------------

    def _git(
        self, *args: str, stdin: bytes | None = None, env: dict[str, str] | None = None, ok: Sequence[int] = (0,)
    ) -> bytes:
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
        try:
            done = subprocess.run(
                command,
                input=stdin,
                capture_output=True,
                env={**base_env, **(env or {})},
                check=False,
                timeout=GIT_TIMEOUT_SECONDS,
                preexec_fn=_limit_git,  # noqa: PLW1509 - single-threaded here; bounds what hostile input can use
            )
        except subprocess.TimeoutExpired as error:
            raise GitError(f"git {args[0]} took longer than {GIT_TIMEOUT_SECONDS}s") from error
        if done.returncode not in ok:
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

    def merge_trees(self, merge_base: str, ours: str, theirs: str) -> tuple[str, list[str]]:
        """Three-way merge of two commits in the mirror, nothing written but objects: ``(tree, conflicts)``.

        ``conflicts`` names the files git could not combine (then ``tree`` holds conflict markers and is
        never to be used as work)."""
        out = self._git("merge-tree", "--write-tree", "--name-only", "--no-messages", "-z",
                        f"--merge-base={merge_base}", ours, theirs, ok=(0, 1))  # fmt: skip
        fields = out.split(b"\0")
        tree = fields[0].decode().strip()
        conflicts = sorted({f.decode("utf-8", "surrogateescape") for f in fields[1:] if f})
        return tree, conflicts

    def patch_between(self, old: str, new: str) -> bytes:
        """What takes tree-ish ``old`` to ``new``, as one binary-safe patch text (for the patch gate)."""
        return self._git("diff-tree", "-p", "--binary", "--no-renames", "--full-index", old, new)

    def diff(self, base: str, head: str, *, max_bytes: int) -> str:
        """The change as text, for reviewers (binary files are named, not shown)."""
        flags = ("-p", "-r", "--no-renames", "--no-color", "--no-ext-diff", "--no-textconv")
        raw = self._git("diff-tree", *flags, base, head)
        text = raw.decode("utf-8", "replace")
        if len(text) > max_bytes:
            raise TooLarge(f"the change is larger than {max_bytes} bytes of text")
        return text

    def file_blob(self, treeish: str, path: str) -> str | None:
        """The blob of a regular file at ``path``, or ``None`` (absent, a link, a directory)."""
        found = self._git("ls-tree", "-z", "--full-tree", treeish, "--", path).split(b"\0")[0]
        if not found:
            return None
        mode, kind, blob = found.split(b"\t", 1)[0].decode().split(" ")
        return blob if kind == "blob" and mode in (REGULAR, EXECUTABLE) else None

    def has_tree(self, treeish: str, path: str) -> bool:
        """Whether ``path`` is a directory (tree) in ``treeish``."""
        found = self._git("ls-tree", "-z", "-d", "--full-tree", treeish, "--", path).split(b"\0")[0]
        if not found:
            return False
        _mode, kind, _oid = found.split(b"\t", 1)[0].decode().split(" ")
        return kind == "tree"

    def list_dir(self, treeish: str, path: str) -> list[tuple[str, str]]:
        """Regular files directly under directory ``path`` in ``treeish`` as ``(path, blob_sha)`` pairs."""
        prefix = path.strip("/") + "/"
        raw = self._git("ls-tree", "-z", "--full-tree", treeish, "--", prefix)
        out: list[tuple[str, str]] = []
        for entry in raw.split(b"\0"):
            if not entry or b"\t" not in entry:
                continue
            meta, rel = entry.split(b"\t", 1)
            mode, kind, oid = meta.decode().split(" ")
            rel_str = rel.decode("utf-8", "surrogateescape")
            if kind == "blob" and mode in (REGULAR, EXECUTABLE) and "/" not in rel_str.removeprefix(prefix):
                out.append((rel_str, oid))
        return sorted(out)

    def contains_text(self, commit: str, needle: str) -> bool:
        """Whether any non-binary tracked file at ``commit`` contains ``needle`` literally."""
        if not needle:
            return False
        return bool(self._git("grep", "-I", "-l", "-F", "-m", "1", "--", needle, commit, ok=(0, 1)))

    def overlay(self, base: str, source: str, paths: Sequence[str]) -> str:
        """The tree of ``base`` with ``paths`` taken from ``source`` (added, replaced or removed)."""
        with tempfile.TemporaryDirectory(prefix="index.", dir=self.git_dir) as scratch:
            env = {"GIT_INDEX_FILE": str(Path(scratch) / "index")}
            self._git("read-tree", base, env=env)
            lines = []
            for path in paths:
                found = self._git("ls-tree", "-z", "--full-tree", source, "--", path).split(b"\0")[0]
                if found:
                    meta, _ = found.split(b"\t", 1)
                    mode, _kind, blob = meta.decode().split(" ")
                    lines.append(f"{mode} {blob}\t".encode() + path.encode("utf-8", "surrogateescape") + b"\0")
                else:
                    lines.append(b"0 " + b"0" * 40 + b"\t" + path.encode("utf-8", "surrogateescape") + b"\0")
            if lines:
                self._git("update-index", "-z", "--index-info", stdin=b"".join(lines), env=env)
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

    def sizes(self, ids: Sequence[str]) -> dict[str, int]:
        """Size of each blob, from the object headers (nothing is unpacked)."""
        wanted = sorted(set(ids))
        if not wanted:
            return {}
        request = "".join(f"{blob}\n" for blob in wanted).encode()
        out: dict[str, int] = {}
        for line in self._git("cat-file", "--batch-check", stdin=request).decode().splitlines():
            fields = line.split(" ")
            if len(fields) != 3 or fields[1] != "blob":
                raise GitError(f"not a blob: {fields[0]}")
            out[fields[0]] = int(fields[2])
        return out

    def blobs(self, ids: Sequence[str], *, max_total_bytes: int) -> dict[str, bytes]:
        """Contents of several blobs. Sizes are checked before anything is read into memory."""
        wanted = sorted(set(ids))
        if not wanted:
            return {}
        request = "".join(f"{blob}\n" for blob in wanted).encode()
        total = sum(self.sizes(wanted).values())
        if total > max_total_bytes:
            raise TooLarge(f"{len(wanted)} files hold {total} bytes, more than {max_total_bytes}")
        raw = self._git("cat-file", "--batch", stdin=request)
        out: dict[str, bytes] = {}
        position = 0
        for _ in wanted:
            end = raw.index(b"\n", position)
            blob, _kind, size = raw[position:end].decode().split(" ")
            out[blob] = raw[end + 1 : end + 1 + int(size)]
            position = end + 1 + int(size) + 1
        return out

    def symlinks(self, treeish: str, *, max_links: int, max_target_bytes: int) -> dict[str, str | None]:
        """Every symbolic link in the tree with its target (``None``: too long or not text)."""
        found: dict[str, str] = {}
        for entry in self._git("ls-tree", "-r", "-z", "--full-tree", treeish).split(b"\0"):
            if entry.startswith(SYMLINK.encode() + b" "):
                meta, raw_path = entry.split(b"\t", 1)
                found[raw_path.decode("utf-8", "surrogateescape")] = meta.decode().split(" ")[2]
        if len(found) > max_links:
            raise TooLarge(f"{len(found)} symbolic links, more than {max_links}")
        small = [blob for blob, size in self.sizes(list(found.values())).items() if size <= max_target_bytes]
        contents = self.blobs(small, max_total_bytes=max_links * max_target_bytes)
        out: dict[str, str | None] = {}
        for path, blob in found.items():
            try:
                out[path] = contents[blob].decode("utf-8") if blob in contents else None
            except UnicodeDecodeError:
                out[path] = None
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

    # -- history (delivery) ------------------------------------------------

    def is_ancestor(self, ancestor: str, descendant: str) -> bool:
        try:
            self._git("merge-base", "--is-ancestor", ancestor, descendant)
        except GitError:
            return False
        return True

    def first_parents(self, old: str | None, new: str) -> list[str]:
        """Commits on the first-parent line after ``old`` up to ``new``, oldest first (all if ``old`` is None)."""
        span = new if old is None else f"{old}..{new}"
        out = self._git("rev-list", "--first-parent", "--reverse", span).decode().split()
        return out

    def log(
        self, rev: str, *, since: float, limit: int = 3000, complete: bool = False
    ) -> list[tuple[str, float, str]]:
        """Commits reachable from ``rev`` made at or after ``since`` (unix time): (commit, time, whole message),
        newest first. Reads the mirror only. With ``complete``, a history longer than ``limit`` that is still
        inside the window raises ``GitError`` instead of returning only its newest part."""
        out = self._git("log", f"-{limit}", "--format=%H%x00%ct%x00%B%x01", rev, "--")
        found = []
        entries = [e for e in out.decode("utf-8", "replace").split("\x01") if e.strip("\n")]
        for entry in entries:
            parts = entry.strip("\n").split("\x00", 2)
            if len(parts) == 3 and parts[1].isdigit() and int(parts[1]) >= since:
                found.append((parts[0].strip(), float(parts[1]), parts[2]))
        if complete and len(entries) >= limit and len(found) == len(entries):
            raise GitError(f"more than {limit} commits in the window; the history was not read in full")
        return found

    def parent(self, commit: str) -> str | None:
        """The first parent, or None for a root commit."""
        try:
            return self._git("rev-parse", "--verify", "--quiet", f"{commit}^1^{{commit}}").decode().strip() or None
        except GitError:
            return None

    def changed_paths(self, old: str, new: str) -> list[str]:
        """Paths added, changed or deleted between two commits (renames count as both sides)."""
        raw = self._git("diff-tree", "-r", "-z", "--name-only", "--no-renames", old, new)
        return [p.decode("utf-8", "surrogateescape") for p in raw.split(b"\0") if p]

    def files_under(self, commit: str, prefix: str) -> dict[str, str]:
        """Regular files under ``prefix`` (``.``: the whole tree) at ``commit``: path -> blob."""
        return self._entries_under(commit, prefix, (REGULAR, EXECUTABLE))

    def symlinks_under(self, commit: str, prefix: str) -> dict[str, str]:
        """Symbolic links under ``prefix`` at ``commit``: path -> blob (whose text is the link's target)."""
        return self._entries_under(commit, prefix, (SYMLINK,))

    def _entries_under(self, commit: str, prefix: str, modes: tuple[str, ...]) -> dict[str, str]:
        out: dict[str, str] = {}
        spec = [] if prefix in (".", "") else ["--", prefix.rstrip("/") + "/"]
        raw = self._git("ls-tree", "-r", "-z", "--full-tree", commit, *spec)
        for entry in raw.split(b"\0"):
            if not entry:
                continue
            meta, path = entry.split(b"\t", 1)
            mode, kind, blob = meta.decode().split()
            if kind == "blob" and mode in modes:
                out[path.decode("utf-8", "surrogateescape")] = blob
        return out

    def find_issue_commit(
        self, tip: str, issue_number: int, *, exclude_shas: Sequence[str] = (), max_commits: int = 80,
        max_diff_chars: int = 3500,
    ) -> tuple[str, list[str], str] | None:
        """Locate the most recent commit reachable from ``tip`` (within ``max_commits``) whose message references
        ``#<issue_number>`` as a standalone issue token and is not in ``exclude_shas``.

        Returns ``(commit_sha, changed_paths, diff_excerpt)`` so retrospectives on released/exhausted tickets can
        learn from how a human operator actually resolved and landed the fix on the base branch."""
        if issue_number <= 0:
            return None
        excluded = {s.strip() for s in exclude_shas if s and s.strip()}
        raw = self._git(
            "log", f"-n{max(1, int(max_commits))}", "--format=%H%x1f%B%x1e", tip, ok=(0, 128)
        ).decode("utf-8", "replace")
        pattern = re.compile(rf"(?<![0-9A-Za-z])#{issue_number}(?![0-9])")
        chosen_sha = ""
        chosen_subject = ""
        for record in raw.split("\x1e"):
            record = record.strip()
            if not record or "\x1f" not in record:
                continue
            sha, msg = record.split("\x1f", 1)
            sha = sha.strip()
            if not sha or sha in excluded:
                continue
            if pattern.search(msg):
                chosen_sha = sha
                chosen_subject = msg.strip().splitlines()[0][:240] if msg.strip() else ""
                break
        if not chosen_sha:
            return None
        names_raw = self._git(
            "diff-tree", "--no-commit-id", "--name-only", "-r", "-m", "--first-parent", "-z", chosen_sha
        )
        paths = sorted({p.decode("utf-8", "surrogateescape") for p in names_raw.split(b"\0") if p})
        diff_raw = self._git(
            "diff-tree", "-p", "-r", "-m", "--first-parent", "--no-renames", "--no-color", "--stat", chosen_sha
        ).decode("utf-8", "replace")
        excerpt = f"commit {chosen_sha[:12]}: {chosen_subject}\n{diff_raw}".strip()[:max_diff_chars]
        return chosen_sha, paths, excerpt

    def revert_tree(self, onto: str, commit: str) -> str:
        """The tree of ``onto`` with ``commit``'s change (against its first parent) taken back out.

        Raises ``PatchDoesNotApply`` when later work changed the same lines."""
        patch = self._git("diff-tree", "-p", "--binary", "--no-renames", "--full-index", commit, f"{commit}^1")
        if not patch.strip():
            return self.tree_of(onto)
        return self.apply_patch(onto, patch)

    def snapshot(self, commit: str, *, max_bytes: int, max_entries: int = 50_000) -> bytes:
        """A tar of the commit's files for a judging room.

        Built entry by entry from the object store: symlinks stay symlinks (never
        followed), submodules are skipped, and in-tree attributes cannot hide a
        file from the snapshot the way ``git archive`` would let them. The size
        of the archive is worked out from the listing first; nothing is read
        when it would exceed ``max_bytes``.
        """
        is_sha = len(commit) >= 40 and all(c in "0123456789abcdef" for c in commit)
        cache_key = (commit, max_entries) if is_sha else None
        if cache_key is not None and cache_key in self._snap_cache:
            cached = self._snap_cache[cache_key]
            if len(cached) <= max_bytes:
                return cached
        entries: list[tuple[str, str, str]] = []
        budget = tarfile.RECORDSIZE  # end-of-archive marker and padding to a whole record
        if budget > max_bytes:
            raise TooLarge(f"snapshot is larger than {max_bytes} bytes")
        for entry in self._git("ls-tree", "-r", "-z", "-l", "--full-tree", commit).split(b"\0"):
            if not entry:
                continue
            meta, raw_path = entry.split(b"\t", 1)
            mode, kind, blob, size = meta.decode().split()
            if kind != "blob":
                continue
            entries.append((mode, blob, raw_path.decode("utf-8", "surrogateescape")))
            # Header, content rounded up to whole blocks, and room for a long-name record.
            budget += 4 * _TAR_BLOCK + len(raw_path) + -(-int(size) // _TAR_BLOCK) * _TAR_BLOCK
            if len(entries) > max_entries or budget > max_bytes:
                raise TooLarge(f"snapshot is larger than {max_bytes} bytes or {max_entries} files")
        contents = self.blobs([blob for _, blob, _ in entries], max_total_bytes=max_bytes)
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for mode, blob, path in entries:
                data = contents[blob]
                info = tarfile.TarInfo(path)
                info.mtime = 0
                if mode == SYMLINK:
                    info.type = tarfile.SYMTYPE
                    info.linkname = data.decode("utf-8", "surrogateescape")
                    tar.addfile(info)
                else:
                    info.mode = 0o755 if mode == EXECUTABLE else 0o644
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
        if buffer.tell() > max_bytes:  # the estimate above is meant to be generous; this is the hard stop
            raise TooLarge(f"snapshot is larger than {max_bytes} bytes")
        raw = buffer.getvalue()
        if cache_key is not None and len(raw) <= (64 << 20):
            if len(self._snap_cache) >= 2:
                self._snap_cache.pop(next(iter(self._snap_cache)))
            self._snap_cache[cache_key] = raw
        return raw
