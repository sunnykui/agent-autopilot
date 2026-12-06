"""Delivery driver: versions are declared in a git repository, one JSON file per target (GitOps).

``{"digest": "...", "generation": N}`` in ``<file>`` on ``branch``. Something else (Argo CD, Flux, the
testbed's reconciler) makes the target follow its file. A write is a commit that changes only that
file, published with a compare-and-swap on the branch: when the branch moved for an unrelated reason
the write is retried on the new tip, and when the file itself no longer holds the expected version
nothing is written (``PreconditionFailed``).

Each target lists its instances; an instance answers ``GET <url>/version`` with ``{"digest": ...}``.
Optionally ``migrations`` is a URL answering ``{"applied": [names]}`` from the target's database.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from autopilot.kernel.interfaces import (
    DeliveryCapabilities,
    DeliveryUnavailable,
    PreconditionFailed,
    TargetObservation,
    TargetVersion,
)

PROBE_SECONDS = 5
MAX_ANSWER = 100_000


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


@dataclass
class GitOpsFileDriver:
    repo: Path | str  # the declaration repository (a local bare repository)
    targets: Mapping[str, Mapping[str, Any]]  # name -> {"file", "instances": [url], "migrations": url}
    branch: str = "main"
    author: Mapping[str, str] = field(default_factory=lambda: {"name": "autopilot", "email": "autopilot@localhost"})
    name: str = "gitops-file"

    def capabilities(self) -> DeliveryCapabilities:
        return DeliveryCapabilities(conditional_write=True)

    def observe(self, target: str) -> TargetObservation:
        spec = self._spec(target)
        declared = self._declared(self._head(), str(spec["file"]))
        serving = {str(url): _digest_at(str(url)) for url in spec.get("instances", [])}
        return TargetObservation(declared, serving)

    def write(self, target: str, new: TargetVersion, *, expected: TargetVersion | None) -> None:
        path = str(self._spec(target)["file"])
        content = json.dumps({"digest": new.digest, "generation": new.release_generation}, indent=1) + "\n"
        for _ in range(5):
            head = self._head()
            if self._declared(head, path) != expected:
                raise PreconditionFailed(f"{path} no longer declares {expected}")
            blob = self._git("hash-object", "-w", "--stdin", stdin=content.encode()).strip()
            with tempfile.TemporaryDirectory() as scratch:
                env = {"GIT_INDEX_FILE": str(Path(scratch) / "index")}
                if head:
                    self._git("read-tree", head, env=env)
                self._git("update-index", "--add", "--cacheinfo", f"100644,{blob},{path}", env=env)
                tree = self._git("write-tree", env=env).strip()
            parents = ["-p", head] if head else []
            message = f"{target}: {new.digest} (generation {new.release_generation})"
            commit = self._git("commit-tree", tree, *parents, stdin=message.encode(), env=self._who()).strip()
            try:  # compare-and-swap: only if the branch still points where it did
                self._git("update-ref", f"refs/heads/{self.branch}", commit, head or "0" * 40)
                return
            except DeliveryUnavailable:
                continue  # the branch moved: look again
        raise DeliveryUnavailable(f"{self.branch} kept moving; nothing known to be written")

    def applied_migrations(self, target: str) -> frozenset[str] | None:
        url = self._spec(target).get("migrations")
        if not url:
            return frozenset()
        answer = _get_json(str(url))
        applied = answer.get("applied") if isinstance(answer, dict) else None
        if not isinstance(applied, list) or not all(isinstance(name, str) for name in applied):
            return None
        return frozenset(applied)

    # -- plumbing -----------------------------------------------------------

    def _spec(self, target: str) -> Mapping[str, Any]:
        spec = self.targets.get(target)
        if not isinstance(spec, Mapping) or not isinstance(spec.get("file"), str):
            raise KeyError(f"no target {target!r} with a file")
        return spec

    def _head(self) -> str | None:
        try:
            return self._git("rev-parse", "--verify", "--quiet", f"refs/heads/{self.branch}").strip() or None
        except DeliveryUnavailable:
            return None

    def _declared(self, head: str | None, path: str) -> TargetVersion | None:
        if head is None:
            return None
        try:
            raw = self._git("show", f"{head}:{path}")
        except DeliveryUnavailable:
            return None  # no declaration yet
        try:
            data = json.loads(raw)
            return TargetVersion(str(data["digest"]), int(data["generation"]))
        except (ValueError, KeyError, TypeError) as error:
            raise DeliveryUnavailable(f"{path} is not a declaration: {error}") from error

    def _who(self) -> dict[str, str]:
        name, email = self.author.get("name", "autopilot"), self.author.get("email", "autopilot@localhost")
        return {
            "GIT_AUTHOR_NAME": name,
            "GIT_AUTHOR_EMAIL": email,
            "GIT_COMMITTER_NAME": name,
            "GIT_COMMITTER_EMAIL": email,
        }

    def _git(self, *args: str, stdin: bytes | None = None, env: Mapping[str, str] | None = None) -> str:
        base = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_DIR": str(self.repo),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "LC_ALL": "C",
        }
        try:
            done = subprocess.run(
                ["git", "-c", f"core.hooksPath={os.devnull}", *args],
                input=stdin,
                env={**base, **(env or {})},
                capture_output=True,
                timeout=60,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise DeliveryUnavailable(f"git {args[0]} timed out") from error
        if done.returncode != 0:
            raise DeliveryUnavailable(f"git {args[0]}: {done.stderr.decode('utf-8', 'replace')[-300:]}")
        return done.stdout.decode()


def _get_json(url: str) -> object:
    try:
        with _OPENER.open(url, timeout=PROBE_SECONDS) as reply:
            return json.loads(reply.read(MAX_ANSWER))
    except (urllib.error.URLError, OSError, ValueError):
        return None


def _digest_at(url: str) -> str | None:
    answer = _get_json(url.rstrip("/") + "/version")
    digest = answer.get("digest") if isinstance(answer, dict) else None
    return digest if isinstance(digest, str) and digest else None
