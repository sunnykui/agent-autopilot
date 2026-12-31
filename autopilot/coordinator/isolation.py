"""Linux process boundaries for the package, public reader and opt-in model.

Only the transport sees its own CLI profile. Only the subscription client gets
its existing auth file, mounted read-only. No worker sees the host home.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import tomllib
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from autopilot.coordinator.routing import Project, Repository, Route, route
from autopilot.coordinator.sources import Reader, Source
from autopilot.gate.pagefetch import PageFetcher
from autopilot.kernel.interfaces import Usage

type Json = dict[str, Any]
_ROOT = Path(__file__).resolve().parents[2]


class LaunchDenied(RuntimeError):
    """No safe or confirmed answer from an adapter."""


@dataclass(frozen=True)
class Gateway:
    approved: tuple[str, ...]
    projects: tuple[Project, ...]
    hosts: tuple[str, ...]
    fx: bool = False

    def query(self, target: Route) -> Json:
        data: Json = {"urls": list(target.urls), "hosts": list(self.hosts), "fx": self.fx}
        if target.kind == "issue" and target.project and target.project.repo:
            data["repo"] = json.loads(json.dumps(asdict(target.project.repo)))
        self.validate(data)
        return data

    def validate(self, data: Json) -> None:
        urls = data.get("urls")
        allowed = {u for text in self.approved for u in route(text, "", self.projects).urls}
        if (
            not isinstance(urls, list)
            or not 1 <= len(urls) <= 6
            or not all(isinstance(u, str) and u in allowed for u in urls)
        ):
            raise LaunchDenied("unapproved source")
        expected: Json = {"urls": urls, "hosts": list(self.hosts), "fx": self.fx}
        if "repo" in data:
            matches = [p.repo for p in self.projects if p.repo and p.repo.issue_number(urls[0])]
            if len(matches) != 1 or len(urls) != 1:
                raise LaunchDenied("unapproved repository")
            expected["repo"] = json.loads(json.dumps(asdict(matches[0])))
        if expected != data:
            raise LaunchDenied("unexpected bridge fields")

    def fetch(self, query: Json, active: Callable[[], bool]) -> list[Source]:
        self.validate(query)
        cmd = package_command("read", network=True)
        raw = execute(cmd, json.dumps(query), 9, active)
        return [Source(**s) for s in json.loads(raw)]


def public_fetch(data: Json) -> list[Source]:
    hosts = tuple(data["hosts"])
    fixed = ("api.github.com", "api.fxtwitter.com")
    deadline = time.monotonic() + 6.0

    def read(url: str) -> str:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        return PageFetcher(hosts + fixed, seconds=remaining, max_bytes=380_000).read(url)

    reader = Reader(read, hosts, fx=data["fx"])
    if "repo" in data:
        approved = data["repo"]
        repo = Repository(approved["name"], approved["sha"], tuple(approved["files"]))
        return reader.issue(data["urls"][0], repo)
    return reader.collect(tuple(data["urls"]))


def namespaces(*, network: bool) -> list[str]:
    flags = [
        "/usr/bin/bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--uid",
        "62723",
        "--gid",
        "62723",
        "--cap-drop",
        "ALL",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--symlink",
        "usr/bin",
        "/bin",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--dir",
        "/work",
        "--chdir",
        "/work",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "LANG",
        "C.UTF-8",
    ]
    if network:
        flags += [
            "--share-net",
            "--ro-bind",
            "/etc/ssl/certs",
            "/etc/ssl/certs",
            "--ro-bind",
            "/etc/resolv.conf",
            "/etc/resolv.conf",
        ]
    return flags


def package_command(role: str, *, network: bool, state: Path | None = None) -> list[str]:
    if role not in ("read", "core", "probe") or (role == "read") != network or (state and network):
        raise LaunchDenied("invalid runtime boundary")
    cmd = namespaces(network=network)
    # Mount only installed import roots, never a checkout or parent directory.
    for part in ("coordinator", "gate/pagefetch.py", "kernel/interfaces.py"):
        path = _ROOT / "autopilot" / part
        if path.is_symlink() or not path.exists():
            raise LaunchDenied("invalid installation")
        cmd += ["--ro-bind", str(path), "/app/autopilot/" + part]
    if state:
        if (
            state.is_symlink()
            or state.stat().st_mode & 0o077
            or state.stat().st_uid != os.geteuid()
            or not state.is_dir()
        ):
            raise LaunchDenied("unsafe state directory")
        cmd += ["--bind", str(state.resolve()), "/state"]
    bootstrap = "import sys;sys.path.insert(0,'/app');from autopilot.coordinator.isolation import guest;guest()"
    return cmd + ["/usr/bin/python3", "-IB", "-c", bootstrap, role]


def execute(command: list[str], payload: str, timeout: int, active: Callable[[], bool]) -> str:
    if not active():
        raise LaunchDenied("stale request")
    try:
        with subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={}, text=True
        ) as child:
            deadline = time.monotonic() + timeout
            pending: str | None = payload
            while True:
                if not active() or deadline <= time.monotonic():
                    child.kill()
                    child.communicate()
                    raise LaunchDenied("cancelled or timed out")
                try:
                    out, _ = child.communicate(pending, timeout=0.25)
                    break
                except subprocess.TimeoutExpired:
                    pending = None
            if child.returncode or len(out) > 3_000_000 or not active():
                raise LaunchDenied("unconfirmed or cancelled")
            return out
    except (OSError, UnicodeError):
        raise LaunchDenied("adapter unavailable") from None


@dataclass(frozen=True)
class ModelSettings:
    model: str
    calls_per_day: int
    seconds: int

    def __post_init__(self) -> None:
        if (
            not re.fullmatch(r"[a-zA-Z0-9._-]{1,80}", self.model)
            or not 1 <= self.calls_per_day <= 100
            or not 1 <= self.seconds <= 900
        ):
            raise ValueError("explicit model, daily call count and timeout required")

    def command(self, home: Path) -> list[str]:
        # Resolve the user's pinned standalone installation, not a system fallback.
        binary = (home / ".local/bin/codex").resolve()
        auth = home / ".codex/auth.json"
        config = home / ".codex/config.toml"
        if not binary.is_file() or not auth.is_file() or auth.is_symlink() or not config.is_file():
            raise LaunchDenied("missing subscription runtime")
        current = tomllib.loads(config.read_text())
        if (
            current.get("model") != self.model
            or current.get("model_provider", "openai") != "openai"
            or not binary.is_relative_to((home / ".codex/packages/standalone/releases").resolve())
        ):
            raise LaunchDenied("model or runtime mismatch")
        cmd = namespaces(network=True)
        cmd += [
            "--setenv",
            "HOME",
            "/home/worker",
            "--setenv",
            "CODEX_HOME",
            "/home/worker/.codex",
            "--dir",
            "/home/worker/.codex",
            "--ro-bind",
            str(auth),
            "/home/worker/.codex/auth.json",
            "--ro-bind",
            str(binary),
            "/runtime/codex",
            "/runtime/codex",
            "exec",
            "--ignore-user-config",
            "--ephemeral",
            "--no-subagents",
            "--sandbox",
            "read-only",
            "--skip-git-repo-check",
            "--json",
            "-c",
            'web_search="disabled"',
            "-c",
            "project_doc_max_bytes=0",
            "-c",
            "analytics.enabled=false",
            "-c",
            "feedback.enabled=false",
        ]
        for name in (
            "shell_tool",
            "unified_exec",
            "apps",
            "hooks",
            "image_generation",
            "computer_use",
            "js_repl",
            "tool_search",
        ):
            cmd += ["--disable", name]
        return cmd + ["-m", self.model, "-"]

    def generate(self, payload: str, active: Callable[[], bool]) -> tuple[Json, Usage]:
        if len(payload) > 100000:
            raise LaunchDenied("context limit")
        cmd = self.command(Path.home())
        if not active():
            raise LaunchDenied("stale request")
        try:
            check = subprocess.run(
                cmd[: cmd.index("exec")] + ["login", "status"],
                capture_output=True,
                timeout=10,
                env={},
                text=True,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise LaunchDenied("could not confirm subscription") from None
        profile = (check.stdout + check.stderr).casefold()
        if check.returncode or "logged in using chatgpt" not in profile or "api key" in profile:
            raise LaunchDenied("subscription required")
        return decode_model(execute(cmd, payload, self.seconds, active))


def decode_model(raw: str) -> tuple[Json, Usage]:
    replies = []
    usage: Usage | None = None
    try:
        for line in raw.splitlines():
            event = json.loads(line)
            kind = event["type"]
            if kind in ("error", "turn.failed"):
                raise LaunchDenied("model failure")
            if kind in ("item.started", "item.completed"):
                item = event["item"]
                if item["type"] not in ("agent_message", "reasoning", "error"):
                    raise LaunchDenied("unexpected tool activity")
                if kind == "item.completed" and item["type"] == "agent_message":
                    replies.append(item["text"])
            if kind == "turn.completed":
                counts = event.get("usage") or {}
                a, b = int(counts.get("input_tokens", 0)), int(counts.get("output_tokens", 0))
                usage = Usage(
                    bool(a + b),
                    a,
                    b,
                    source="subscription",
                    total_tokens=a + b,
                    cache_read_tokens=int(counts.get("cached_input_tokens", 0)),
                )
        if not usage or len(replies) != 1:
            raise LaunchDenied("incomplete generation")
        proposal = json.loads(replies[0])
        if not isinstance(proposal, dict):
            raise LaunchDenied("expected a proposal")
        return proposal, usage
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        raise LaunchDenied("model protocol error") from None


def guest() -> None:
    import sys

    if os.geteuid() != 62723 or Path("/opt/ap2").exists() or Path("/home").exists() or os.environ.get("HOME"):
        raise LaunchDenied("missing isolation")
    if sys.argv[1] == "read":
        if Path("/state").exists():
            raise LaunchDenied("reader has private access")
        print(json.dumps([asdict(s) for s in public_fetch(json.load(sys.stdin))], ensure_ascii=False))
    elif sys.argv[1] == "probe":
        import socket

        print(
            json.dumps(
                {
                    "uid": os.geteuid(),
                    "state": Path("/state").exists(),
                    "files": Path("/home").exists(),
                    "interfaces": len(socket.if_nameindex()),
                    "environment": sorted(os.environ),
                }
            )
        )
    else:
        from autopilot.coordinator.bridge import worker

        worker()
