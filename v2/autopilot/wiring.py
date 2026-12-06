"""Putting the gate together from the host configuration file.

Plugins are named in the configuration (``module:Class``) and loaded by name,
so nothing outside the plugins imports a plugin (SPEC §4.4)::

    [gate]
    ledger = "/var/lib/ap2/gate/ledger.db"
    mirrors = "/var/lib/ap2/gate/mirrors"
    author = { name = "autopilot", email = "autopilot@users.noreply.github.com" }
    forge = { plugin = "autopilot.plugins.forge_github:GitHubForge", token_file = "/var/lib/ap2/gate/github-token" }
    isolation = { plugin = "autopilot.plugins.isolation_launcher:LauncherIsolation",
                  command = ["sudo", "-n", "/usr/local/libexec/autopilot-launch"] }
    notifier = { plugin = "autopilot.plugins.notify_log:LogNotifier", path = "/var/lib/ap2/gate/notices.log" }

    [team]
    writer = "claude"
    reviewers = ["codex", "cursor"]
    agents = "/etc/autopilot/agents.toml"   # or [agents.*] tables in this file

    [options]
    intake.assignee = "someone"
    [repos."owner/name".options]
    intake.require_label = true
"""

from __future__ import annotations

import importlib
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from autopilot.gate.broker import Broker
from autopilot.gate.executor import PatchRules, WriteExecutor
from autopilot.gate.flow import Limits, RepoConfig, TicketFlow
from autopilot.gate.mirror import Identity, Mirror
from autopilot.gate.review import Reviewer
from autopilot.gate.testcheck import TestChecker, TestRules
from autopilot.kernel.config import ConfigError, Value
from autopilot.kernel.interfaces import AgentAdapter, Forge, IsolationBackend, Notifier
from autopilot.kernel.ledger import Ledger
from autopilot.kernel.options import BUILTIN
from autopilot.settings import Selection, host_layers, validate_host

BUILT_IN_PROTECTED = (".github/**", ".autopilot/**")
_AGENT_PLUGIN = "autopilot.plugins.agent_cli"


def load(spec: str, **arguments: Any) -> Any:
    """Instantiate ``module:Class`` with keyword arguments. Only modules under ``autopilot.plugins``."""
    module_name, _, class_name = spec.partition(":")
    if not module_name.startswith("autopilot.plugins.") or not class_name.isidentifier():
        raise ConfigError(f"plugin must be autopilot.plugins.<module>:<Class>, not {spec!r}")
    return getattr(importlib.import_module(module_name), class_name)(**arguments)


def _table(raw: Mapping[str, object], key: str, where: str) -> dict[str, Any]:
    value = raw.get(key, {})
    if not isinstance(value, dict):
        raise ConfigError(f"{where}.{key}: expected a table")
    return dict(value)


def _plugin(raw: Mapping[str, object], key: str, **extra: Any) -> Any:
    table = _table(raw, key, "gate")
    spec = table.pop("plugin", None)
    if not isinstance(spec, str):
        raise ConfigError(f"gate.{key}.plugin: missing")
    for name, value in list(table.items()):
        if name.endswith("_file") or name in ("path",):
            table[name] = Path(str(value))
        elif isinstance(value, list):
            table[name] = tuple(value)
    return load(spec, **table, **extra)


@dataclass
class Gate:
    flow: TicketFlow
    ledger: Ledger
    rooms: IsolationBackend


def build(path: Path) -> Gate:
    with path.open("rb") as handle:
        raw = tomllib.load(handle)
    validate_host(BUILTIN, raw, str(path))
    gate, team = _table(raw, "gate", ""), _table(raw, "team", "")
    host = BUILTIN.resolve(host_layers(raw, None, Selection(), str(path))).values

    agents_raw: dict[str, Any] = _table(raw, "agents", "")
    if isinstance(team.get("agents"), str):
        with Path(team["agents"]).open("rb") as handle:
            agents_raw = {**tomllib.load(handle).get("agents", {}), **agents_raw}
    cli = importlib.import_module(_AGENT_PLUGIN)

    def agent(name: str) -> AgentAdapter:
        if name not in agents_raw:
            raise ConfigError(f"team: no agent named {name!r}")
        return cli.CliAgent(cli.spec_from_mapping(name, agents_raw[name]))  # type: ignore[no-any-return]

    writer = agent(str(team.get("writer", "")))
    reviewers = [agent(str(name)) for name in team.get("reviewers", [])]

    ledger = Ledger(Path(str(gate["ledger"])))
    mirrors_dir = Path(str(gate["mirrors"]))
    mirror_cache: dict[str, Mirror] = {}

    def mirror(repo: str) -> Mirror:
        if repo not in mirror_cache:
            target = mirrors_dir / repo.replace("/", "__")
            mirror_cache[repo] = Mirror(target) if (target / "HEAD").exists() else Mirror.init(target)
        return mirror_cache[repo]

    forge: Forge = _plugin(gate, "forge", mirrors=lambda repo: mirror(repo).git_dir)
    rooms: IsolationBackend = _plugin(gate, "isolation")
    notifier: Notifier = _plugin(gate, "notifier")
    author = _table(gate, "author", "gate")
    identity = Identity(str(author.get("name", "autopilot")), str(author.get("email", "autopilot@example.invalid")))

    repos: dict[str, RepoConfig] = {}
    per_repo: dict[str, Mapping[str, Value]] = {}
    for name in _table(raw, "repos", ""):
        values = BUILTIN.resolve(host_layers(raw, name, Selection(), str(path))).values
        per_repo[name] = values
        extra = values["paths.protected_extra"]
        repos[name] = RepoConfig(
            repo=name,
            assignee=str(values["intake.assignee"]),
            base_branch=str(values["repo.base_branch"]),
            require_label=str(values["intake.label"]) if values["intake.require_label"] else "",
            protected=BUILT_IN_PROTECTED + (tuple(extra) if isinstance(extra, tuple) else ()),
            high_risk_dirs=tuple(str(d) for d in _strings(values["paths.high_risk_dirs"])),
        )
        if not repos[name].assignee:
            raise ConfigError(f"repos.{name}: intake.assignee is not set")

    def number(values: Mapping[str, Value], key: str) -> int:
        value = values[key]
        assert isinstance(value, int)
        return value

    def executor(repo: str) -> WriteExecutor:
        values = per_repo[repo]
        rules = PatchRules(
            protected=repos[repo].protected,
            max_patch_bytes=number(values, "patch.max_bytes"),
            max_files=number(values, "patch.max_files"),
            max_file_bytes=number(values, "patch.max_file_bytes"),
        )
        return WriteExecutor(mirror(repo), ledger, rules, identity, clock=_now)

    def checker(repo: str) -> TestChecker:
        rules = TestRules(timeout_seconds=number(per_repo[repo], "exec.timeout_seconds"))
        size = number(per_repo[repo], "snapshot.max_bytes")
        return TestChecker(mirror(repo), ledger, rooms, rules, snapshot_bytes=size)

    def reviewer(repo: str) -> Reviewer:
        return Reviewer(
            mirror(repo), ledger, rooms, timeout_seconds=number(per_repo[repo], "review.timeout_seconds"),
            # The review diff carries more context than the patch; any accepted patch must fit.
            max_diff_bytes=2 * number(per_repo[repo], "patch.max_bytes"),
        )  # fmt: skip

    limits = Limits(
        slots=number(host, "slots.max"),
        max_published_open=number(host, "repo.max_published_open"),
        review_families=number(host, "review.families"),
        review_families_high_risk=number(host, "review.families_high_risk"),
        max_rounds=number(host, "review.max_rounds"),
        rounds_on_resume=number(host, "review.rounds_on_resume"),
        work_timeout=number(host, "work.timeout_seconds"),
    )
    broker = Broker(
        forge, ledger,
        max_reconcile_tries=number(host, "reconcile.max_tries"),
        settle_seconds=number(host, "reconcile.settle_seconds"),
    )  # fmt: skip
    flow = TicketFlow(
        ledger=ledger, forge=forge, broker=broker, rooms=rooms, mirrors=mirror, executors=executor,
        checkers=checker, reviewers=reviewer, writer=writer, review_agents=reviewers, repos=repos,
        notifier=notifier, clock=_now, limits=limits,
    )  # fmt: skip
    return Gate(flow, ledger, rooms)


def _now() -> float:
    import time

    return time.time()


def _strings(value: object) -> tuple[str, ...]:
    return tuple(str(v) for v in value) if isinstance(value, tuple) else ()
