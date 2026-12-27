"""Putting the gate together from the host configuration file."""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import json
import re
import shutil
import time
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from autopilot.gate.acceptance import Acceptance, AcceptSpec
from autopilot.gate.acceptance import parse as parse_acceptance
from autopilot.gate.analysis import Analyst
from autopilot.gate.approvals import Approvals
from autopilot.gate.autonomy import AutonomyShadow, referee_busy
from autopilot.gate.brake import Brake, Rules, reverted_tickets
from autopilot.gate.broker import Broker
from autopilot.gate.claims import HOST_ID, ClaimBook
from autopilot.gate.doctor import Doctor, RepoSpec, read_mounts, renews_itself
from autopilot.gate.dream import Dreamer
from autopilot.gate.e2e import E2eConfig
from autopilot.gate.executor import BUILT_IN_PROTECTED, PatchRules, WriteExecutor
from autopilot.gate.flow import PYTHON_TESTS, Limits, RepoConfig, TicketFlow
from autopilot.gate.investigate import InvestigateSpec
from autopilot.gate.investigate import parse as parse_investigate
from autopilot.gate.jsprojects import ProjectError, TestProject
from autopilot.gate.jsprojects import parse as parse_tests
from autopilot.gate.live import LiveCheck
from autopilot.gate.local_review import LocalReviewSpec
from autopilot.gate.local_review import parse as parse_local_review
from autopilot.gate.mirror import GitError, Identity, Mirror
from autopilot.gate.pagefetch import valid_pattern
from autopilot.gate.pressure import DRAIN_FILE, HostPressure, PressureLimits
from autopilot.gate.report import Digest, Fanout, Reports
from autopilot.gate.retro import LessonSync
from autopilot.gate.review import Reviewer
from autopilot.gate.rooms import QueuedRooms
from autopilot.gate.routines import Routine, Routines
from autopilot.gate.routines import parse as parse_routines
from autopilot.gate.testcheck import LIVE_DEPS_CACHE, RunCache, TestChecker, TestRules
from autopilot.kernel.config import ConfigError, Resolved, Value
from autopilot.kernel.interfaces import (
    AgentAdapter,
    Forge,
    ForgeTemporaryError,
    IsolationBackend,
    IsolationError,
    Notice,
    Notifier,
    Role,
)
from autopilot.kernel.ledger import Ledger
from autopilot.kernel.options import BUILTIN
from autopilot.kernel.policy import PolicyDecision, decide
from autopilot.kernel.redact import RedactingNotifier
from autopilot.plugins.agent_cli import CliAgent, CliSpec, SpecError, spec_from_mapping
from autopilot.plugins.forge_github import GitHubForge
from autopilot.plugins.isolation_launcher import LauncherIsolation
from autopilot.plugins.notify_command import CommandNotifier
from autopilot.plugins.notify_log import LogNotifier
from autopilot.plugins.owner_run import OwnerRunner
from autopilot.settings import Selection, host_layers, policy_values, read_toml, validate_host, validate_policy

ROOM_TURN_SECONDS = 1800
POLICY_PATH = ".autopilot/policy.toml"
POLICY_MAX_BYTES = 64_000
_OWNER_COMMAND_RE = re.compile(r"^[a-z][a-z0-9-]{1,40}$")

_GATE_KEYS = frozenset({
    "ledger", "mirrors", "author", "forge", "isolation", "notifier", "notifier_command",
    "deps_cache", "disk_paths", "approvals", "report", "doctor", "host_id", "owner_run", "policies",
})
_TEAM_KEYS = frozenset({
    "writer", "reviewers", "backup_writers", "analysts", "analyst_routers", "analyst_tiers", "triagers", "agents",
})
_FORGE_PLUGINS = frozenset({"autopilot.plugins.forge_github:GitHubForge"})
_ISOLATION_PLUGINS = frozenset({
    "autopilot.plugins.isolation_launcher:LauncherIsolation",
    "autopilot.plugins.isolation_local:LocalIsolation",
    "tests.isolation_local:LocalIsolation",
})
_NOTIFIER_PLUGINS = frozenset({
    "autopilot.plugins.notify_log:LogNotifier",
    "autopilot.plugins.notify_command:CommandNotifier",
})


def _table(raw: Mapping[str, object], key: str, where: str) -> dict[str, Any]:
    value = raw.get(key, {})
    if not isinstance(value, dict):
        prefix = f"{where}." if where else ""
        raise ConfigError(f"{prefix}{key}: expected a table")
    return dict(value)


def _check_keys(table: Mapping[str, object], allowed: frozenset[str], where: str) -> None:
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise ConfigError(f"{where}: unknown entries: {', '.join(unknown)}")


def _require_nonempty_str(table: Mapping[str, object], key: str, where: str) -> str:
    val = table.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ConfigError(f"{where}.{key}: expected a non-empty string")
    return val


def _require_str_list(val: object, where: str, *, allow_empty: bool = False) -> tuple[str, ...]:
    if not isinstance(val, list) or (not allow_empty and not val) or not all(isinstance(x, str) and x for x in val):
        kind = "a list of non-empty strings" if allow_empty else "a non-empty list of non-empty strings"
        raise ConfigError(f"{where}: expected {kind}")
    return tuple(val)


def _check_owner_cmd(cmd: str, where: str) -> None:
    if not _OWNER_COMMAND_RE.fullmatch(cmd):
        raise ConfigError(f"{where}: invalid owner command name {cmd!r} (expected [a-z][a-z0-9-]{{1,40}})")


def _load_agent_specs(
    raw: Mapping[str, object], team: Mapping[str, Any], base_dir: Path | None, label: str
) -> dict[str, CliSpec]:
    agents_raw: dict[str, Any] = {}
    if "agents" in team:
        ext_val = team["agents"]
        if not isinstance(ext_val, str) or not ext_val.strip():
            raise ConfigError(f"{label} [team.agents]: expected path to agents TOML file")
        ext_path = Path(ext_val)
        if not ext_path.is_absolute() and base_dir is not None:
            ext_path = base_dir / ext_path
        ext_doc = read_toml(ext_path)
        _check_keys(ext_doc, frozenset({"agents"}), str(ext_path))
        agents_raw.update(_table(ext_doc, "agents", str(ext_path)))
    agents_raw.update(_table(raw, "agents", label))
    specs: dict[str, CliSpec] = {}
    for name, mapping in agents_raw.items():
        if not isinstance(mapping, dict):
            raise ConfigError(f"{label} [agents.{name}]: expected a table")
        try:
            specs[name] = spec_from_mapping(name, mapping)
        except SpecError as error:
            raise ConfigError(str(error)) from error
    return specs


def _validate_plugin_table(gate: Mapping[str, Any], key: str, allowed_plugins: frozenset[str], where: str) -> None:
    if key not in gate:
        raise ConfigError(f"{where}.{key}: missing required plugin table")
    tbl = _table(gate, key, where)
    plugin = tbl.get("plugin")
    if not isinstance(plugin, str) or plugin not in allowed_plugins:
        raise ConfigError(f"{where}.{key}.plugin: expected one of {sorted(allowed_plugins)}, got {plugin!r}")
    at = f"{where}.{key}"
    if plugin == "autopilot.plugins.forge_github:GitHubForge":
        _check_keys(tbl, frozenset({"plugin", "token_file", "api", "web", "git", "cache_ttl"}), at)
        _require_nonempty_str(tbl, "token_file", at)
    elif plugin == "autopilot.plugins.isolation_launcher:LauncherIsolation":
        _check_keys(tbl, frozenset({"plugin", "command", "max_output_bytes", "exec_lanes"}), at)
        _require_str_list(tbl.get("command"), f"{at}.command")
        lanes = tbl.get("exec_lanes", ["exec"])
        if lanes != "auto":
            lane_tuple = _require_str_list(lanes, f"{at}.exec_lanes")
            if lane_tuple[0] != "exec" or len(set(lane_tuple)) != len(lane_tuple):
                raise ConfigError(f"{at}.exec_lanes: distinct launcher roles, the first one 'exec'")
    elif plugin in ("autopilot.plugins.isolation_local:LocalIsolation", "tests.isolation_local:LocalIsolation"):
        _check_keys(tbl, frozenset({"plugin", "root"}), at)
    elif plugin == "autopilot.plugins.notify_log:LogNotifier":
        _check_keys(tbl, frozenset({"plugin", "path"}), at)
        _require_nonempty_str(tbl, "path", at)
    elif plugin == "autopilot.plugins.notify_command:CommandNotifier":
        _check_keys(tbl, frozenset({"plugin", "command", "timeout_seconds"}), at)
        _require_str_list(tbl.get("command"), f"{at}.command")
        timeout = tbl.get("timeout_seconds", 30)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 600:
            raise ConfigError(f"{at}.timeout_seconds: integer between 1 and 600")


def validate_full_host(
    raw: Mapping[str, object], path: Path | None = None
) -> tuple[
    dict[str, tuple[bool, tuple[TestProject, ...]]],
    set[str],
    dict[str, AcceptSpec],
    dict[str, InvestigateSpec],
    dict[str, LocalReviewSpec],
    tuple[Routine, ...],
    dict[str, tuple[str, ...]],
    dict[str, CliSpec],
]:
    """Validate every section of a host TOML file at step 1 before starting anything."""
    label = str(path or "host config")
    base_dir = path.parent if path is not None else None
    validate_host(BUILTIN, raw, label)
    tests, no_tests = tests_config(raw)
    accept_raw = acceptance_config(raw)
    investigate_raw = investigate_config(raw)
    local_reviews = local_review_config(raw)
    try:
        routine_specs = parse_routines(_table(raw, "routines", label))
    except ValueError as error:
        raise ConfigError(str(error)) from error

    for repo_name, spec in accept_raw.items():
        if not spec.handoff:
            _check_owner_cmd(spec.command, f'repos."{repo_name}".acceptance.command')
        if spec.live is not None:
            _check_owner_cmd(spec.live.command, f'repos."{repo_name}".acceptance.live.command')
    for repo_name, inv_spec in investigate_raw.items():
        _check_owner_cmd(inv_spec.command, f'repos."{repo_name}".investigate.command')
    for repo_name, lr_spec in local_reviews.items():
        _check_owner_cmd(lr_spec.command, f'repos."{repo_name}".local_review.command')
    for r_spec in routine_specs:
        _check_owner_cmd(r_spec.run, f"routines.{r_spec.name}.run")
        if r_spec.probe:
            _check_owner_cmd(r_spec.probe, f"routines.{r_spec.name}.probe")

    migrations_raw: dict[str, tuple[str, ...]] = {}
    repos_table = _table(raw, "repos", label)
    for name, block in repos_table.items():
        if not isinstance(block, dict):
            raise ConfigError(f'{label} [repos."{name}"]: expected a table')
        dirs = block.get("migration_dirs", [])
        if not isinstance(dirs, list) or not all(isinstance(d, str) and d.strip("/") for d in dirs):
            raise ConfigError(f'repos."{name}".migration_dirs: expected a list of relative directory names')
        migrations_raw[name] = tuple(dirs)
        if "doctor" in block:
            doc_tbl = _table(block, "doctor", f'repos."{name}"')
            _check_keys(doc_tbl, frozenset({"reviews", "admin_merge"}), f'repos."{name}".doctor')
            revs = doc_tbl.get("reviews", 0)
            if isinstance(revs, bool) or not isinstance(revs, int) or revs < 0:
                raise ConfigError(f'repos."{name}".doctor.reviews: expected a non-negative integer')
            if "admin_merge" in doc_tbl and not isinstance(doc_tbl["admin_merge"], bool):
                raise ConfigError(f'repos."{name}".doctor.admin_merge: expected true or false')

    if "gate" in raw:
        gate = _table(raw, "gate", label)
        where_gate = f"{label} [gate]"
        _check_keys(gate, _GATE_KEYS, where_gate)
        _require_nonempty_str(gate, "ledger", where_gate)
        _require_nonempty_str(gate, "mirrors", where_gate)
        _validate_plugin_table(gate, "forge", _FORGE_PLUGINS, where_gate)
        _validate_plugin_table(gate, "isolation", _ISOLATION_PLUGINS, where_gate)
        _validate_plugin_table(gate, "notifier", _NOTIFIER_PLUGINS, where_gate)
        if "notifier_command" in gate:
            _validate_plugin_table(gate, "notifier_command", _NOTIFIER_PLUGINS, where_gate)
        host_id = gate.get("host_id", "")
        if not isinstance(host_id, str) or (host_id and not HOST_ID.match(host_id)):
            raise ConfigError(f"gate.host_id: {host_id!r} is not a valid host id ([a-z0-9][a-z0-9._-]{{0,39}})")
        for name, spec in accept_raw.items():
            if spec.handoff and not host_id:
                raise ConfigError(f'repos."{name}".acceptance: handoff = true requires gate.host_id')
        deps_cache = gate.get("deps_cache", LIVE_DEPS_CACHE)
        if not isinstance(deps_cache, str) or not deps_cache.startswith("/"):
            raise ConfigError("gate.deps_cache: expected an absolute path")
        if "disk_paths" in gate:
            _require_str_list(gate["disk_paths"], "gate.disk_paths")
        if "owner_run" in gate:
            _require_str_list(gate["owner_run"], "gate.owner_run")
        if "policies" in gate:
            _require_nonempty_str(gate, "policies", where_gate)
        if "author" in gate:
            author = _table(gate, "author", "gate")
            _check_keys(author, frozenset({"name", "email"}), "gate.author")
            for k in author:
                _require_nonempty_str(author, k, "gate.author")
        if "approvals" in gate:
            approvals = _table(gate, "approvals", "gate")
            _check_keys(approvals, frozenset({"signers"}), "gate.approvals")
            if "signers" in approvals:
                _require_nonempty_str(approvals, "signers", "gate.approvals")
        if "report" in gate:
            rep = _table(gate, "report", "gate")
            _check_keys(rep, frozenset({"hour", "pin_days", "weekday"}), "gate.report")
            hour = rep.get("hour", 9)
            if isinstance(hour, bool) or not isinstance(hour, int) or not 0 <= hour <= 23:
                raise ConfigError("gate.report.hour: expected integer 0..23")
            weekday = rep.get("weekday", 0)
            if isinstance(weekday, bool) or not isinstance(weekday, int) or not 0 <= weekday <= 6:
                raise ConfigError("gate.report.weekday: expected integer 0..6 (0 = Monday)")
            pin_days = rep.get("pin_days", 3)
            if isinstance(pin_days, bool) or not isinstance(pin_days, int) or pin_days < 1:
                raise ConfigError("gate.report.pin_days: expected integer >= 1")
        if "doctor" in gate:
            doc = _table(gate, "doctor", "gate")
            _check_keys(doc, frozenset({"seeds_dir", "paths", "cli_versions"}), "gate.doctor")
            if "seeds_dir" in doc:
                _require_nonempty_str(doc, "seeds_dir", "gate.doctor")
            if "cli_versions" in doc:
                _require_nonempty_str(doc, "cli_versions", "gate.doctor")
            if "paths" in doc:
                paths_tbl = _table(doc, "paths", "gate.doctor")
                for k in paths_tbl:
                    _require_nonempty_str(paths_tbl, k, "gate.doctor.paths")
        for repo_name in repos_table:
            repo_res = BUILTIN.resolve(host_layers(raw, repo_name, Selection(), label))
            if not repo_res.str_of("intake.assignee"):
                raise ConfigError(f"repos.{repo_name}: intake.assignee is not set")
            for read_host in repo_res.strs_of("intake.read_hosts"):
                if not valid_pattern(read_host):
                    raise ConfigError(
                        f"repos.{repo_name}: intake.read_hosts: {read_host!r} is not a valid host pattern"
                    )

    specs: dict[str, CliSpec] = {}
    if "agents" in raw or "team" in raw:
        team = _table(raw, "team", label) if "team" in raw else {}
        if "team" in raw:
            _check_keys(team, _TEAM_KEYS, f"{label} [team]")
        specs = _load_agent_specs(raw, team, base_dir, label)
        if "team" in raw:
            writer_name = team.get("writer")
            if not isinstance(writer_name, str) or writer_name not in specs:
                raise ConfigError(f"team.writer: unknown agent {writer_name!r}; configured: {sorted(specs)}")
            for list_key in ("reviewers", "backup_writers", "analysts", "analyst_routers", "triagers"):
                names = team.get(list_key, [])
                if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
                    raise ConfigError(f"team.{list_key}: expected a list of agent names")
                for n in names:
                    if n not in specs:
                        raise ConfigError(f"team.{list_key}: unknown agent {n!r}; configured: {sorted(specs)}")
            raw_tiers = team.get("analyst_tiers", {})
            if not isinstance(raw_tiers, dict):
                raise ConfigError("team.analyst_tiers: expected a table of tier -> list of agent names")
            for tier_name, tier_list in raw_tiers.items():
                if tier_name not in ("simple", "medium", "complex") or not isinstance(tier_list, list):
                    raise ConfigError(f"team.analyst_tiers.{tier_name}: expected list under simple|medium|complex")
                for n in tier_list:
                    if not isinstance(n, str) or n not in specs:
                        raise ConfigError(f"team.analyst_tiers.{tier_name}: unknown agent {n!r}")
            rev_names = [str(n) for n in team.get("reviewers", [])]
            host_res = BUILTIN.resolve(host_layers(raw, None, Selection(), label))
            if (
                rev_names
                and not host_res.bool_of("review.allow_same_family_on_quota")
                and host_res.int_of("review.families") >= 1
            ):
                writer_fam = specs[writer_name].family
                indep_fams = {specs[n].family for n in rev_names if specs[n].family != writer_fam}
                if not indep_fams:
                    raise ConfigError(
                        f"team.reviewers: {rev_names} all share writer {writer_name!r}'s family ({writer_fam!r}), "
                        "leaving zero independent review families while review.allow_same_family_on_quota is false"
                    )

    return tests, no_tests, accept_raw, investigate_raw, local_reviews, routine_specs, migrations_raw, specs


def _build_forge(table: Mapping[str, Any], mirrors: Callable[[str], Path]) -> Forge:
    kwargs: dict[str, Any] = {"token_file": Path(str(table["token_file"])), "mirrors": mirrors}
    for opt_key in ("api", "web", "git"):
        if opt_key in table:
            kwargs[opt_key] = str(table[opt_key])
    if "cache_ttl" in table:
        kwargs["cache_ttl"] = float(table["cache_ttl"])
    return GitHubForge(**kwargs)


def _build_isolation(table: Mapping[str, Any]) -> IsolationBackend:
    plugin = str(table["plugin"])
    if plugin == "autopilot.plugins.isolation_launcher:LauncherIsolation":
        lanes_raw = table.get("exec_lanes", ("exec",))
        lanes: tuple[str, ...] | str = "auto" if lanes_raw == "auto" else tuple(str(x) for x in lanes_raw)
        max_out = int(table.get("max_output_bytes", 64 * 1024 * 1024))
        try:
            return LauncherIsolation(
                command=tuple(str(x) for x in table["command"]),
                max_output_bytes=max_out,
                exec_lanes=lanes,
            )
        except IsolationError as error:
            raise ConfigError(f"gate.isolation: {error}") from error
    local_mod = importlib.import_module("tests.isolation_local")
    local_cls = local_mod.LocalIsolation
    root = Path(str(table["root"])) if "root" in table else None
    backend: IsolationBackend = local_cls(root=root) if root is not None else local_cls()
    return backend


def _build_notifier(table: Mapping[str, Any]) -> Notifier:
    plugin = str(table["plugin"])
    if plugin == "autopilot.plugins.notify_log:LogNotifier":
        return LogNotifier(path=Path(str(table["path"])))
    return CommandNotifier(
        command=tuple(str(x) for x in table["command"]),
        timeout_seconds=int(table.get("timeout_seconds", 30)),
    )


@dataclass
class Gate:
    flow: TicketFlow
    ledger: Ledger
    rooms: IsolationBackend
    refresh: Callable[..., None] = lambda: None
    reviewers: tuple[AgentAdapter, ...] = ()
    approvals: Approvals | None = None
    reports: Reports | None = None
    routines: Routines | None = None
    acceptance: Acceptance | None = None
    brake: Brake | None = None
    doctor: Doctor | None = None
    lesson_sync: LessonSync | None = None
    dreamer: Dreamer | None = None
    autonomy: AutonomyShadow | None = None
    live: LiveCheck | None = None


def build(path: Path) -> Gate:
    raw = read_toml(path)
    if "gate" not in raw or "team" not in raw:
        raise ConfigError(f"{path}: host configuration must contain [gate] and [team] sections")
    tests, no_tests, accept_raw, investigate_raw, local_reviews, routine_specs, migrations_raw, specs = (
        validate_full_host(raw, path)
    )
    gate, team = _table(raw, "gate", ""), _table(raw, "team", "")
    ledger = Ledger(Path(str(gate["ledger"])))
    host_res = BUILTIN.resolve(host_layers(raw, None, Selection(), str(path)))

    def agent(name: str) -> CliAgent:
        return CliAgent(specs[name])

    writer = agent(str(team["writer"]))
    reviewers = [agent(str(name)) for name in team.get("reviewers", [])]
    backup_writers = [agent(str(name)) for name in team.get("backup_writers", [])]
    analysts = [agent(str(name)) for name in team.get("analysts", [])]
    analyst_routers = [agent(str(name)) for name in team.get("analyst_routers", [])]
    analyst_tiers: dict[str, list[AgentAdapter]] = {
        str(tier_name): [agent(str(name)) for name in tier_list]
        for tier_name, tier_list in _table(team, "analyst_tiers", "team").items()
    }
    triagers = [agent(str(name)) for name in team.get("triagers", [])]

    mirrors_dir = Path(str(gate["mirrors"]))
    mirror_cache: dict[str, Mirror] = {}

    def mirror(repo: str) -> Mirror:
        if repo not in mirror_cache:
            target = mirrors_dir / repo.replace("/", "__")
            mirror_cache[repo] = Mirror(target) if (target / "HEAD").exists() else Mirror.init(target)
        return mirror_cache[repo]

    forge = _build_forge(_table(gate, "forge", "gate"), mirrors=lambda repo: mirror(repo).git_dir)
    rooms: IsolationBackend = QueuedRooms(
        _build_isolation(_table(gate, "isolation", "gate")),
        lambda role: ledger.lock_path(f"room-{role.value}"),
        {Role.EXEC},
        ROOM_TURN_SECONDS,
    )
    channels: list[Notifier] = [_build_notifier(_table(gate, "notifier", "gate"))]
    if "notifier_command" in gate:
        channels.append(_build_notifier(_table(gate, "notifier_command", "gate")))
    channel: Notifier = RedactingNotifier(Fanout(tuple(channels)))
    notifier: Notifier = Digest(ledger, channel)
    author = _table(gate, "author", "gate")
    identity = Identity(str(author.get("name", "autopilot")), str(author.get("email", "autopilot@example.invalid")))

    repos: dict[str, RepoConfig] = {}
    per_repo: dict[str, Resolved] = {}
    base_layers = {
        name: host_layers(raw, name, Selection(), str(path))
        for name in _table(raw, "repos", "")
    }

    def limits_of(res: Resolved) -> Limits:
        return Limits(
            slots=host_res.int_of("slots.max"),
            ramp=host_res.bool_of("slots.ramp"),
            max_published_open=res.int_of("repo.max_published_open"),
            review_families=res.int_of("review.families"),
            review_families_high_risk=res.int_of("review.families_high_risk"),
            review_parallel=res.bool_of("review.parallel"),
            allow_same_family_on_quota=res.bool_of("review.allow_same_family_on_quota"),
            max_rounds=res.int_of("review.max_rounds"),
            max_writer_runs=res.int_of("work.max_writer_runs"),
            writer_retries=res.int_of("work.retries"),
            max_resumes=res.int_of("work.max_resumes"),
            rounds_on_resume=res.int_of("review.rounds_on_resume"),
            max_base_syncs=res.int_of("review.max_refreshes"),
            work_timeout=res.int_of("work.timeout_seconds"),
            ci_pending_notice_seconds=res.int_of("ci.pending_notice_seconds"),
            base_red_wait_seconds=res.int_of("ci.base_red_wait_seconds"),
            bench_after_faults=res.int_of("review.bench_after_faults"),
            ticket_cost_stop_usd=res.float_of("work.ticket_cost_stop_usd"),
        )

    def _as_resolved(values: Mapping[str, Value] | Resolved) -> Resolved:
        if isinstance(values, Resolved):
            return values
        return Resolved(values=values, sources={})

    def configure(
        name: str,
        values: Mapping[str, Value] | Resolved,
        *,
        paused: str = "",
        hold: str = "",
        high_risk: Mapping[str, Value] | Resolved | None = None,
    ) -> None:
        res = _as_resolved(values)
        per_repo[name] = res
        extra = res.strs_of("paths.protected_extra")
        repos[name] = RepoConfig(
            repo=name,
            assignee=res.str_of("intake.assignee"),
            base_branch=res.str_of("repo.base_branch"),
            require_label=res.str_of("intake.label") if res.bool_of("intake.require_label") else "",
            protected=BUILT_IN_PROTECTED + extra,
            high_risk_dirs=res.strs_of("paths.high_risk_dirs"),
            hold_labels=res.strs_of("intake.hold_labels"),
            prerequisite_patterns=(
                res.strs_of("intake.prerequisite_patterns") + res.strs_of("intake.prerequisite_patterns_extra")
                if res.bool_of("intake.prerequisites")
                else ()
            ),
            prerequisite_notify_after=res.int_of("intake.prerequisite_notify_after"),
            read_hosts=res.strs_of("intake.read_hosts"),
            read_repos=res.strs_of("intake.read_repos"),
            test_hint=_test_hint(*tests.get(name, (True, ()))),
            snapshot_bytes=res.int_of("snapshot.max_bytes"),
            owner_merges=res.bool_of("merge.by_owner"),
            owner_comments=res.bool_of("notify.issue_comments"),
            trigger_comments=res.strs_of("checks.trigger_comments"),
            trigger_immediately=res.bool_of("checks.trigger_immediately"),
            pr_only_checks=res.strs_of("checks.pr_only"),
            context_rules=res.strs_of("context.rules"),
            context_rubrics=res.strs_of("context.rubrics"),
            decide_ambiguities=res.bool_of("autonomy.decide_ambiguities"),
            release_outside_repo=res.bool_of("autonomy.release_outside_repo"),
            rules_auto=res.str_of("autonomy.rules_auto"),
            owner_waits=res.str_of("autonomy.owner_waits"),
            shadow_daily_limit=res.int_of("autonomy.shadow_daily_limit"),
            auto_apply_checklist=res.bool_of("retro.auto_apply_checklist"),
            rule_tickets=res.str_of("retro.rule_tickets"),
            rule_tickets_weekly=res.int_of("retro.rule_tickets_weekly"),
            writer_lessons=res.int_of("retro.writer_lessons"),
            limits=limits_of(res),
            limits_high_risk=limits_of(_as_resolved(high_risk)) if high_risk is not None else None,
            paused=paused,
            hold=hold,
            delivers=name in accept_raw and not accept_raw[name].handoff,
            handoff=name in accept_raw and accept_raw[name].handoff,
            e2e_rules=_e2e_of(accept_raw.get(name)),
            migration_dirs=migrations_raw.get(name, ()),
        )
        if not repos[name].assignee:
            raise ConfigError(f"repos.{name}: intake.assignee is not set")
        for pattern in repos[name].prerequisite_patterns:
            try:
                re.compile(pattern)
            except re.error as error:
                raise ConfigError(f"repos.{name}: intake.prerequisite_patterns: {pattern!r}: {error}") from error
        for read_host in repos[name].read_hosts:
            if not valid_pattern(read_host):
                raise ConfigError(f"repos.{name}: intake.read_hosts: {read_host!r} is not a host name (or *.name)")

    host_id = str(gate.get("host_id", ""))
    deps_cache = str(gate.get("deps_cache", LIVE_DEPS_CACHE))

    for name, layers in base_layers.items():
        configure(name, BUILTIN.resolve(layers), hold="its policy has not been read yet")

    def executor(repo: str) -> WriteExecutor:
        res = per_repo[repo]
        rules = PatchRules(
            protected=repos[repo].protected,
            max_patch_bytes=res.int_of("patch.max_bytes"),
            max_files=res.int_of("patch.max_files"),
            max_file_bytes=res.int_of("patch.max_file_bytes"),
        )
        return WriteExecutor(mirror(repo), ledger, rules, identity, clock=_now)

    test_results = RunCache()

    def checker(repo: str) -> TestChecker:
        python, projects = tests.get(repo, (True, ()))
        live = accept_raw.get(repo)
        res = per_repo[repo]
        rules = TestRules(
            timeout_seconds=res.int_of("exec.timeout_seconds"),
            python=python,
            projects=projects,
            required=repo not in no_tests,
            deps_cache=deps_cache,
            live_specs=live.e2e_specs if live else (),
        )
        return TestChecker(mirror(repo), ledger, rooms, rules, snapshot_bytes=res.int_of("snapshot.max_bytes"),
                           results=test_results)  # fmt: skip

    def reviewer(repo: str) -> Reviewer:
        res = per_repo[repo]
        return Reviewer(
            mirror(repo),
            ledger,
            rooms,
            timeout_seconds=res.int_of("review.timeout_seconds"),
            max_diff_bytes=2 * res.int_of("patch.max_bytes"),
            snapshot_bytes=res.int_of("snapshot.max_bytes"),
            rubrics=res.strs_of("context.rubrics"),
        )

    limits = limits_of(host_res)
    disks = gate.get("disk_paths", [str(mirrors_dir)])
    pressure = HostPressure(
        PressureLimits(
            max_load_per_cpu=host_res.float_of("host.max_load_per_cpu"),
            max_steal_percent=host_res.float_of("host.max_cpu_steal_percent"),
            min_free_gb=host_res.float_of("host.min_free_disk_gb"),
        ),
        disk_paths=tuple(Path(str(d)) for d in disks),
        drain=Path(str(gate["ledger"])).parent / DRAIN_FILE,
    )
    broker = Broker(
        forge,
        ledger,
        max_reconcile_tries=host_res.int_of("reconcile.max_tries"),
        settle_seconds=host_res.int_of("reconcile.settle_seconds"),
    )
    owner_command = gate.get("owner_run", ["sudo", "-n", "/usr/local/libexec/autopilot-owner-run"])
    owner = OwnerRunner(tuple(str(x) for x in owner_command))
    flow = TicketFlow(
        ledger=ledger,
        forge=forge,
        broker=broker,
        rooms=rooms,
        mirrors=mirror,
        executors=executor,
        checkers=checker,
        reviewers=reviewer,
        writer=writer,
        backup_writers=backup_writers,
        review_agents=reviewers,
        repos=repos,
        notifier=notifier,
        clock=_now,
        limits=limits,
        retro_agent=reviewers[0] if reviewers else None,
        retro_seconds=60 * host_res.int_of("retro.max_minutes"),
        code_version=code_version(),
        analysts=analysts,
        analyst_routers=analyst_routers,
        analyst_tiers=analyst_tiers,
        triagers=triagers,
        ticket_files=Path(f"{ledger.path}.ticket-files"),
        pressure=pressure.busy,
        light_pressure=pressure.light,
        pressure_wait_seconds=host_res.int_of("host.wait_seconds"),
        analyst=lambda repo: Analyst(
            mirror(repo),
            ledger,
            rooms,
            timeout_seconds=per_repo[repo].int_of("analysis.timeout_seconds"),
            snapshot_bytes=per_repo[repo].int_of("snapshot.max_bytes"),
            investigate=investigate_raw.get(repo),
            owner=owner,
            rules=per_repo[repo].strs_of("context.rules"),
            rubrics=per_repo[repo].strs_of("context.rubrics"),
        ),
        claims=ClaimBook(forge, host_id, _now) if host_id else None,
        owner=owner,
        local_reviews=local_reviews,
    )
    confirmed_dir = Path(str(gate["policies"])) if "policies" in gate else None

    def _sync_forge_checks() -> None:
        if isinstance(forge, GitHubForge):
            forge.extra_required_checks = {
                name: tuple(c for c in per_repo[name].strs_of("checks.required") if c) for name in repos
            }
            forge.pr_only_checks = {
                name: tuple(c for c in per_repo[name].strs_of("checks.pr_only") if c) for name in repos
            }
            forge.immediate_pr_checks = {
                name: per_repo[name].bool_of("checks.trigger_immediately") for name in repos
            }

    _sync_forge_checks()
    runs_here = {name: spec for name, spec in accept_raw.items() if not spec.handoff}
    brake = Brake(
        ledger,
        rules=lambda repo: _brake_rules(per_repo[repo]),
        reverts=lambda repo, since: _count_reverts(mirror(repo), forge, ledger, repo, repos[repo].base_branch, since),
        notifier=notifier,
        repos=lambda: list(repos),
        clock=_now,
    )
    keeps_deps = any(p.cache_inputs for projects in tests.values() for p in projects[1])
    doctor = _doctor(
        raw, gate, specs, team, forge, mirror, ledger, notifier, repos, per_repo,
        Path(deps_cache) if keeps_deps else None,
    )

    def merge_stop(repo: str) -> str:
        return brake.stopped(repo) or doctor.blocked(repo)

    broker.merge_stop = merge_stop
    flow.merge_hold = merge_stop

    def refresh(only: str = "") -> None:
        targets = [only] if only and only in base_layers else list(base_layers)
        for name in targets:
            try:
                refresh_one(name)
            except Exception as error:  # noqa: BLE001 - hold this repository, carry on with the rest
                why = f"its policy cannot be used: {type(error).__name__}: {error}"[:300]
                configure(name, per_repo[name], hold=why)
                with contextlib.suppress(Exception):
                    notifier.notify(Notice(f"{name}:policy:hold:{type(error).__name__}", f"{name}: on hold", why, True))
        _sync_forge_checks()

    def refresh_one(name: str) -> None:
        try:
            tip = mirror(name).fetch(forge, name, repos[name].base_branch)
        except ForgeTemporaryError:
            return
        normal = _policy_decision(mirror(name), tip, raw, name, None, str(path), confirmed_dir)
        risky = _policy_decision(mirror(name), tip, raw, name, "high", str(path), confirmed_dir)
        paused = normal.paused or risky.paused
        reasons = tuple(dict.fromkeys((*normal.reasons, *risky.reasons)))
        pending = tuple(dict.fromkeys((*normal.pending, *risky.pending)))
        needs_owner = normal.needs_owner or risky.needs_owner
        digest = normal.proposed_digest or risky.proposed_digest
        configure(name, normal.effective, high_risk=risky.effective, paused="; ".join(reasons) if paused else "")
        if needs_owner:
            where = confirmed_dir / _policy_file(name) if confirmed_dir else "(no [gate] policies directory)"
            body = (
                f"{'; '.join(reasons) or 'looser values wait: ' + ', '.join(pending)}. "
                f"To confirm, save {POLICY_PATH} as it is on {repos[name].base_branch} (version "
                f"{digest[:12]}) to {where}."
            )
            notifier.notify(Notice(f"{name}:policy:{digest}", f"{name}: policy needs the owner", body, paused))

    approval = _table(gate, "approvals", "gate")
    signers = Path(str(approval["signers"])) if "signers" in approval else None
    report = _table(gate, "report", "gate")
    reports = Reports(
        ledger,
        flow,
        channel,
        clock=_now,
        pin_days=int(report.get("pin_days", 3)),
        hour=int(report.get("hour", 9)),
        weekday=int(report.get("weekday", 0)),
        reverts=lambda repo, since: (
            _reverted(mirror(repo), forge, ledger, repo, repos[repo].base_branch, since) if repo in repos else None
        ),
    )
    lesson_sync = LessonSync(ledger, forge, host_id, lambda: sorted(repos), _now) if host_id else None
    acceptance = (
        Acceptance(ledger, owner, runs_here, notifier, _now, forge, host_res.int_of("slots.max"), broker=broker)
        if runs_here
        else None
    )
    live_specs = {name: spec.live for name, spec in runs_here.items() if spec.live is not None}
    live = None
    if acceptance is not None and live_specs:
        live = LiveCheck(flow, ledger, owner, live_specs, notifier, _now,
                         busy=lambda: referee_busy(pressure.busy, ledger), on_fail=acceptance.live_failed)  # fmt: skip
        acceptance.hold = live.pending
    return Gate(
        flow,
        ledger,
        rooms,
        refresh,
        tuple(reviewers),
        Approvals(ledger, signers),
        reports,
        routines=Routines(ledger, owner, routine_specs, notifier, _now) if routine_specs else None,
        acceptance=acceptance,
        live=live,
        brake=brake,
        doctor=doctor,
        lesson_sync=lesson_sync,
        dreamer=Dreamer(
            ledger=ledger,
            mirrors=mirror,
            rooms=rooms,
            agents=tuple({a.name: a for a in (*analysts, *reviewers)}.values()),
            repos=lambda: sorted(repos),
            base_branch=lambda r: repos[r].base_branch,
            snapshot_bytes=lambda r: per_repo[r].int_of("snapshot.max_bytes"),
            busy=lambda: referee_busy(pressure.busy, ledger),
            host_id=host_id or "local",
            min_new_lessons=host_res.int_of("retro.dream_min_lessons"),
            timeout_seconds=60 * host_res.int_of("retro.dream_max_minutes"),
            clock=_now,
            sync_peer=(lambda: lesson_sync.run_once(force=True)) if lesson_sync is not None else None,
        ),
        autonomy=AutonomyShadow(flow, ledger, _now, busy=lambda: referee_busy(pressure.busy, ledger)),
    )


def _e2e_of(spec: AcceptSpec | None) -> E2eConfig:
    if spec is None:
        return E2eConfig()
    return E2eConfig(spec.e2e_specs, spec.e2e_examples, spec.e2e_note, spec.e2e_strip_prefix)


def _brake_rules(res: Resolved) -> Rules:
    return Rules(
        window_days=res.int_of("brake.window_days"),
        max_reverts=res.int_of("brake.max_reverts"),
        max_acceptance_failures=res.int_of("brake.max_acceptance_failures"),
        max_no_result_percent=res.int_of("brake.max_no_result_percent"),
        min_runs=res.int_of("brake.min_runs"),
    )


def _reverted(mirror: Mirror, forge: Forge, ledger: Ledger, repo: str, base: str, since: float) -> set[str] | None:
    try:
        tip = mirror.fetch(forge, repo, base)
        return reverted_tickets(mirror, ledger, repo, tip, since)
    except (ForgeTemporaryError, GitError, OSError):
        return None


def _count_reverts(mirror: Mirror, forge: Forge, ledger: Ledger, repo: str, base: str, since: float) -> int | None:
    found = _reverted(mirror, forge, ledger, repo, base, since)
    return None if found is None else len(found)


def _doctor(
    raw: Mapping[str, object],
    gate: Mapping[str, Any],
    all_specs: Mapping[str, CliSpec],
    team: Mapping[str, Any],
    forge: Forge,
    mirror: Callable[[str], Mirror],
    ledger: Ledger,
    notifier: Notifier,
    repos: Mapping[str, RepoConfig],
    per_repo: Mapping[str, Resolved],
    deps_cache: Path | None = None,
) -> Doctor:
    settings = _table(gate, "doctor", "gate")
    tier_names = [
        str(n)
        for v in (team.get("analyst_tiers") or {}).values()
        if isinstance(v, list)
        for n in v
    ]
    named = {
        *(
            str(n)
            for key in ("backup_writers", "reviewers", "analysts", "analyst_routers", "triagers")
            for n in team.get(key, [])
        ),
        *tier_names,
        str(team.get("writer", "")),
    }
    used_specs = [all_specs[n] for n in sorted(named) if n in all_specs]
    seeds = Path(str(settings["seeds_dir"])) if "seeds_dir" in settings else None
    default_cli_versions = Path("/opt/ap2/cli-versions.json")
    cli_versions = (
        Path(str(settings["cli_versions"]))
        if "cli_versions" in settings
        else (default_cli_versions if default_cli_versions.exists() else None)
    )

    def login_problem(login: str) -> str:
        if seeds is None:
            return "seeds_dir is not configured"
        try:
            seed = json.loads((seeds / f"{login}.json").read_text(encoding="utf-8"))
            expires = float(seed["expires_at"])
        except FileNotFoundError:
            return "no login has been copied for it yet"
        except PermissionError:
            return "the seed cannot be read by this user (run the doctor as the gate's user)"
        except (OSError, ValueError, KeyError, TypeError):
            return "the copied login is unreadable"
        return "" if expires > time.time() else "the login has expired"

    def login_expires(login: str) -> float | None:
        if seeds is None:
            return None
        try:
            return float(json.loads((seeds / f"{login}.json").read_text(encoding="utf-8"))["expires_at"])
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def login_renews(login: str) -> bool:
        if seeds is None:
            return False
        try:
            return renews_itself(json.loads((seeds / f"{login}.json").read_text(encoding="utf-8"))["login"])
        except (OSError, ValueError, KeyError, TypeError):
            return False

    forge_table = _table(gate, "forge", "gate")
    token = forge_table.get("token_file")
    keep: dict[str, Path] = {"ledger folder": Path(str(gate["ledger"])).parent, "mirrors": Path(str(gate["mirrors"]))}
    if "policies" in gate:
        keep["policies"] = Path(str(gate["policies"]))
    notifier_path = _table(gate, "notifier", "gate").get("path")
    if notifier_path:
        keep["notices"] = Path(str(notifier_path)).parent
    extra = _table(settings, "paths", "gate.doctor")
    keep.update({str(label): Path(str(where)) for label, where in extra.items()})

    def workflows(repo: str, base: str) -> dict[str, str]:
        git = mirror(repo)
        tip = git.fetch(forge, repo, base)
        found = direct_workflows(git.files_under(tip, ".github/workflows"))
        blobs = git.blobs(list(found.values()), max_total_bytes=2_000_000)
        return {Path(p).name: blobs[b].decode("utf-8", "replace") for p, b in found.items()}

    def specs_of() -> list[RepoSpec]:
        out = []
        for name, cfg in repos.items():
            block = _table(_table(raw, "repos", "").get(name, {}), "doctor", f'repos."{name}"')
            res = per_repo[name]
            checks_req = tuple(c for c in res.strs_of("checks.required") if c)
            out.append(RepoSpec(
                name,
                cfg.base_branch,
                int(block.get("reviews", 0)),
                res.bool_of("doctor.gate_merges"),
                res.bool_of("merge.by_owner"),
                block.get("admin_merge") is True,
                checks_req,
            ))
        return out

    return Doctor(
        ledger,
        specs_of,
        notifier,
        programs=tuple(s.write[0] for s in used_specs),
        logins=_by_login(used_specs) if seeds is not None else {},
        which=shutil.which,
        login_problem=login_problem,
        login_expires=login_expires,
        login_renews=login_renews,
        token_file=Path(str(token)) if token else None,
        paths=keep,
        deps_cache=deps_cache,
        cli_versions=cli_versions,
        mounts=read_mounts,
        protection=getattr(forge, "branch_protection", None),
        environment_protected=getattr(forge, "environment_protected", None),
        workflows=workflows,
        clock=_now,
    )


def direct_workflows(entries: Mapping[str, str]) -> dict[str, str]:
    prefix = ".github/workflows/"
    return {
        p: b for p, b in entries.items()
        if p.startswith(prefix) and "/" not in p[len(prefix):] and p.endswith((".yml", ".yaml"))
    }


def _by_login(specs: list[CliSpec]) -> dict[str, str]:
    return {s.name: s.login for s in specs if s.login}


def acceptance_config(raw: Mapping[str, object]) -> dict[str, AcceptSpec]:
    try:
        return {
            name: parse_acceptance(_table(block, "acceptance", f'repos."{name}"'), f'repos."{name}".acceptance')
            for name, block in _table(raw, "repos", "").items()
            if isinstance(block, dict) and "acceptance" in block
        }
    except ValueError as error:
        raise ConfigError(str(error)) from error


def investigate_config(raw: Mapping[str, object]) -> dict[str, InvestigateSpec]:
    try:
        return {
            name: parse_investigate(_table(block, "investigate", f'repos."{name}"'), f'repos."{name}".investigate')
            for name, block in _table(raw, "repos", "").items()
            if isinstance(block, dict) and "investigate" in block
        }
    except ValueError as error:
        raise ConfigError(str(error)) from error


def local_review_config(raw: Mapping[str, object]) -> dict[str, LocalReviewSpec]:
    try:
        return {
            name: parse_local_review(_table(block, "local_review", f'repos."{name}"'), f'repos."{name}".local_review')
            for name, block in _table(raw, "repos", "").items()
            if isinstance(block, dict) and "local_review" in block
        }
    except ValueError as error:
        raise ConfigError(str(error)) from error


def tests_config(raw: Mapping[str, object]) -> tuple[dict[str, tuple[bool, tuple[TestProject, ...]]], set[str]]:
    tests: dict[str, tuple[bool, tuple[TestProject, ...]]] = {}
    no_tests: set[str] = set()
    for name, block in _table(raw, "repos", "").items():
        if isinstance(block, dict) and "tests" in block:
            table = dict(_table(block, "tests", f'repos."{name}"'))
            required = table.pop("required", True)
            try:
                tests[name] = parse_tests(table, f'repos."{name}".tests')
            except ProjectError as error:
                raise ConfigError(str(error)) from error
            python, projects = tests[name]
            if not isinstance(required, bool) or (not required and (python or any(p.tool != "none" for p in projects))):
                raise ConfigError(
                    f'repos."{name}".tests.required: false only with python = false and no projects '
                    'other than verify-only ones (tool = "none")'
                )
            if not required:
                no_tests.add(name)
    return tests, no_tests


def _policy_file(repo: str) -> str:
    return repo.replace("/", "__") + ".toml"


def _policy_decision(
    mirror: Mirror,
    tip: str,
    host_raw: Mapping[str, object],
    repo: str,
    risk: str | None,
    label: str,
    confirmed_dir: Path | None,
) -> PolicyDecision:
    selection = Selection(risk=risk)
    layers = host_layers(host_raw, repo, selection, label)
    confirmed_path = confirmed_dir / _policy_file(repo) if confirmed_dir is not None else None
    confirmed_raw = read_toml(confirmed_path) if confirmed_path is not None and confirmed_path.is_file() else None
    blob = mirror.file_blob(tip, POLICY_PATH)
    proposed: dict[str, object] = {}
    if blob is not None:
        try:
            proposed = tomllib.loads(mirror.blob(blob, max_bytes=POLICY_MAX_BYTES).decode("utf-8"))
        except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
            raise ConfigError(f"{POLICY_PATH}: invalid policy syntax: {error}") from error
        validate_policy(BUILTIN, proposed, "repo policy")
    elif confirmed_raw is None:
        values = BUILTIN.resolve(layers).values
        return PolicyDecision(effective=values, pending=(), paused=False, reasons=(), proposed_digest="")
    if confirmed_raw is not None:
        validate_policy(BUILTIN, confirmed_raw, "repo policy (confirmed)")
    confirmed = None if confirmed_raw is None else policy_values(confirmed_raw, selection, "repo policy (confirmed)")
    return decide(BUILTIN, layers, confirmed, policy_values(proposed, selection, "repo policy"))


def _now() -> float:
    return time.time()


NO_TESTS = (
    "this repository has no tests and none are run: do not add a test framework or test files; make the change"
    " and keep the repository's own CI checks (lint, type checks, script syntax) passing"
)


def _test_hint(python: bool, projects: tuple[TestProject, ...]) -> str:
    parts = [PYTHON_TESTS] if python else []
    root = TestRules().node_root
    parts += [
        f"under {p.dir}/: {p.hint or p.tool}"
        + (f" (Node {p.node}: {root}/{p.node}/bin goes first on PATH)" if p.node else "")
        for p in projects
    ]
    return "; ".join(parts) or NO_TESTS


def code_version() -> str:
    root = Path(__file__).parent
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*.py")):
        digest.update(str(path.relative_to(root)).encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()[:16]
