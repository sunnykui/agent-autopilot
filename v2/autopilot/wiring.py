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
    # Optional second channel: a command of the owner's (argument list, the notice on its standard input).
    notifier_command = { plugin = "autopilot.plugins.notify_command:CommandNotifier",
                         command = ["/usr/local/bin/tell-owner"] }
    # Where the launcher keeps the dependency cache (its launcher.json "deps_cache"."dir", /var/cache/PREFIX-deps);
    # the default is the one for the launcher prefix ap2. The doctor warns when a project keeps a cache and the
    # folder is missing.
    deps_cache = "/var/cache/ap2-deps"
    disk_paths = ["/var/lib/ap2/gate/mirrors", "/var/lib/autopilot/runs"]   # free disk checked before a room starts
    approvals = { signers = "/etc/autopilot/owner_signers" }   # the owner's public keys (ssh allowed_signers)
    report = { hour = 9, pin_days = 3, weekday = 0 }           # daily report after 09:00; patrol on Mondays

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
from autopilot.gate.delivery import Delivery, DeliveryConfig, Target
from autopilot.gate.doctor import Doctor, RepoSpec, read_mounts, renews_itself
from autopilot.gate.dream import Dreamer
from autopilot.gate.e2e import E2eConfig
from autopilot.gate.executor import BUILT_IN_PROTECTED, PatchRules, WriteExecutor
from autopilot.gate.flow import PYTHON_TESTS, Limits, RepoConfig, TicketFlow
from autopilot.gate.investigate import InvestigateSpec
from autopilot.gate.investigate import parse as parse_investigate
from autopilot.gate.jsprojects import ProjectError, TestProject
from autopilot.gate.jsprojects import parse as parse_tests
from autopilot.gate.local_review import LocalReviewSpec
from autopilot.gate.local_review import parse as parse_local_review
from autopilot.gate.mirror import GitError, Identity, Mirror
from autopilot.gate.pagefetch import valid_pattern
from autopilot.gate.pressure import DRAIN_FILE, HostPressure, PressureLimits
from autopilot.gate.report import Digest, Fanout, Reports
from autopilot.gate.retro import LessonSync
from autopilot.gate.review import Reviewer
from autopilot.gate.rooms import QueuedRooms
from autopilot.gate.routines import Routines
from autopilot.gate.routines import parse as parse_routines
from autopilot.gate import tuning
from autopilot.gate.testcheck import LIVE_DEPS_CACHE, RunCache, TestChecker, TestRules
from autopilot.gate.verify import Environment, RoomVerifier
from autopilot.gate.workers import ticket_lock
from autopilot.kernel import locks
from autopilot.kernel.config import ConfigError, Layer, LayerInput, Value
from autopilot.kernel.interfaces import (
    AgentAdapter,
    Forge,
    ForgeTemporaryError,
    IsolationBackend,
    Notice,
    Notifier,
    Role,
)  # fmt: skip
from autopilot.kernel.ledger import Ledger
from autopilot.kernel.options import BUILTIN
from autopilot.kernel.policy import PolicyDecision, decide
from autopilot.kernel.redact import RedactingNotifier
from autopilot.settings import Selection, host_layers, policy_values, read_toml, validate_host, validate_policy

ROOM_TURN_SECONDS = 1800  # how long a worker waits for the test room before waiting as a resource

_AGENT_PLUGIN = "autopilot.plugins.agent_cli"
_OWNER_PLUGIN = "autopilot.plugins.owner_run"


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
    refresh: Callable[..., None] = lambda: None  # re-read what may change between passes (repository policies)
    reviewers: tuple[AgentAdapter, ...] = ()  # the configured reviewers, for the review exam
    delivery: Delivery | None = None  # repositories with a [repos."x".delivery] table
    approvals: Approvals | None = None  # the owner's signed approvals (SPEC §3)
    reports: Reports | None = None  # the daily report and the weekly patrol
    routines: Routines | None = None  # the owner's recurring jobs ([routines.NAME])
    acceptance: Acceptance | None = None  # acceptance after merge ([repos."x".acceptance])
    brake: Brake | None = None  # the quality brake: merging pauses when what was merged turns out bad (SPEC §6.5)
    doctor: Doctor | None = None  # host and repository checks; a blocking finding holds merges (SPEC §6.5)
    lesson_sync: LessonSync | None = None  # shares sanitized lessons across peer hosts via git refs
    dreamer: Dreamer | None = None  # offline memory consolidation when the host is idle
    autonomy: AutonomyShadow | None = None  # what the gate would decide at the owner's stops (shadow only)


def build(path: Path) -> Gate:
    with path.open("rb") as handle:
        raw = tomllib.load(handle)
    validate_host(BUILTIN, raw, str(path))
    gate, team = _table(raw, "gate", ""), _table(raw, "team", "")
    ledger = Ledger(Path(str(gate["ledger"])))
    tuned = tuning.effective(ledger)
    tuning_prefix = (LayerInput(Layer.HOST, "tuning", tuned),) if tuned else ()
    host = BUILTIN.resolve([*tuning_prefix, *host_layers(raw, None, Selection(), str(path))]).values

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
    backups = team.get("backup_writers", [])
    if not isinstance(backups, list):
        raise ConfigError("team.backup_writers: a list of agent names")
    backup_writers = [agent(str(name)) for name in backups]
    named_analysts = team.get("analysts", [])  # analysis before work, strongest first (none: off)
    if not isinstance(named_analysts, list):
        raise ConfigError("team.analysts: a list of agent names")
    analysts = [agent(str(name)) for name in named_analysts]
    raw_routers = team.get("analyst_routers", [])
    if not isinstance(raw_routers, list):
        raise ConfigError("team.analyst_routers: a list of agent names")
    analyst_routers = [agent(str(name)) for name in raw_routers]
    raw_tiers = team.get("analyst_tiers", {})
    if not isinstance(raw_tiers, dict):
        raise ConfigError("team.analyst_tiers: a table of tier -> list of agent names")
    analyst_tiers: dict[str, list[AgentAdapter]] = {}
    for tier_name, tier_list in raw_tiers.items():
        if tier_name not in ("simple", "medium", "complex") or not isinstance(tier_list, list):
            raise ConfigError(f"team.analyst_tiers.{tier_name}: expected list under simple|medium|complex")
        analyst_tiers[str(tier_name)] = [agent(str(name)) for name in tier_list]
    named_triagers = team.get("triagers", [])  # independent models for stuck triage and dispute adjudication
    if not isinstance(named_triagers, list):
        raise ConfigError("team.triagers: a list of agent names")
    triagers = [agent(str(name)) for name in named_triagers]

    mirrors_dir = Path(str(gate["mirrors"]))
    mirror_cache: dict[str, Mirror] = {}

    def mirror(repo: str) -> Mirror:
        if repo not in mirror_cache:
            target = mirrors_dir / repo.replace("/", "__")
            mirror_cache[repo] = Mirror(target) if (target / "HEAD").exists() else Mirror.init(target)
        return mirror_cache[repo]

    forge: Forge = _plugin(gate, "forge", mirrors=lambda repo: mirror(repo).git_dir)
    # Ticket workers run side by side: they take the exclusive test room in turn (SPEC §4.1).
    rooms: IsolationBackend = QueuedRooms(
        _plugin(gate, "isolation"), lambda role: ledger.lock_path(f"room-{role.value}"), {Role.EXEC}, ROOM_TURN_SECONDS
    )
    channels = [_plugin(gate, "notifier")]
    if "notifier_command" in gate:
        channels.append(_plugin(gate, "notifier_command"))
    # Whatever reaches a person or a chat tool has credentials masked first (kernel/redact.py).
    channel: Notifier = RedactingNotifier(Fanout(tuple(channels)))
    notifier: Notifier = Digest(ledger, channel)  # urgent notices at once, the rest in the daily report
    author = _table(gate, "author", "gate")
    identity = Identity(str(author.get("name", "autopilot")), str(author.get("email", "autopilot@example.invalid")))

    repos: dict[str, RepoConfig] = {}
    per_repo: dict[str, Mapping[str, Value]] = {}
    base_layers = {
        name: [*tuning_prefix, *host_layers(raw, name, Selection(), str(path))]
        for name in _table(raw, "repos", "")
    }

    def number(values: Mapping[str, Value], key: str) -> int:
        value = values[key]
        assert isinstance(value, int)
        return value

    def limits_of(values: Mapping[str, Value]) -> Limits:
        return Limits(
            slots=number(host, "slots.max"),
            ramp=bool(host["slots.ramp"]),
            max_published_open=number(values, "repo.max_published_open"),
            review_families=number(values, "review.families"),
            review_families_high_risk=number(values, "review.families_high_risk"),
            review_parallel=bool(host["review.parallel"]),
            allow_same_family_on_quota=bool(host["review.allow_same_family_on_quota"]),
            max_rounds=number(values, "review.max_rounds"),
            max_writer_runs=number(values, "work.max_writer_runs"),
            max_resumes=number(host, "work.max_resumes"),
            rounds_on_resume=number(values, "review.rounds_on_resume"),
            max_base_syncs=number(values, "review.max_refreshes"),
            work_timeout=number(values, "work.timeout_seconds"),
            ci_pending_notice_seconds=number(host, "ci.pending_notice_seconds"),
            base_red_wait_seconds=number(host, "ci.base_red_wait_seconds"),
            bench_after_faults=number(host, "review.bench_after_faults"),
            ticket_cost_stop_usd=float(host["work.ticket_cost_stop_usd"]),  # type: ignore[arg-type]
        )

    def configure(
        name: str, values: Mapping[str, Value], *, paused: str = "", hold: str = "",
        high_risk: Mapping[str, Value] | None = None,
    ) -> None:  # fmt: skip
        """Make ``values`` (host layers, plus the repository's policy where it applies) this repo's config."""
        extra = values["paths.protected_extra"]
        per_repo[name] = values
        repos[name] = RepoConfig(
            repo=name,
            assignee=str(values["intake.assignee"]),
            base_branch=str(values["repo.base_branch"]),
            require_label=str(values["intake.label"]) if values["intake.require_label"] else "",
            protected=BUILT_IN_PROTECTED + (tuple(extra) if isinstance(extra, tuple) else ()),
            high_risk_dirs=_strings(values["paths.high_risk_dirs"]),
            hold_labels=_strings(values["intake.hold_labels"]),
            prerequisite_patterns=(
                _strings(values["intake.prerequisite_patterns"])
                + _strings(values["intake.prerequisite_patterns_extra"])
                if values["intake.prerequisites"] else ()
            ),
            prerequisite_notify_after=number(values, "intake.prerequisite_notify_after"),
            read_hosts=_strings(values["intake.read_hosts"]),
            read_repos=_strings(values["intake.read_repos"]),
            test_hint=_test_hint(*tests.get(name, (True, ()))),
            snapshot_bytes=number(values, "snapshot.max_bytes"),
            owner_merges=bool(values["merge.by_owner"]),
            owner_comments=bool(values["notify.issue_comments"]),
            trigger_comments=_strings(values["checks.trigger_comments"]),
            trigger_immediately=bool(values["checks.trigger_immediately"]),
            pr_only_checks=_strings(values["checks.pr_only"]),
            context_rules=_strings(values["context.rules"]),
            context_rubrics=_strings(values["context.rubrics"]),
            decide_ambiguities=bool(values["autonomy.decide_ambiguities"]),
            release_outside_repo=bool(values["autonomy.release_outside_repo"]),
            rules_auto=str(values["autonomy.rules_auto"]),
            owner_waits=str(values["autonomy.owner_waits"]),
            shadow_daily_limit=number(values, "autonomy.shadow_daily_limit"),
            auto_apply_checklist=bool(values["retro.auto_apply_checklist"]),
            writer_lessons=number(values, "retro.writer_lessons"),
            limits=limits_of(values),
            limits_high_risk=limits_of(high_risk) if high_risk is not None else None,
            paused=paused,
            hold=hold,
            delivers=name in delivery_raw or (name in accept_raw and not accept_raw[name].handoff),
            handoff=name in accept_raw and accept_raw[name].handoff,
            e2e_rules=_e2e_of(accept_raw.get(name)),
            migration_dirs=_strings(tuple(delivery_raw.get(name, {}).get("migration_dirs", ())))
            + migrations_raw.get(name, ()),
        )
        if not repos[name].assignee:
            raise ConfigError(f"repos.{name}: intake.assignee is not set")
        for pattern in repos[name].prerequisite_patterns:
            try:
                re.compile(pattern)
            except re.error as error:
                raise ConfigError(f"repos.{name}: intake.prerequisite_patterns: {pattern!r}: {error}") from error
        for host in repos[name].read_hosts:
            if not valid_pattern(host):
                raise ConfigError(f"repos.{name}: intake.read_hosts: {host!r} is not a host name (or *.name)")

    try:
        accept_raw = acceptance_config(raw)
        investigate_raw = investigate_config(raw)
        local_reviews = local_review_config(raw)
        routine_specs = parse_routines(_table(raw, "routines", ""))
    except ValueError as error:
        raise ConfigError(str(error)) from error
    delivery_raw = {
        name: _table(block, "delivery", f'repos."{name}"')
        for name, block in _table(raw, "repos", "").items()
        if "delivery" in block
    }
    # A repository delivered by its own pipeline still names its migration directories (the owner merges those).
    migrations_raw: dict[str, tuple[str, ...]] = {}
    for name, block in _table(raw, "repos", "").items():
        dirs = block.get("migration_dirs", [])
        if not isinstance(dirs, list) or not all(isinstance(d, str) and d.strip("/") for d in dirs):
            raise ConfigError(f'repos."{name}".migration_dirs: a list of directories')
        migrations_raw[name] = tuple(dirs)
    tests, no_tests = tests_config(raw)
    host_id = str(gate.get("host_id", ""))
    if host_id and not HOST_ID.match(host_id):
        raise ConfigError(f"gate.host_id: {host_id!r} is not a host name (lower case, digits, . _ -; 40 at most)")
    for name, spec in accept_raw.items():
        if spec.handoff and not host_id:
            raise ConfigError(f'repos."{name}".acceptance: handoff = true needs gate.host_id (the hosts share claims)')
    deps_cache = str(gate.get("deps_cache", LIVE_DEPS_CACHE))
    if not deps_cache.startswith("/"):
        raise ConfigError("gate.deps_cache: an absolute path (the folder the launcher keeps the dependency cache in)")

    # Until its policy has been read once, a repository is held: nothing moves on guessed values.
    for name, layers in base_layers.items():
        configure(name, BUILTIN.resolve(layers).values, hold="its policy has not been read yet")

    def executor(repo: str) -> WriteExecutor:
        values = per_repo[repo]
        rules = PatchRules(
            protected=repos[repo].protected,
            max_patch_bytes=number(values, "patch.max_bytes"),
            max_files=number(values, "patch.max_files"),
            max_file_bytes=number(values, "patch.max_file_bytes"),
        )
        return WriteExecutor(mirror(repo), ledger, rules, identity, clock=_now)

    # One cache of base-side test results for every checker built here (a checker is built per use).
    test_results = RunCache()

    def checker(repo: str) -> TestChecker:
        python, projects = tests.get(repo, (True, ()))
        live = accept_raw.get(repo)
        rules = TestRules(timeout_seconds=number(per_repo[repo], "exec.timeout_seconds"), python=python,
                          projects=projects, required=repo not in no_tests, deps_cache=deps_cache,
                          live_specs=live.e2e_specs if live else ())  # fmt: skip
        size = number(per_repo[repo], "snapshot.max_bytes")
        return TestChecker(mirror(repo), ledger, rooms, rules, snapshot_bytes=size, results=test_results)

    def reviewer(repo: str) -> Reviewer:
        return Reviewer(
            mirror(repo), ledger, rooms, timeout_seconds=number(per_repo[repo], "review.timeout_seconds"),
            # The review diff carries more context than the patch; any accepted patch must fit.
            max_diff_bytes=2 * number(per_repo[repo], "patch.max_bytes"),
            snapshot_bytes=number(per_repo[repo], "snapshot.max_bytes"),
            rubrics=_strings(per_repo[repo]["context.rubrics"]),
        )  # fmt: skip

    limits = Limits(
        slots=number(host, "slots.max"),
        ramp=bool(host["slots.ramp"]),
        max_published_open=number(host, "repo.max_published_open"),
        review_families=number(host, "review.families"),
        review_families_high_risk=number(host, "review.families_high_risk"),
        allow_same_family_on_quota=bool(host["review.allow_same_family_on_quota"]),
        max_rounds=number(host, "review.max_rounds"),
        rounds_on_resume=number(host, "review.rounds_on_resume"),
        work_timeout=number(host, "work.timeout_seconds"),
        ci_pending_notice_seconds=number(host, "ci.pending_notice_seconds"),
        base_red_wait_seconds=number(host, "ci.base_red_wait_seconds"),
        bench_after_faults=number(host, "review.bench_after_faults"),
        ticket_cost_stop_usd=float(host["work.ticket_cost_stop_usd"]),  # type: ignore[arg-type]
    )
    disks = gate.get("disk_paths", [str(mirrors_dir)])
    if not isinstance(disks, list) or not all(isinstance(d, str) and d for d in disks):
        raise ConfigError("gate.disk_paths: a list of directories")
    pressure = HostPressure(
        PressureLimits(
            max_load_per_cpu=float(host["host.max_load_per_cpu"]),  # type: ignore[arg-type]
            max_steal_percent=float(host["host.max_cpu_steal_percent"]),  # type: ignore[arg-type]
            min_free_gb=float(host["host.min_free_disk_gb"]),  # type: ignore[arg-type]
        ),
        disk_paths=tuple(Path(d) for d in disks),
        drain=Path(str(gate["ledger"])).parent / DRAIN_FILE,
    )
    broker = Broker(
        forge, ledger,
        max_reconcile_tries=number(host, "reconcile.max_tries"),
        settle_seconds=number(host, "reconcile.settle_seconds"),
    )  # fmt: skip
    owner_command = gate.get("owner_run", ["sudo", "-n", "/usr/local/libexec/autopilot-owner-run"])
    if not isinstance(owner_command, list) or not owner_command or not all(isinstance(a, str) for a in owner_command):
        raise ConfigError("gate.owner_run: the helper's command line, as a list")
    owner = importlib.import_module(_OWNER_PLUGIN).OwnerRunner(tuple(owner_command))
    flow = TicketFlow(
        ledger=ledger, forge=forge, broker=broker, rooms=rooms, mirrors=mirror, executors=executor,
        checkers=checker, reviewers=reviewer, writer=writer, backup_writers=backup_writers, review_agents=reviewers,
        repos=repos,
        notifier=notifier, clock=_now, limits=limits,
        retro_agent=reviewers[0] if reviewers else None, retro_seconds=60 * number(host, "retro.max_minutes"),
        code_version=code_version(), analysts=analysts,
        analyst_routers=analyst_routers, analyst_tiers=analyst_tiers, triagers=triagers,
        ticket_files=Path(f"{ledger.path}.ticket-files"),
        pressure=pressure.busy, light_pressure=pressure.light, pressure_wait_seconds=number(host, "host.wait_seconds"),
        analyst=lambda repo: Analyst(mirror(repo), ledger, rooms, timeout_seconds=number(per_repo[repo],
                                     "analysis.timeout_seconds"), snapshot_bytes=number(per_repo[repo],
                                     "snapshot.max_bytes"),
                                     investigate=investigate_raw.get(repo), owner=owner,
                                     rules=_strings(per_repo[repo]["context.rules"]),
                                     rubrics=_strings(per_repo[repo]["context.rubrics"])),
        claims=ClaimBook(forge, host_id, _now) if host_id else None,
        owner=owner, local_reviews=local_reviews,
    )  # fmt: skip
    confirmed_dir = Path(str(gate["policies"])) if "policies" in gate else None
    delivery = None
    if delivery_raw:
        delivery = Delivery(
            ledger=ledger,
            forge=forge,
            broker=broker,
            mirrors=mirror,
            verifiers=lambda repo: RoomVerifier(
                mirror(repo), rooms, snapshot_bytes=number(per_repo[repo], "snapshot.max_bytes")
            ),
            repos={
                name: _delivery_config(name, repos[name].base_branch, spec, mirror)
                for name, spec in delivery_raw.items()
            },
            notifier=notifier,
            identity=identity,
            clock=_now,
            slots=number(host, "slots.max"),
            held=lambda repo: repos[repo].hold if repo in repos else "unknown repository",
        )

    extra_checks = {
        name: tuple(str(c) for c in per_repo[name]["checks.required"] if str(c))  # type: ignore[union-attr]
        for name in repos
    }
    if hasattr(forge, "extra_required_checks"):
        forge.extra_required_checks = extra_checks
    pr_only_checks = {
        name: tuple(str(c) for c in per_repo[name]["checks.pr_only"] if str(c))  # type: ignore[union-attr]
        for name in repos
    }
    if hasattr(forge, "pr_only_checks"):
        forge.pr_only_checks = pr_only_checks
    immediate_pr_checks = {name: bool(per_repo[name]["checks.trigger_immediately"]) for name in repos}
    if hasattr(forge, "immediate_pr_checks"):
        forge.immediate_pr_checks = immediate_pr_checks
    runs_here = {name: spec for name, spec in accept_raw.items() if not spec.handoff}  # the rest: another host's
    both_close = sorted(set(runs_here) & set(delivery_raw))
    if both_close:
        raise ConfigError(
            f"{', '.join(both_close)}: cannot configure both [delivery] and local [acceptance] on the same repository"
        )
    brake = Brake(
        ledger,
        rules=lambda repo: _brake_rules(per_repo[repo]),
        reverts=lambda repo, since: _count_reverts(mirror(repo), forge, ledger, repo, repos[repo].base_branch, since),
        notifier=notifier, repos=lambda: list(repos), clock=_now,
    )  # fmt: skip
    keeps_deps = any(p.cache_inputs for projects in tests.values() for p in projects[1])
    doctor = _doctor(raw, gate, agents_raw, team, forge, mirror, ledger, notifier, repos, per_repo,
                     Path(deps_cache) if keeps_deps else None)
    delivery_hold = delivery.merge_hold if delivery is not None else (lambda repo: "")

    def merge_stop(repo: str) -> str:
        """Why merging in ``repo`` waits: the quality brake, or a blocking finding of the doctor."""
        return brake.stopped(repo) or doctor.blocked(repo)

    broker.merge_stop = merge_stop  # read again right before each merge is sent
    flow.merge_hold = lambda repo: delivery_hold(repo) or merge_stop(repo)

    def refresh(only: str = "") -> None:
        """Read each repository's policy from the tip of its base branch (SPEC §4.3): tightening applies at
        once, loosening waits for the owner's confirmed copy, an unconfirmed policy pauses intake, and a
        policy that cannot be read holds the repository (nothing moves) until it can. One repository's
        trouble never stops the others. ``only``: refresh just one ticket worker's repository."""
        targets = [only] if only and only in base_layers else list(base_layers)
        for name in targets:
            try:
                refresh_one(name)
            except Exception as error:  # noqa: BLE001 - hold this repository, carry on with the rest
                why = f"its policy cannot be used: {type(error).__name__}: {error}"[:300]
                configure(name, per_repo[name], hold=why)
                with contextlib.suppress(Exception):
                    notifier.notify(Notice(f"{name}:policy:hold:{type(error).__name__}", f"{name}: on hold", why, True))

    def refresh_one(name: str) -> None:
        try:
            tip = mirror(name).fetch(forge, name, repos[name].base_branch)
        except ForgeTemporaryError:
            return  # keep the last known configuration (held if there is none yet)
        decisions = {
            risk: _policy_decision(
                mirror(name), tip, raw, name, risk, str(path), confirmed_dir, tuning_values=tuning.effective(ledger)
            )
            for risk in (None, "high")
        }
        normal, risky = decisions[None], decisions["high"]
        configure(name, normal.effective, high_risk=risky.effective,
                  paused="; ".join(normal.reasons) if normal.paused else "")  # fmt: skip
        if normal.needs_owner:
            where = confirmed_dir / _policy_file(name) if confirmed_dir else "(no [gate] policies directory)"
            body = (
                f"{'; '.join(normal.reasons) or 'looser values wait: ' + ', '.join(normal.pending)}. "
                f"To confirm, save {POLICY_PATH} as it is on {repos[name].base_branch} (version "
                f"{normal.proposed_digest[:12]}) to {where}."
            )
            notifier.notify(Notice(f"{name}:policy:{normal.proposed_digest}", f"{name}: policy needs the owner",
                                   body, normal.paused))  # fmt: skip

    approval = _table(gate, "approvals", "gate")
    signers = Path(str(approval["signers"])) if "signers" in approval else None
    report = _table(gate, "report", "gate")
    def live_host_option(key: str) -> Value:
        cur_tuned = tuning.effective(ledger)
        prefix = (LayerInput(Layer.HOST, "tuning", cur_tuned),) if cur_tuned else ()
        return BUILTIN.resolve([*prefix, *host_layers(raw, None, Selection(), str(path))]).values[key]

    reports = Reports(
        ledger, flow, channel, clock=_now, delivery=delivery,
        pin_days=int(report.get("pin_days", 3)), hour=int(report.get("hour", 9)),
        weekday=int(report.get("weekday", 0)),
        live_option=live_host_option,
    )  # fmt: skip
    lesson_sync = LessonSync(ledger, forge, host_id, lambda: sorted(repos), _now) if host_id else None
    return Gate(
        flow, ledger, rooms, refresh, tuple(reviewers), delivery, Approvals(ledger, signers), reports,
        routines=Routines(ledger, owner, routine_specs, notifier, _now) if routine_specs else None,
        acceptance=Acceptance(ledger, owner, runs_here, notifier, _now, forge, number(host, "slots.max"),
                              **({"landed": delivery.landed} if delivery is not None else {}),
                              broker=broker)  # fmt: skip
        if runs_here
        else None,
        brake=brake, doctor=doctor,
        lesson_sync=lesson_sync,
        dreamer=Dreamer(
            ledger=ledger,
            mirrors=mirror,
            rooms=rooms,
            agents=tuple({a.name: a for a in (*analysts, *reviewers)}.values()),
            repos=lambda: sorted(repos),
            base_branch=lambda r: repos[r].base_branch,
            snapshot_bytes=lambda r: number(per_repo[r], "snapshot.max_bytes"),
            busy=lambda: referee_busy(pressure.busy, ledger),
            host_id=host_id or "local",
            min_new_lessons=number(host, "retro.dream_min_lessons"),
            timeout_seconds=60 * number(host, "retro.dream_max_minutes"),
            clock=_now,
            sync_peer=(lambda: lesson_sync.run_once(force=True)) if lesson_sync is not None else None,
        ),
        autonomy=AutonomyShadow(flow, ledger, _now, busy=lambda: referee_busy(pressure.busy, ledger)),
    )  # fmt: skip


def _e2e_of(spec: AcceptSpec | None) -> E2eConfig:
    """The end-to-end requirement a repository's acceptance table carries (off without it)."""
    if spec is None:
        return E2eConfig()
    return E2eConfig(spec.e2e_specs, spec.e2e_examples, spec.e2e_note, spec.e2e_strip_prefix)


def _brake_rules(values: Mapping[str, Value]) -> Rules:
    def number(key: str) -> int:
        value = values[key]
        assert isinstance(value, int)
        return value

    return Rules(
        window_days=number("brake.window_days"), max_reverts=number("brake.max_reverts"),
        max_acceptance_failures=number("brake.max_acceptance_failures"),
        max_no_result_percent=number("brake.max_no_result_percent"), min_runs=number("brake.min_runs"),
    )  # fmt: skip


def _count_reverts(mirror: Mirror, forge: Forge, ledger: Ledger, repo: str, base: str, since: float) -> int | None:
    """Merges of the gate reverted on the base branch since ``since``; ``None`` when the history cannot be read."""
    try:
        tip = mirror.fetch(forge, repo, base)
        return len(reverted_tickets(mirror, ledger, repo, tip, since))
    except (ForgeTemporaryError, GitError, OSError):
        return None


def _doctor(
    raw: Mapping[str, object], gate: Mapping[str, Any], agents_raw: Mapping[str, Any], team: Mapping[str, Any],
    forge: Forge, mirror: Callable[[str], Mirror], ledger: Ledger, notifier: Notifier,
    repos: Mapping[str, RepoConfig], per_repo: Mapping[str, Mapping[str, Value]], deps_cache: Path | None = None,
) -> Doctor:  # fmt: skip
    """The doctor, from ``[gate.doctor]`` (``seeds_dir``: where the logins are kept; ``paths``: more folders the
    gate and its rooms keep files in, each a name = "path") and ``[repos."x".doctor] reviews = N``."""
    settings = _table(gate, "doctor", "gate")
    cli = importlib.import_module(_AGENT_PLUGIN)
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
    }
    named.add(str(team.get("writer", "")))
    specs = [cli.spec_from_mapping(n, agents_raw[n]) for n in sorted(named) if n in agents_raw]
    seeds = Path(str(settings["seeds_dir"])) if "seeds_dir" in settings else None
    default_cli_versions = Path("/opt/ap2/cli-versions.json")
    cli_versions = (
        Path(str(settings["cli_versions"]))
        if "cli_versions" in settings
        else (default_cli_versions if default_cli_versions.exists() else None)
    )

    def login_problem(login: str) -> str:
        assert seeds is not None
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
        """When the copied login runs out, from its seed (no agent is run); None when that cannot be read."""
        assert seeds is not None
        try:
            return float(json.loads((seeds / f"{login}.json").read_text(encoding="utf-8"))["expires_at"])
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def login_renews(login: str) -> bool:
        """Whether the copied login is renewed by the sync (``renews_itself``); False when it cannot be read."""
        assert seeds is not None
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
            checks_req = tuple(
                str(c) for c in per_repo[name]["checks.required"] if str(c)  # type: ignore[union-attr]
            )
            out.append(RepoSpec(
                name, cfg.base_branch, int(block.get("reviews", 0)),
                bool(per_repo[name]["doctor.gate_merges"]),
                bool(per_repo[name]["merge.by_owner"]),
                block.get("admin_merge") is True,
                checks_req,
            ))
        return out

    return Doctor(
        ledger, specs_of, notifier,
        programs=tuple(s.write[0] for s in specs),
        logins=_by_login(specs) if seeds is not None else {},
        which=shutil.which, login_problem=login_problem, login_expires=login_expires,
        login_renews=login_renews,
        token_file=Path(str(token)) if token else None, paths=keep, deps_cache=deps_cache,
        cli_versions=cli_versions, mounts=read_mounts,
        protection=getattr(forge, "branch_protection", None),
        environment_protected=getattr(forge, "environment_protected", None),
        workflows=workflows, clock=_now,
    )  # fmt: skip


def direct_workflows(entries: Mapping[str, str]) -> dict[str, str]:
    """Only the files GitHub runs: ``.yml``/``.yaml`` directly in ``.github/workflows`` (a deeper folder is not
    read, and a same-named file there must not take the place of a real one)."""
    prefix = ".github/workflows/"
    return {p: b for p, b in entries.items()
            if p.startswith(prefix) and "/" not in p[len(prefix):] and p.endswith((".yml", ".yaml"))}  # fmt: skip


def _by_login(specs: list[Any]) -> dict[str, str]:
    return {s.name: s.login for s in specs if s.login}


POLICY_PATH = ".autopilot/policy.toml"
POLICY_MAX_BYTES = 64_000


def acceptance_config(raw: Mapping[str, object]) -> dict[str, AcceptSpec]:
    """Each repository's ``acceptance`` table, validated (also what ``config check`` runs)."""
    try:
        return {
            name: parse_acceptance(_table(block, "acceptance", f'repos."{name}"'), f'repos."{name}".acceptance')
            for name, block in _table(raw, "repos", "").items()
            if "acceptance" in block
        }
    except ValueError as error:
        raise ConfigError(str(error)) from error


def investigate_config(raw: Mapping[str, object]) -> dict[str, InvestigateSpec]:
    """Each repository's ``investigate`` table, validated (also what ``config check`` runs)."""
    try:
        return {
            name: parse_investigate(_table(block, "investigate", f'repos."{name}"'), f'repos."{name}".investigate')
            for name, block in _table(raw, "repos", "").items()
            if "investigate" in block
        }
    except ValueError as error:
        raise ConfigError(str(error)) from error


def local_review_config(raw: Mapping[str, object]) -> dict[str, LocalReviewSpec]:
    """Each repository's ``local_review`` table, validated (also what ``config check`` runs)."""
    try:
        return {
            name: parse_local_review(_table(block, "local_review", f'repos."{name}"'),
                                     f'repos."{name}".local_review')  # fmt: skip
            for name, block in _table(raw, "repos", "").items()
            if "local_review" in block
        }
    except ValueError as error:
        raise ConfigError(str(error)) from error


def tests_config(raw: Mapping[str, object]) -> tuple[dict[str, tuple[bool, tuple[TestProject, ...]]], set[str]]:
    """Each repository's ``tests`` table: (python, projects) per repository, and those without tests
    (``tests.required = false``). Also what ``config check`` validates, so a bad table never waits for a restart."""
    tests: dict[str, tuple[bool, tuple[TestProject, ...]]] = {}
    no_tests: set[str] = set()
    for name, block in _table(raw, "repos", "").items():
        if "tests" in block:
            table = dict(_table(block, "tests", f'repos."{name}"'))
            required = table.pop("required", True)
            try:
                tests[name] = parse_tests(table, f'repos."{name}".tests')
            except ProjectError as error:
                raise ConfigError(str(error)) from error
            python, projects = tests[name]
            if not isinstance(required, bool) or (not required and (python or any(p.tool != "none" for p in projects))):
                raise ConfigError(f'repos."{name}".tests.required: false only with python = false and no projects '
                                  'other than verify-only ones (tool = "none")')
            if not required:
                no_tests.add(name)
    return tests, no_tests


def _policy_file(repo: str) -> str:
    return repo.replace("/", "__") + ".toml"


def _policy_decision(
    mirror: Mirror, tip: str, host_raw: Mapping[str, object], repo: str, risk: str | None, label: str,
    confirmed_dir: Path | None, *, tuning_values: Mapping[str, Value] | None = None,
) -> PolicyDecision:  # fmt: skip
    """What the repository runs with, for one risk class.

    No policy file and no confirmed copy: the host values. A missing file with a confirmed copy is an
    empty proposal, so whatever the confirmed copy tightened stays until the owner confirms otherwise.
    """
    if _has_priority_overrides(host_raw, repo):
        raise ConfigError("priority overrides are not supported yet; remove them or wait for that version")
    selection = Selection(risk=risk)
    prefix = (LayerInput(Layer.HOST, "tuning", tuning_values),) if tuning_values else ()
    layers = [*prefix, *host_layers(host_raw, repo, selection, label)]
    confirmed_path = confirmed_dir / _policy_file(repo) if confirmed_dir is not None else None
    confirmed_raw = read_toml(confirmed_path) if confirmed_path is not None and confirmed_path.is_file() else None
    blob = mirror.file_blob(tip, POLICY_PATH)
    proposed: dict[str, object] = {}
    if blob is not None:
        proposed = tomllib.loads(mirror.blob(blob, max_bytes=POLICY_MAX_BYTES).decode("utf-8"))
        validate_policy(BUILTIN, proposed, "repo policy")
    elif confirmed_raw is None:
        values = BUILTIN.resolve(layers).values
        return PolicyDecision(effective=values, pending=(), paused=False, reasons=(), proposed_digest="")
    for raw in (proposed, confirmed_raw or {}):
        overrides = raw.get("overrides")
        if isinstance(overrides, dict) and overrides.get("priority"):
            raise ConfigError("priority overrides are not supported yet")
    confirmed = None if confirmed_raw is None else policy_values(confirmed_raw, selection, "repo policy (confirmed)")
    return decide(BUILTIN, layers, confirmed, policy_values(proposed, selection, "repo policy"))


def _delivery_config(
    repo: str, base_branch: str, spec: Mapping[str, Any], mirror: Callable[[str], Mirror]
) -> DeliveryConfig:
    """``[repos."x".delivery]``: builder and driver plugins, and the targets in promotion order."""
    where = f'repos."{repo}".delivery'
    known = {
        "builder",
        "driver",
        "targets",
        "migration_dirs",
        "inconclusive_retry_seconds",
        "inconclusive_limit_seconds",
        "max_rollbacks_per_day",
    }
    if set(spec) - known:
        raise ConfigError(f"{where}: unknown keys {sorted(set(spec) - known)}")
    builder = _plugin(spec, "builder", mirrors=lambda name: mirror(name).git_dir)
    driver = _plugin(spec, "driver")
    targets: list[Target] = []
    for item in spec.get("targets", []):
        if not isinstance(item, dict) or item.get("kind") not in ("dev", "prod"):
            raise ConfigError(f"{where}.targets: each needs a name, kind = dev|prod and url")
        if item["kind"] == "prod" and not item.get("version_header"):
            raise ConfigError(f"{where}.targets.{item.get('name')}: production needs version_header (SPEC §6.1)")
        env = Environment(
            name=str(item["name"]),
            kind=str(item["kind"]),
            url=str(item["url"]),
            path_prefixes=tuple(str(p) for p in item.get("path_prefixes", ["/"])),
            version_header=str(item.get("version_header", "")),
            timeout_seconds=int(item.get("timeout_seconds", 300)),
        )
        if any(t.name == env.name for t in targets):
            raise ConfigError(f"{where}.targets: duplicate target name {env.name!r}")
        targets.append(Target(env.name, env, converge_seconds=int(item.get("converge_seconds", 300))))
    if not targets or targets[0].environment.kind != "dev":
        raise ConfigError(f"{where}.targets: the first target must be a dev environment")
    return DeliveryConfig(
        repo=repo,
        base_branch=base_branch,
        targets=tuple(targets),
        builder=builder,
        driver=driver,
        migration_dirs=tuple(str(d) for d in spec.get("migration_dirs", [])),
        inconclusive_retry_seconds=int(spec.get("inconclusive_retry_seconds", 300)),
        inconclusive_limit_seconds=int(spec.get("inconclusive_limit_seconds", 1800)),
        max_rollbacks_per_day=int(spec.get("max_rollbacks_per_day", 2)),
    )


def _now() -> float:
    import time

    return time.time()


def _strings(value: object) -> tuple[str, ...]:
    return tuple(str(v) for v in value) if isinstance(value, tuple) else ()


def _has_priority_overrides(host_raw: Mapping[str, object], repo: str) -> bool:
    blocks: list[object] = [host_raw]
    repos = host_raw.get("repos")
    if isinstance(repos, dict):
        blocks.append(repos.get(repo, {}))
    for block in blocks:
        overrides = block.get("overrides") if isinstance(block, dict) else None
        if isinstance(overrides, dict) and overrides.get("priority"):
            return True
    return False


NO_TESTS = (
    "this repository has no tests and none are run: do not add a test framework or test files; make the change"
    " and keep the repository's own CI checks (lint, type checks, script syntax) passing"
)


def _test_hint(python: bool, projects: tuple[TestProject, ...]) -> str:
    """How tests are written in a repository, for the writer's instructions."""
    parts = [PYTHON_TESTS] if python else []
    root = TestRules().node_root
    parts += [
        f"under {p.dir}/: {p.hint or p.tool}"
        + (f" (Node {p.node}: {root}/{p.node}/bin goes first on PATH)" if p.node else "")
        for p in projects
    ]
    return "; ".join(parts) or NO_TESTS


def code_version() -> str:
    """A digest of the gate's own code as installed (every module of the package)."""
    root = Path(__file__).parent
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*.py")):
        digest.update(str(path.relative_to(root)).encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()[:16]
