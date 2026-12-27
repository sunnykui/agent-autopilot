"""Reading configuration files (the edge the kernel leaves to others, SPEC §4.4)."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from autopilot.kernel.config import ConfigError, Layer, LayerInput, Schema
from autopilot.kernel.options import RISK_CLASSES
from autopilot.kernel.policy import PolicyDecision, decide

SELECTORS = ("risk",)
REPO_SLUG = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
WIRING_SECTIONS = ("gate", "team", "agents", "routines")
HOST_SECTIONS = ("options", "overrides", "repos", *WIRING_SECTIONS)


@dataclass(frozen=True)
class Selection:
    """The ticket risk class a configuration is resolved for (``None`` resolves as ``"normal"``)."""

    risk: str | None = None

    def __post_init__(self) -> None:
        if self.risk is not None and self.risk not in RISK_CLASSES:
            raise ConfigError(f"unknown risk class {self.risk!r}; expected one of {list(RISK_CLASSES)}")

    @property
    def effective_risk(self) -> str:
        return self.risk or "normal"


def read_toml(path: Path) -> dict[str, object]:
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except FileNotFoundError as error:
        raise ConfigError(f"{path}: configuration file not found") from error
    except OSError as error:
        raise ConfigError(f"{path}: cannot read configuration file: {error}") from error
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"{path}: invalid TOML syntax: {error}") from error


def _flatten(table: object, where: str, prefix: str = "") -> dict[str, object]:
    if not isinstance(table, dict):
        raise ConfigError(f"{where}: expected a table")
    flat: dict[str, object] = {}
    for key, value in table.items():
        dotted = f"{prefix}{key}"
        if isinstance(value, dict):
            flat.update(_flatten(value, where, dotted + "."))
        else:
            flat[dotted] = value
    return flat


def _only(table: Mapping[str, object], allowed: tuple[str, ...], where: str) -> None:
    unknown = sorted(set(table) - set(allowed))
    if unknown:
        raise ConfigError(f"{where}: unknown entries: {', '.join(unknown)}")


def _sections(block: object, where: str, selection: Selection) -> list[tuple[str, dict[str, object]]]:
    """(label suffix, values) for the general options and each selected override, in precedence order."""
    if not isinstance(block, dict):
        raise ConfigError(f"{where}: expected a table")
    _only(block, ("options", "overrides"), where)
    out = [("", _flatten(block.get("options", {}), f"{where} [options]"))]
    overrides = block.get("overrides", {})
    if not isinstance(overrides, dict):
        raise ConfigError(f"{where} [overrides]: expected a table")
    _only(overrides, SELECTORS, f"{where} [overrides]")
    for selector in SELECTORS:
        classes = overrides.get(selector, {})
        if not isinstance(classes, dict):
            raise ConfigError(f"{where} [overrides.{selector}]: expected a table")
        for name, values in classes.items():
            if name not in RISK_CLASSES:
                raise ConfigError(
                    f"{where} [overrides.{selector}.{name}]: unknown risk class {name!r}; expected {list(RISK_CLASSES)}"
                )
            flat = _flatten(values, f"{where} [overrides.{selector}.{name}]")  # validated even when not selected
            if selection.effective_risk == name:
                out.append((f" {selector}={name}", flat))
    return out


REPO_WIRING = ("tests", "migration_dirs", "acceptance", "investigate", "local_review", "doctor")


def _options_of(block: object) -> object:
    """A repository block without its wiring tables (they are not options)."""
    if not isinstance(block, dict):
        return block
    return {key: value for key, value in block.items() if key not in REPO_WIRING}


def host_layers(raw: Mapping[str, object], repo: str | None, selection: Selection, label: str) -> list[LayerInput]:
    _only(raw, HOST_SECTIONS, label)
    general = {key: raw[key] for key in ("options", "overrides") if key in raw}
    sections = _sections(general, label, selection)
    layers = [LayerInput(Layer.HOST, f"{label}{suffix}", values) for suffix, values in sections]
    repos = raw.get("repos", {})
    if not isinstance(repos, dict):
        raise ConfigError(f"{label} [repos]: expected a table")
    for name, block in repos.items():
        if not REPO_SLUG.fullmatch(name):
            raise ConfigError(f"{label} [repos.{name!r}]: repository name must be 'owner/name'")
        where = f'{label} [repos."{name}"]'
        sections = _sections(_options_of(block), where, selection)  # every repository's block is validated
        if name == repo:
            layers += [LayerInput(Layer.HOST, f"{where}{suffix}", values) for suffix, values in sections]
    return layers


def policy_values(raw: Mapping[str, object], selection: Selection, label: str) -> dict[str, object]:
    """A repository policy flattened for one ticket class."""
    merged: dict[str, object] = {}
    for _, values in _sections(dict(raw), label, selection):
        merged.update(values)
    return merged


def validate_host(schema: Schema, raw: Mapping[str, object], label: str) -> None:
    """Check every block of the host file, whichever repository or ticket class it is for."""
    _only(raw, HOST_SECTIONS, label)
    blocks: list[tuple[str, object]] = [(label, {key: raw[key] for key in ("options", "overrides") if key in raw})]
    repos = raw.get("repos", {})
    if not isinstance(repos, dict):
        raise ConfigError(f"{label} [repos]: expected a table")
    for name in repos:
        if not REPO_SLUG.fullmatch(name):
            raise ConfigError(f"{label} [repos.{name!r}]: repository name must be 'owner/name'")
    blocks += [(f'{label} [repos."{name}"]', _options_of(block)) for name, block in repos.items()]
    for where, block in blocks:
        if not isinstance(block, dict):
            raise ConfigError(f"{where}: expected a table")
        for values in _all_sections(block, where):
            coerced = schema.validate_layer(LayerInput(Layer.HOST, where, values))
            _validate_regex_and_slug_options(coerced, where)


def validate_policy(schema: Schema, raw: Mapping[str, object], label: str) -> None:
    for values in _all_sections(dict(raw), label):
        coerced = schema.validate_layer(LayerInput(Layer.REPO, label, values))
        _validate_regex_and_slug_options(coerced, label)


def _all_sections(block: dict[str, object], where: str) -> list[dict[str, object]]:
    out = [values for _, values in _sections(block, where, Selection())]
    overrides = block.get("overrides", {})
    if not isinstance(overrides, dict):
        raise ConfigError(f"{where} [overrides]: expected a table")
    for selector in SELECTORS:
        classes = overrides.get(selector, {})
        if not isinstance(classes, dict):
            raise ConfigError(f"{where} [overrides.{selector}]: expected a table")
        for name, values in classes.items():
            if name not in RISK_CLASSES:
                raise ConfigError(
                    f"{where} [overrides.{selector}.{name}]: unknown risk class {name!r}; expected {list(RISK_CLASSES)}"
                )
            out.append(_flatten(values, f"{where} [overrides.{selector}.{name}]"))
    return out


def _validate_regex_and_slug_options(values: Mapping[str, object], where: str) -> None:
    """Fail at step 1 on malformed regexes, invalid repository slugs, or bad branch names in any option layer."""
    for rkey in ("intake.prerequisite_patterns", "intake.prerequisite_patterns_extra"):
        patterns = values.get(rkey)
        if isinstance(patterns, (list, tuple)):
            for pat in patterns:
                if isinstance(pat, str):
                    try:
                        re.compile(pat)
                    except re.error as err:
                        raise ConfigError(f"{where} {rkey}: invalid regular expression {pat!r}: {err}") from err
    read_repos = values.get("intake.read_repos")
    if isinstance(read_repos, (list, tuple)):
        for slug in read_repos:
            if isinstance(slug, str) and not REPO_SLUG.fullmatch(slug):
                raise ConfigError(f"{where} intake.read_repos: {slug!r} must be 'owner/name'")
    branch = values.get("repo.base_branch")
    if isinstance(branch, str) and (not branch.strip() or ".." in branch or " " in branch or branch.startswith("-")):
        raise ConfigError(f"{where} repo.base_branch: invalid branch name {branch!r}")


def effective(
    schema: Schema,
    host: Mapping[str, object],
    *,
    repo: str | None = None,
    proposed: Mapping[str, object] | None = None,
    confirmed: Mapping[str, object] | None = None,
    selection: Selection = Selection(),
    host_label: str = "host config",
) -> tuple[list[str], PolicyDecision | None]:
    """Lines "key = value  [layer: where]" for one repository and ticket class, plus the policy decision."""
    validate_host(schema, host, host_label)
    base = host_layers(host, repo, selection, host_label)
    resolved = schema.resolve(base)
    if proposed is None:
        if confirmed is not None:
            raise ConfigError("--confirmed requires --policy")
        return resolved.explain(), None
    validate_policy(schema, proposed, "repo policy")
    if confirmed is not None:
        validate_policy(schema, confirmed, "repo policy (confirmed)")
    proposed_flat = policy_values(proposed, selection, "repo policy")
    confirmed_flat = None if confirmed is None else policy_values(confirmed, selection, "repo policy (confirmed)")
    decision = decide(schema, base, confirmed_flat, proposed_flat)
    lines = []
    for key in sorted(decision.effective):
        value = decision.effective[key]
        in_policy = key in proposed_flat and key not in decision.pending
        if in_policy or value != resolved.values[key]:
            origin = "repo: policy"
        else:
            source = resolved.sources[key]
            origin = f"{source.layer.name.lower()}: {source.label}"
        held = "  (a looser value waits for the owner)" if key in decision.pending else ""
        shown = list(value) if isinstance(value, tuple) else value
        lines.append(f"{key} = {shown!r}  [{origin}]{held}")
    return lines, decision
