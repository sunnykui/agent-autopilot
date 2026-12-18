"""Reading configuration files (the edge the kernel leaves to others, SPEC §4.4).

Two kinds of file, both TOML and both pure data:

* the host file, owned by the host's administrator::

      [options]                       # for every repository
      slots.max = 2
      [overrides.risk.high]           # only for tickets of that risk class
      review.timeout_seconds = 2400
      [repos."owner/name".options]    # only for that repository
      paths.protected_extra = ["deploy/**"]
      [repos."owner/name".overrides.priority.urgent]

* a repository's policy file, which may only set what the registry opens to
  repositories::

      [options]
      [overrides.risk.high]

Precedence, lowest first: built-in default, host, host for the selected
ticket class, host for the repository, repository policy, repository policy
for the selected ticket class. Unknown tables or keys are errors.
"""

from __future__ import annotations

import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from autopilot.kernel.config import ConfigError, Layer, LayerInput, Schema
from autopilot.kernel.policy import PolicyDecision, decide

SELECTORS = ("risk", "priority")
# Sections of the host file besides the options. They describe how the gate is put together
# (plugins, paths, agents) and are read by ``autopilot.wiring``; they are never repository policy.
WIRING_SECTIONS = ("gate", "team", "agents", "routines")
HOST_SECTIONS = ("options", "overrides", "repos", *WIRING_SECTIONS)


@dataclass(frozen=True)
class Selection:
    """The ticket class a configuration is resolved for."""

    risk: str | None = None
    priority: str | None = None

    def value(self, selector: str) -> str | None:
        return self.risk if selector == "risk" else self.priority


def read_toml(path: Path) -> dict[str, object]:
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"{path}: {error}") from error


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
            flat = _flatten(values, f"{where} [overrides.{selector}.{name}]")  # validated even when not selected
            if selection.value(selector) == name:
                out.append((f" {selector}={name}", flat))
    return out


# per-repository wiring: read by wiring.py, not an option layer
REPO_WIRING = ("delivery", "tests", "migration_dirs", "acceptance", "investigate", "local_review", "doctor")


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
    blocks += [(f'{label} [repos."{name}"]', _options_of(block)) for name, block in repos.items()]
    for where, block in blocks:
        if not isinstance(block, dict):
            raise ConfigError(f"{where}: expected a table")
        for values in _all_sections(block, where):
            schema.validate_layer(LayerInput(Layer.HOST, where, values))


def validate_policy(schema: Schema, raw: Mapping[str, object], label: str) -> None:
    for values in _all_sections(dict(raw), label):
        schema.validate_layer(LayerInput(Layer.REPO, label, values))


def _all_sections(block: dict[str, object], where: str) -> list[dict[str, object]]:
    out = [values for _, values in _sections(block, where, Selection())]
    overrides = block.get("overrides", {})
    assert isinstance(overrides, dict)
    for selector in SELECTORS:
        for name, values in overrides.get(selector, {}).items():
            out.append(_flatten(values, f"{where} [overrides.{selector}.{name}]"))
    return out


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
        return resolved.explain(), None
    validate_policy(schema, proposed, "repo policy")
    decision = decide(
        schema,
        base,
        None if confirmed is None else policy_values(confirmed, selection, "repo policy (confirmed)"),
        policy_values(proposed, selection, "repo policy"),
    )
    lines = []
    for key in sorted(decision.effective):
        value = decision.effective[key]
        if value == resolved.values[key]:
            source = resolved.sources[key]
            origin = f"{source.layer.name.lower()}: {source.label}"
        else:
            origin = "repo: policy"
        held = "  (a looser value waits for the owner)" if key in decision.pending else ""
        shown = list(value) if isinstance(value, tuple) else value
        lines.append(f"{key} = {shown!r}  [{origin}]{held}")
    return lines, decision
