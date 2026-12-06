"""Layered, schema-validated configuration.

The kernel only handles already-parsed data (plain mappings). Reading files
(TOML, YAML, ...) happens at the edges, so the kernel has no format dependency.

Layers, lowest precedence first: built-in defaults < host config < repo policy
< overrides (by priority or risk class). Every option is declared once with its
type, default, range, the layers allowed to set it and which direction counts
as "tightening".
"""

from __future__ import annotations

import enum
import hashlib
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field

Scalar = int | float | bool | str
Value = Scalar | tuple[str, ...]


class ConfigError(ValueError):
    """Raised for unknown keys, wrong types, out-of-range values or forbidden layers."""


class Layer(enum.IntEnum):
    DEFAULT = 0
    HOST = 1
    REPO = 2
    OVERRIDE = 3


class Kind(enum.Enum):
    INT = "int"
    FLOAT = "float"
    BOOL = "bool"
    STR = "str"
    STR_LIST = "str_list"


class Stricter(enum.Enum):
    """Which direction of change makes the system stricter."""

    LOWER = "lower"
    HIGHER = "higher"
    TRUE = "true"
    FALSE = "false"
    SUPERSET = "superset"
    SUBSET = "subset"


class Change(enum.Enum):
    SAME = "same"
    TIGHTER = "tighter"
    LOOSER = "looser"
    UNKNOWN = "unknown"


#: Default scope of an option: built-in default and host config only.
HOST_ONLY = frozenset({Layer.DEFAULT, Layer.HOST})
#: Explicit opt-in for options a repo policy or an override may set. Never use it for
#: anything that ends up executed (commands, templates, paths of programs).
ANY_LAYER = frozenset(Layer)


@dataclass(frozen=True)
class Option:
    """One configurable item.

    ``doc`` states what changing the option affects. ``stricter`` is ``None``
    for options where neither direction is a tightening; a change to such an
    option in an unconfirmed repo policy cannot be classified. ``tunable``
    marks options self-learning may propose to adjust (within range).
    ``settable_in`` limits which layers may set the option. The default is
    host-only, so an option nobody thought about cannot be set by a repo;
    opening it up takes an explicit ``settable_in=ANY_LAYER``. Anything that ends
    up executed (commands, templates) must be host-only.
    """

    key: str
    kind: Kind
    default: Value
    doc: str
    minimum: float | None = None
    maximum: float | None = None
    choices: tuple[str, ...] | None = None
    stricter: Stricter | None = None
    tunable: bool = False
    settable_in: frozenset[Layer] = HOST_ONLY


@dataclass(frozen=True)
class Source:
    layer: Layer
    label: str


@dataclass(frozen=True)
class LayerInput:
    """One layer of raw values. ``label`` says where it came from (a file, a selector)."""

    layer: Layer
    label: str
    values: Mapping[str, object]


@dataclass(frozen=True)
class Resolved:
    values: Mapping[str, Value]
    sources: Mapping[str, Source]

    def explain(self) -> list[str]:
        """One line per option: effective value and the layer it came from."""
        lines = []
        for key in sorted(self.values):
            src = self.sources[key]
            lines.append(f"{key} = {_render(self.values[key])}  [{src.layer.name.lower()}: {src.label}]")
        return lines

    def digest(self) -> str:
        return digest_of(self.values)


@dataclass(frozen=True)
class Schema:
    options: tuple[Option, ...]
    _by_key: dict[str, Option] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        by_key: dict[str, Option] = {}
        for opt in self.options:
            if opt.key in by_key:
                raise ConfigError(f"duplicate option: {opt.key}")
            if Layer.DEFAULT not in opt.settable_in:
                raise ConfigError(f"{opt.key}: every option needs a built-in default")
            by_key[opt.key] = opt
            # Defaults go through the same validation as any other layer.
            _coerce(opt, opt.default, "built-in default")
        object.__setattr__(self, "_by_key", by_key)

    def option(self, key: str) -> Option:
        try:
            return self._by_key[key]
        except KeyError:
            raise ConfigError(f"unknown option: {key}") from None

    def validate_layer(self, layer: LayerInput) -> dict[str, Value]:
        out: dict[str, Value] = {}
        for key, raw in layer.values.items():
            opt = self.option(key)
            if layer.layer not in opt.settable_in:
                allowed = ", ".join(sorted(x.name.lower() for x in opt.settable_in))
                raise ConfigError(
                    f"{key}: may not be set in the {layer.layer.name.lower()} layer "
                    f"({layer.label}); allowed: {allowed}"
                )
            out[key] = _coerce(opt, raw, layer.label)
        return out

    def resolve(self, layers: Sequence[LayerInput]) -> Resolved:
        """Merge layers. Later layers win; layers must come in non-decreasing precedence."""
        values: dict[str, Value] = {}
        sources: dict[str, Source] = {}
        for opt in self.options:
            values[opt.key] = _coerce(opt, opt.default, "built-in default")
            sources[opt.key] = Source(Layer.DEFAULT, "built-in default")
        previous = Layer.DEFAULT
        for layer in layers:
            if layer.layer is Layer.DEFAULT:
                raise ConfigError("defaults come from the schema, not from a layer input")
            if layer.layer < previous:
                raise ConfigError("layers must be ordered from lowest to highest precedence")
            previous = layer.layer
            for key, value in self.validate_layer(layer).items():
                values[key] = value
                sources[key] = Source(layer.layer, layer.label)
        return Resolved(values, sources)

    def classify(self, key: str, old: Value, new: Value) -> Change:
        """Is going from ``old`` to ``new`` a tightening, a loosening, or undecidable?"""
        opt = self.option(key)
        if old == new:
            return Change.SAME
        direction = opt.stricter
        if direction is None:
            return Change.UNKNOWN
        if direction in (Stricter.SUPERSET, Stricter.SUBSET):
            if not isinstance(old, tuple) or not isinstance(new, tuple):
                return Change.UNKNOWN
            a, b = frozenset(old), frozenset(new)
            if a == b:
                return Change.SAME
            grew, shrank = a < b, b < a
            if not (grew or shrank):
                return Change.UNKNOWN
            tighter = grew if direction is Stricter.SUPERSET else shrank
            return Change.TIGHTER if tighter else Change.LOOSER
        if direction in (Stricter.TRUE, Stricter.FALSE):
            if not isinstance(old, bool) or not isinstance(new, bool):
                return Change.UNKNOWN
            return Change.TIGHTER if new is (direction is Stricter.TRUE) else Change.LOOSER
        if isinstance(old, bool) or isinstance(new, bool):
            return Change.UNKNOWN
        if not isinstance(old, (int, float)) or not isinstance(new, (int, float)):
            return Change.UNKNOWN
        lower = new < old
        return Change.TIGHTER if lower is (direction is Stricter.LOWER) else Change.LOOSER

    def tunable_keys(self) -> frozenset[str]:
        return frozenset(o.key for o in self.options if o.tunable)

    def describe(self) -> list[str]:
        """Human-readable reference of every option (for docs and ``--help``)."""
        lines = []
        for opt in sorted(self.options, key=lambda o: o.key):
            bounds = ""
            if opt.minimum is not None or opt.maximum is not None:
                bounds = f" range=[{_num(opt.minimum)}, {_num(opt.maximum)}]"
            if opt.choices is not None:
                bounds += f" choices={list(opt.choices)}"
            lines.append(
                f"{opt.key} ({opt.kind.value}) default={_render(opt.default)}{bounds}"
                f" tunable={'yes' if opt.tunable else 'no'} — {opt.doc}"
            )
        return lines


def digest_of(values: Mapping[str, object]) -> str:
    """Stable content hash of a mapping (used to bind confirmations and frozen configs)."""
    canonical = json.dumps(_plain(values), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _plain(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_plain(v) for v in value]
    return value


def _num(value: float | None) -> str:
    return "-" if value is None else f"{value:g}"


def _render(value: Value) -> str:
    if isinstance(value, tuple):
        return json.dumps(list(value), ensure_ascii=False)
    return json.dumps(value, ensure_ascii=False)


def _coerce(opt: Option, raw: object, where: str) -> Value:
    def bad(expected: str) -> ConfigError:
        return ConfigError(f"{opt.key}: expected {expected}, got {type(raw).__name__} ({where})")

    value: Value
    if opt.kind is Kind.BOOL:
        if not isinstance(raw, bool):
            raise bad("bool")
        value = raw
    elif opt.kind is Kind.INT:
        if isinstance(raw, bool) or not isinstance(raw, int):
            raise bad("int")
        value = raw
    elif opt.kind is Kind.FLOAT:
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise bad("number")
        value = float(raw)
    elif opt.kind is Kind.STR:
        if not isinstance(raw, str):
            raise bad("string")
        value = raw
    else:
        if isinstance(raw, str) or not isinstance(raw, Iterable):
            raise bad("list of strings")
        items = tuple(raw)
        if not all(isinstance(item, str) for item in items):
            raise bad("list of strings")
        value = tuple(str(item) for item in items)

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value != value or value in (float("inf"), float("-inf")):
            raise ConfigError(f"{opt.key}: not a finite number ({where})")
        if opt.minimum is not None and value < opt.minimum:
            raise ConfigError(f"{opt.key}: {value} is below the minimum {opt.minimum:g} ({where})")
        if opt.maximum is not None and value > opt.maximum:
            raise ConfigError(f"{opt.key}: {value} is above the maximum {opt.maximum:g} ({where})")
    if opt.choices is not None:
        picked = value if isinstance(value, tuple) else (value,)
        for item in picked:
            if item not in opt.choices:
                raise ConfigError(f"{opt.key}: {item!r} is not one of {list(opt.choices)} ({where})")
    return value
