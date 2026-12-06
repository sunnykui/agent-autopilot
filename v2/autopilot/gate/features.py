"""The feature map (SPEC §5.2): which features a change touches and how each is verified.

One file per feature under ``.autopilot/features/`` (a protected path: the writer cannot change it)::

    name = "checkout"
    paths = ["shop/cart/**", "shop/pay.py"]   # what the feature lives in
    baseline = false                          # true: smoke-tested before every promotion
    dev = "e2e/test_checkout.py"              # run against Dev; exit 0 pass, 75 cannot tell, else fail
    prod = { template = "http_expect", path = "/health", status = 200, contains = "ok" }
    # or prod = { evidence = "none" }         # Dev only (SPEC §5.2 ③)

The map is plain data read from the commit being delivered; nothing in it is executed by the gate.
Passive production evidence (SPEC §5.2 ②) is not supported yet and is refused, never ignored.
"""

from __future__ import annotations

import posixpath
import re
import tomllib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from autopilot.gate.executor import is_protected
from autopilot.gate.mirror import Mirror

FEATURES_DIR = ".autopilot/features"
MAX_FEATURE_BYTES = 16_000
MAX_FEATURES = 500
_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
_KEYS = frozenset({"name", "paths", "baseline", "dev", "prod"})
_PARAM = re.compile(r"[A-Za-z0-9_]{1,40}")


class FeatureMapError(ValueError):
    """The map cannot be used as it is; delivery of this commit waits for a fix."""


@dataclass(frozen=True)
class Feature:
    name: str
    paths: tuple[str, ...]
    dev: str
    baseline: bool = False
    prod_template: str = ""  # "" = no production evidence (Dev only)
    prod_params: tuple[tuple[str, str], ...] = field(default=())

    def touched_by(self, changed: Iterable[str]) -> bool:
        return any(is_protected(path, self.paths) for path in changed)


def parse(name_hint: str, raw: bytes) -> Feature:
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise FeatureMapError(f"{name_hint}: not valid TOML ({error})") from error
    unknown = set(data) - _KEYS
    if unknown:
        raise FeatureMapError(f"{name_hint}: unknown keys {sorted(unknown)}")
    name, paths, dev = data.get("name"), data.get("paths"), data.get("dev")
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise FeatureMapError(f"{name_hint}: name must be lower-case letters, digits, - or _")
    if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p for p in paths):
        raise FeatureMapError(f"{name}: paths must be a non-empty list of path patterns")
    if not isinstance(dev, str) or not _plain(dev):
        raise FeatureMapError(f"{name}: dev must be a relative path inside the repository")
    baseline = data.get("baseline", False)
    if not isinstance(baseline, bool):
        raise FeatureMapError(f"{name}: baseline must be true or false")
    prod = data.get("prod")
    if not isinstance(prod, dict):
        raise FeatureMapError(f"{name}: prod must say how production is verified (a template, or evidence = none)")
    template, params = _prod(name, prod)
    return Feature(name, tuple(paths), dev, baseline, template, params)


def _prod(name: str, prod: dict[str, object]) -> tuple[str, tuple[tuple[str, str], ...]]:
    if "evidence" in prod:
        if prod != {"evidence": "none"}:
            # Passive evidence needs a traffic window and a metric source; not built yet (SPEC §5.2 ②).
            raise FeatureMapError(f'{name}: only evidence = "none" or a template is supported')
        return "", ()
    template = prod.get("template")
    if not isinstance(template, str) or not _NAME.fullmatch(template):
        raise FeatureMapError(f"{name}: prod.template must name a template")
    params: list[tuple[str, str]] = []
    for key, value in sorted(prod.items()):
        if key == "template":
            continue
        if not _PARAM.fullmatch(key) or not isinstance(value, (str, int)) or isinstance(value, bool):
            raise FeatureMapError(f"{name}: prod.{key} must be a short name with a string or number value")
        params.append((key, str(value)))
    return template, tuple(params)


def _plain(path: str) -> bool:
    if path.startswith("/") or "\\" in path or "\0" in path:
        return False
    normal = posixpath.normpath(path)
    return normal == path and not normal.startswith("..") and normal != "."


def load(mirror: Mirror, commit: str) -> tuple[Feature, ...]:
    """The map as it is at ``commit``. Empty when the repository has none."""
    files = mirror.files_under(commit, FEATURES_DIR)
    if len(files) > MAX_FEATURES:
        raise FeatureMapError(f"more than {MAX_FEATURES} feature files")
    features: list[Feature] = []
    for path, blob in sorted(files.items()):
        if not path.endswith(".toml"):
            continue
        features.append(parse(path, mirror.blob(blob, max_bytes=MAX_FEATURE_BYTES)))
    names = [f.name for f in features]
    if len(set(names)) != len(names):
        raise FeatureMapError("two feature files use the same name")
    return tuple(features)


def affected(features: Sequence[Feature], changed: Iterable[str]) -> tuple[Feature, ...]:
    """Features a change touches, plus every baseline entry (SPEC §6.2: baseline before each promotion)."""
    paths = list(changed)
    return tuple(f for f in features if f.baseline or f.touched_by(paths))
