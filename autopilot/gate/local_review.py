"""A repository's own review, run by the owner's command, that releases a pull-request-only check."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

KEY = "local_review"
REPORT_CHARS = 20_000  # what of a report goes to the writer
_KEYS = {"command", "release_comment", "providers", "other_family", "timeout_seconds", "max_failures", "max_reworks",
         "max_running", "release_wait_seconds"}  # fmt: skip


@dataclass(frozen=True)
class LocalReviewSpec:
    command: str
    release_comment: str  # "": the command releases the check itself (it posts what the check reads)
    providers: Mapping[str, str] = field(default_factory=dict)  # family -> name, in order of preference
    other_family: bool = True
    timeout_seconds: int = 3600
    max_failures: int = 2
    max_running: int = 2
    release_wait_seconds: int = 1200
    max_reworks: int = 0  # 0: every fail goes back to the writer


def _whole(raw: Mapping[str, Any], key: str, default: int, low: int, where: str) -> int:
    value = raw.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or value < low:
        raise ValueError(f"{where}.{key}: a whole number, {low} or more")
    return int(value)


def parse(raw: Mapping[str, Any], where: str) -> LocalReviewSpec:
    if set(raw) - _KEYS:
        raise ValueError(f"{where}: unknown keys {sorted(set(raw) - _KEYS)}; known: {sorted(_KEYS)}")
    command, release = raw.get("command"), raw.get("release_comment")
    if not isinstance(command, str) or not command.strip():
        raise ValueError(f"{where}.command: the owner command that runs the review")
    release = "" if release is None else release
    if not isinstance(release, str) or "\n" in release.strip():
        raise ValueError(f"{where}.release_comment: one line of text; left out when the command releases the check")
    providers = raw.get("providers", {})
    if not isinstance(providers, dict) or not providers or not all(
        isinstance(k, str) and k and isinstance(v, str) and v.isidentifier() for k, v in providers.items()
    ):
        raise ValueError(f"{where}.providers: a table of model family -> provider name (letters, digits, _)")
    other = raw.get("other_family", True)
    if not isinstance(other, bool):
        raise ValueError(f"{where}.other_family: true or false")
    return LocalReviewSpec(
        command.strip(), release.strip(), dict(providers), other,
        _whole(raw, "timeout_seconds", 3600, 60, where), _whole(raw, "max_failures", 2, 1, where),
        _whole(raw, "max_running", 2, 1, where), _whole(raw, "release_wait_seconds", 1200, 60, where),
        _whole(raw, "max_reworks", 0, 0, where),
    )  # fmt: skip


def result_of(text: str | None, head: str) -> tuple[str, str] | None:
    """(verdict, report) of a run's ``result.json`` about ``head``; None when it is missing, unreadable..."""
    try:
        value = json.loads(text or "")
    except ValueError:
        return None
    if not isinstance(value, dict) or value.get("head") != head or value.get("verdict") not in ("pass", "fail"):
        return None
    return str(value["verdict"]), str(value.get("report") or "")[-REPORT_CHARS:]
