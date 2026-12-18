"""A repository's own review, run by the owner's command, that releases a pull-request-only check (SPEC §5.1).

Some repositories require a check that their own review tool decides (an AI review with a small daily cloud budget,
say) and let a writer of the repository release it after a local run of the same tool passed on the exact head.
The repository names how in ``[repos."x".local_review]``; nothing here knows any repository::

    command = "repo-local-review"     # an allow-listed owner command (plugins/owner_run.py)
    release_comment = "iamconfident"  # posted, exactly as written, once the command passed on the head
    providers = {openai = "codex", anthropic = "claude"}  # model family -> name handed in, in order of preference
    other_family = false              # prefer a family that wrote none of the change (default true)
    timeout_seconds = 3600            # how long a run may take
    max_failures = 2                  # runs on one head that gave no verdict before the cloud check is asked for
    max_reworks = 0                   # fails sent back to the writer on one ticket; the next waits for a person
    max_running = 2                   # runs at once on this host
    release_wait_seconds = 1200       # after the release, how long the check may stay unstarted before asking again

The command is started with ``AP_PR`` (the pull request number), ``AP_HEAD`` (the head commit) and ``AP_PROVIDER``
(the chosen name), so the owner's config lists ``"env": ["AP_PR", "AP_HEAD", "AP_PROVIDER"]``. It reviews the pull
request with the repository's tool, run from the base branch (never from the change under review), publishes what
the repository wants published, and writes ``$AP_RUN_DIR/result.json``::

    {"head": "<the commit it reviewed>", "verdict": "pass" | "fail", "report": "the findings, as text"}

A pass on the current head is released with ``release_comment``; a fail goes back to the writer with the report (with
``max_reworks``, only that many times on one ticket: the fail after them waits for a person, who releases the check
or says what to fix, since a tool that finds something new on every head never ends by itself); no
readable result is a failure of the tool, never of the change. When the tool keeps failing, or a release starts
nothing, the repository's ``checks.trigger_comments`` (its cloud check) are asked for instead.
"""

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
    release_comment: str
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
    return value


def parse(raw: Mapping[str, Any], where: str) -> LocalReviewSpec:
    if set(raw) - _KEYS:
        raise ValueError(f"{where}: unknown keys {sorted(set(raw) - _KEYS)}; known: {sorted(_KEYS)}")
    command, release = raw.get("command"), raw.get("release_comment")
    if not isinstance(command, str) or not command.strip():
        raise ValueError(f"{where}.command: the owner command that runs the review")
    if not isinstance(release, str) or not release.strip() or "\n" in release.strip():
        raise ValueError(f"{where}.release_comment: one line of text")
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
    """(verdict, report) of a run's ``result.json`` about ``head``; None when it is missing, unreadable or about
    another commit."""
    try:
        value = json.loads(text or "")
    except ValueError:
        return None
    if not isinstance(value, dict) or value.get("head") != head or value.get("verdict") not in ("pass", "fail"):
        return None
    return str(value["verdict"]), str(value.get("report") or "")[-REPORT_CHARS:]
