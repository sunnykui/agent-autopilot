"""Single policy for 'is this failure just an external system lagging / flapping?'.

Autopilot talks to systems it does not own (GitHub search, `gh`, Dev pages, deploy state). Right after a state change or during
a blip those lookups legitimately fail. Parking the unit as `needs-human` on the first such failure turns every blip into a
dead end that only a human can undo. Every call site that would park a unit because an EXTERNAL lookup failed must ask this
module first: transient -> bounded back-off retry, permanent -> `needs-human`.
"""
from __future__ import annotations

import datetime as dt
import re

# A lookup that ran right after a merge/deploy and found nothing yet (GitHub search is eventually consistent).
LOOKUP_LAG_MARKERS: tuple[str, ...] = ("NO_MERGED_PR_FOUND",)
LOOKUP_LAG_WINDOW_SEC = 900

# Intake failures that say "the other side was unavailable", not "the content is wrong / forbidden".
_TRANSIENT_MARKERS: tuple[str, ...] = (
    "timed out",
    "timeout",
    "temporarily",
    "connection reset",
    "connection refused",
    "connection aborted",
    "remote end closed",
    "bad gateway",
    "service unavailable",
    "gateway time-out",
    "rate limit",
    "too many requests",
    "http 429",
    "http error 429",
    "http 500",
    "http 502",
    "http 503",
    "http 504",
    "http error 500",
    "http error 502",
    "http error 503",
    "http error 504",
    "failed to fetch",  # `gh issue view` itself failed (network / API blip)
)
# Anything that means the content is missing, forbidden or misconfigured: a human has to fix it, retrying changes nothing.
_PERMANENT_STATUS_RE = re.compile(r"\b(?:http(?: error)?|status)[ :=]+(?:401|403|404|410)\b", re.I)
_PERMANENT_MARKERS: tuple[str, ...] = (
    "too short",
    "misconfigured",
    "refusing to send",
    "refuses",
    "context_cap_exceeded",
    "no github credential",
    "outside the allowlist",
    "login wall",
    "login page is not on the credential origin",
    "logged-out state",
)

INTAKE_MAX_TRANSIENT_ATTEMPTS = 4
INTAKE_BASE_BACKOFF_SEC = 300


def is_transient_intake_failure(err: str) -> bool:
    low = (err or "").lower()
    if _PERMANENT_STATUS_RE.search(low) or any(p in low for p in _PERMANENT_MARKERS):
        return False
    return any(m in low for m in _TRANSIENT_MARKERS)


def is_lookup_lag(err: str, merged_at_iso: str | None, now: dt.datetime | None = None) -> bool:
    """True for a post-merge lookup that came back empty inside the consistency window."""
    if not any(m in (err or "") for m in LOOKUP_LAG_MARKERS) or not merged_at_iso:
        return False
    try:
        merged = dt.datetime.fromisoformat(str(merged_at_iso).replace("Z", "+00:00"))
    except ValueError:
        return False
    if merged.tzinfo is None:
        merged = merged.replace(tzinfo=dt.timezone.utc)
    cur = now or dt.datetime.now(dt.timezone.utc)
    return (cur - merged).total_seconds() < LOOKUP_LAG_WINDOW_SEC


def intake_backoff_sec(attempt: int) -> int:
    """5, 10, 20 minutes for attempts 1, 2, 3."""
    return INTAKE_BASE_BACKOFF_SEC * (2 ** max(0, int(attempt) - 1))


# ---- retry policy for a run that failed and was diagnosed (ap_core/diagnosis.py) ----
# Classes that mean "the other side is busy / flapping / a login can be refreshed": wait and try again with a growing back-off.
# They are never an ask to the owner after three tries; only after WAITABLE_MAX_STREAK consecutive failures (several hours).
WAITABLE_FAILURE_CLASSES = frozenset({"network", "rate_limit", "login", "timeout", "resource_busy"})
DEFAULT_MAX_STREAK = 3
WAITABLE_MAX_STREAK = 8


def waitable_backoff_sec(streak: int) -> int:
    """5, 10, 20, 40 minutes, then hourly."""
    return min(3600, 300 * (2 ** max(0, int(streak) - 1)))
