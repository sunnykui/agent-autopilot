"""When a model CLI that ran out of quota will serve again (SPEC §5.3).

A CLI that is out of quota says when it is back, in whatever words it has: "resets 3pm (America/Los_Angeles)",
"try again in 2h 13m", an ISO time, or an epoch after a bar. ``reset_time`` reads that text; it never guesses:
a text without a usable time in the next days gives ``None`` and the caller waits its fixed time.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta, tzinfo
from zoneinfo import ZoneInfo

from autopilot.kernel.interfaces import AgentResult, EndReason

CUSHION_SECONDS = 60  # after the announced time: the limit is lifted a moment later than the clock says
MAX_WAIT_SECONDS = 8 * 86400  # a time further away than this is a misreading, not a reset

QUOTA_WORDS = re.compile(
    r"(?i)usage limit|rate[ _-]?limit|quota|hit your (?:[\w-]+ ){0,3}limit|limit reached|too many requests"
)

_ISO = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?\s*(Z|[+-]\d{2}:?\d{2})?")
_EPOCH = re.compile(r"(?:\||reset[s_ ]?(?:at|time)?\W{1,3})(\d{10})\b", re.IGNORECASE)
_RELATIVE = re.compile(
    r"(?:try again|retry|resets?|available|wait)\b[^\n]{0,40}?\b(?:in|after)\s+"
    r"(?P<dur>(?:\d+(?:\.\d+)?\s*[a-z]+[\s,]*(?:and\s+)?)+)",
    re.IGNORECASE,
)
_UNIT = re.compile(r"(\d+(?:\.\d+)?)\s*([a-z]+)", re.IGNORECASE)
_CLOCK = re.compile(
    r"resets?\s+(?:at\s+)?(?:(?P<month>[A-Za-z]{3,9})\s+(?P<day>\d{1,2}),?\s+(?:at\s+)?)?"
    r"(?P<hour>\d{1,2})(?::(?P<minute>\d{2}))?\s*(?P<ampm>am|pm)?"
    r"(?:\s*\((?P<tz>[A-Za-z0-9_+/-]+)\))?",
    re.IGNORECASE,
)
_MONTH_NAMES = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
_MONTHS = {name: number for number, name in enumerate(_MONTH_NAMES, 1)}


def is_quota_text(text: str) -> bool:
    """Whether a CLI's last words say it is out of quota (for a CLI whose configuration has no rule for it)."""
    return bool(QUOTA_WORDS.search(text))


def words(result: AgentResult) -> str:
    """What the CLI said when it ended: the text a reset time is read from. Only its own words (``detail``: its
    error output, the lines that matched its rule, or the failure it reported, with its final text only when it
    reported the run failed, as ``agent_cli`` reads its rules); never the final text of a run that ended well."""
    return result.detail[-2000:]


def hit(result: AgentResult) -> bool:
    """The run ended because the model quota is used up: the CLI's configuration says so, or (for a CLI without a
    rule for it) its own error words do. What the model wrote or a tool printed never counts. A login that ran
    out, a timeout or a finished run never are."""
    if result.end_reason is EndReason.QUOTA:
        return True
    # Only a CLI that died without a reason of its own: a denied tool's detail carries the model's text and what
    # tools printed, and a cancelled run was stopped from outside.
    return result.end_reason is EndReason.CRASHED and is_quota_text(words(result))


def reset_time(text: str, now: float, *, local: tzinfo | None = None) -> float | None:
    """The epoch time at which the quota is back according to ``text``, or ``None``.

    ``local``: the zone of a clock time that names none (default: the host's). Only a time after ``now`` and
    within ``MAX_WAIT_SECONDS`` counts; the cushion is added.
    """
    anchor = QUOTA_WORDS.search(text)
    anchor_at = anchor.start() if anchor else 0
    best: tuple[int, float] | None = None
    for parse in (_iso, _epoch):
        found = parse(text)
        if found is not None and now < found[1] <= now + MAX_WAIT_SECONDS:
            best = _nearer(best, found, anchor_at)
    for found in (_relative(text, now), _clock(text, now, local)):
        if found is not None and now <= found[1] <= now + MAX_WAIT_SECONDS:
            best = _nearer(best, found, anchor_at)
    return best[1] + CUSHION_SECONDS if best is not None else None


def _nearer(best: tuple[int, float] | None, found: tuple[int, float], anchor: int) -> tuple[int, float]:
    """Of two readings, the one written nearer to the words that say the quota is out: a stray date further up
    or down the text is not the reset."""
    if best is None or abs(found[0] - anchor) < abs(best[0] - anchor):
        return found
    return best


def _host_zone() -> tzinfo:
    return datetime.now().astimezone().tzinfo or UTC


def _iso(text: str) -> tuple[int, float] | None:
    m = _ISO.search(text)
    if m is None:
        return None
    year, month, day, hour, minute, second, zone = m.groups()
    try:
        moment = datetime(int(year), int(month), int(day), int(hour), int(minute), int(second or 0), tzinfo=UTC)
        if zone and zone != "Z":
            sign = 1 if zone[0] == "+" else -1
            digits = zone[1:].replace(":", "")
            moment -= sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
        return m.start(), moment.timestamp()
    except (ValueError, OverflowError, OSError):  # a date at the edge of the calendar is not a reset time
        return None


def _epoch(text: str) -> tuple[int, float] | None:
    m = _EPOCH.search(text)
    return (m.start(), float(m.group(1))) if m else None


_UNIT_SECONDS = {
    **dict.fromkeys(("s", "sec", "secs", "second", "seconds"), 1),
    **dict.fromkeys(("m", "min", "mins", "minute", "minutes"), 60),
    **dict.fromkeys(("h", "hr", "hrs", "hour", "hours"), 3600),
    **dict.fromkeys(("d", "day", "days"), 86400),
    **dict.fromkeys(("w", "wk", "wks", "week", "weeks"), 7 * 86400),
}


def _relative(text: str, now: float) -> tuple[int, float] | None:
    m = _RELATIVE.search(text)
    if m is None:
        return None
    total = 0.0
    for amount, unit in _UNIT.findall(m.group("dur")):
        factor = _UNIT_SECONDS.get(unit.lower())  # exact words only: "milliseconds" is not minutes (2026-12-09)
        if factor is None:
            return None
        total += float(amount) * factor
    return (m.start(), now + total) if total > 0 else None


def _clock(text: str, now: float, local: tzinfo | None) -> tuple[int, float] | None:
    m = _CLOCK.search(text)
    if m is None:
        return None
    ampm = (m.group("ampm") or "").lower()
    if not ampm and not m.group("minute"):
        return None  # a bare number is not a time of day
    try:
        zone: tzinfo = ZoneInfo(m.group("tz")) if m.group("tz") else (local or _host_zone())
    except (ValueError, OSError, KeyError):  # an unknown zone name: not knowing is not a guess
        return None
    hour, minute = int(m.group("hour")), int(m.group("minute") or 0)
    if ampm == "pm" and hour < 12:
        hour += 12
    elif ampm == "am" and hour == 12:
        hour = 0
    if hour > 23 or minute > 59:
        return None
    here = datetime.fromtimestamp(now, zone)
    month = _MONTHS.get((m.group("month") or "")[:3].lower())
    try:
        if month:
            moment = here.replace(month=month, day=int(m.group("day")), hour=hour, minute=minute, second=0,
                                  microsecond=0)
            if moment < here - timedelta(days=1):
                moment = moment.replace(year=here.year + 1)
        else:
            moment = here.replace(hour=hour, minute=minute, second=0, microsecond=0)
            if moment <= here:
                if (here - moment).total_seconds() <= 300:
                    return m.start(), now  # the reset minute just arrived: re-probe after CUSHION_SECONDS, not 24h
                moment += timedelta(days=1)
        return m.start(), moment.timestamp()
    except (ValueError, OverflowError, OSError):
        return None
