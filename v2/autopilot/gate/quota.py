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
    r"(?i)usage limit|rate[ _-]?limit|quota|hit your (?:\w+ ){0,3}limit|limit reached|too many requests"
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
_SECONDS = {"d": 86400, "h": 3600, "m": 60, "s": 1}


def is_quota_text(text: str) -> bool:
    """Whether a CLI's last words say it is out of quota (for a CLI whose configuration has no rule for it)."""
    return bool(QUOTA_WORDS.search(text))


def words(result: AgentResult) -> str:
    """What the CLI said when it ended: the text a reset time is read from."""
    return f"{result.detail}\n{result.final_text}"[-2000:]


def hit(result: AgentResult) -> bool:
    """The run ended because the model quota is used up: the CLI's configuration says so, or (for a CLI without a
    rule for it) its last words do. A login that ran out, a timeout or a finished run never are."""
    if result.end_reason is EndReason.QUOTA:
        return True
    ended = result.end_reason not in (EndReason.COMPLETED, EndReason.NOT_LOGGED_IN, EndReason.TIMEOUT)
    return ended and is_quota_text(words(result))


def reset_time(text: str, now: float, *, local: tzinfo | None = None) -> float | None:
    """The epoch time at which the quota is back according to ``text``, or ``None``.

    ``local``: the zone of a clock time that names none (default: the host's). Only a time after ``now`` and
    within ``MAX_WAIT_SECONDS`` counts; the cushion is added.
    """
    for found in (_iso(text), _epoch(text), _relative(text, now), _clock(text, now, local)):
        if found is not None and now < found <= now + MAX_WAIT_SECONDS:
            return found + CUSHION_SECONDS
    return None


def _host_zone() -> tzinfo:
    return datetime.now().astimezone().tzinfo or UTC


def _iso(text: str) -> float | None:
    m = _ISO.search(text)
    if m is None:
        return None
    year, month, day, hour, minute, second, zone = m.groups()
    try:
        moment = datetime(int(year), int(month), int(day), int(hour), int(minute), int(second or 0), tzinfo=UTC)
    except ValueError:
        return None
    if zone and zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        digits = zone[1:].replace(":", "")
        moment -= sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
    return moment.timestamp()


def _epoch(text: str) -> float | None:
    m = _EPOCH.search(text)
    return float(m.group(1)) if m else None


def _relative(text: str, now: float) -> float | None:
    m = _RELATIVE.search(text)
    if m is None:
        return None
    total = 0.0
    for amount, unit in _UNIT.findall(m.group("dur")):
        factor = _SECONDS.get(unit.lower()[:1])
        if factor is None or unit.lower() in ("ms", "mo", "month", "months"):
            return None
        total += float(amount) * factor
    return now + total if total > 0 else None


def _clock(text: str, now: float, local: tzinfo | None) -> float | None:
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
                moment += timedelta(days=1)
    except ValueError:
        return None
    return moment.timestamp()
