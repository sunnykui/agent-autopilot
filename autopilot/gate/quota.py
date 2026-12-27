"""Parse model CLI quota-exhaustion messages to compute accurate wake timestamps."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta, tzinfo
from zoneinfo import ZoneInfo

from autopilot.kernel.interfaces import AgentResult, EndReason

CUSHION_SECONDS = 60
MAX_WAIT_SECONDS = 8 * 86400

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
    r"(?P<hour>\d{1,2})(?::(?P<minute>\d{2}))?(?:\s*(?P<ampm>am|pm))?"
    r"(?:(?:\s*\((?P<tz>[A-Za-z0-9_+/-]+)\))|"
    r"(?:\s+(?P<tz_bare>UTC|GMT|Z|[ECMP][SD]T|[A-Za-z]+/[A-Za-z0-9_+/-]+)\b))?",
    re.IGNORECASE,
)
_MONTH_NAMES = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
_MONTHS = {name: number for number, name in enumerate(_MONTH_NAMES, 1)}
_TZ_ALIASES = {
    "UTC": "UTC",
    "GMT": "UTC",
    "Z": "UTC",
    "EST": "America/New_York",
    "EDT": "America/New_York",
    "CST": "America/Chicago",
    "CDT": "America/Chicago",
    "MST": "America/Denver",
    "MDT": "America/Denver",
    "PST": "America/Los_Angeles",
    "PDT": "America/Los_Angeles",
}
_UNIT_SECONDS = {
    **dict.fromkeys(("s", "sec", "secs", "second", "seconds"), 1),
    **dict.fromkeys(("m", "min", "mins", "minute", "minutes"), 60),
    **dict.fromkeys(("h", "hr", "hrs", "hour", "hours"), 3600),
    **dict.fromkeys(("d", "day", "days"), 86400),
    **dict.fromkeys(("w", "wk", "wks", "week", "weeks"), 7 * 86400),
}


def is_quota_text(text: str) -> bool:
    return bool(QUOTA_WORDS.search(text))


def words(result: AgentResult) -> str:
    return result.detail[-2000:]


def hit(result: AgentResult) -> bool:
    if result.end_reason is EndReason.QUOTA:
        return True
    return result.end_reason is EndReason.CRASHED and is_quota_text(words(result))


def reset_time(text: str, now: float, *, local: tzinfo | None = None) -> float | None:
    """Epoch timestamp at which quota resets according to ``text`` (+ ``CUSHION_SECONDS``), or ``None``."""
    anchors = list(QUOTA_WORDS.finditer(text))
    anchor_at = anchors[-1].start() if anchors else 0
    best: tuple[int, float] | None = None
    for found in (*_iso_all(text), *_epoch_all(text)):
        if now < found[1] <= now + MAX_WAIT_SECONDS:
            best = _nearer(best, found, anchor_at)
    for found in (*_relative_all(text, now), *_clock_all(text, now, local)):
        if now <= found[1] <= now + MAX_WAIT_SECONDS:
            best = _nearer(best, found, anchor_at)
    return best[1] + CUSHION_SECONDS if best is not None else None


def _nearer(best: tuple[int, float] | None, found: tuple[int, float], anchor: int) -> tuple[int, float]:
    if best is None or abs(found[0] - anchor) < abs(best[0] - anchor):
        return found
    return best


def _host_zone() -> tzinfo:
    return datetime.now().astimezone().tzinfo or UTC


def _resolve_zone(raw_tz: str | None, local: tzinfo | None) -> tzinfo | None:
    if not raw_tz:
        return local or _host_zone()
    canonical = _TZ_ALIASES.get(raw_tz.upper(), raw_tz)
    if canonical == "UTC":
        return UTC
    try:
        return ZoneInfo(canonical)
    except (ValueError, OSError, KeyError):
        return None


def _iso_all(text: str) -> list[tuple[int, float]]:
    out: list[tuple[int, float]] = []
    for m in _ISO.finditer(text):
        year, month, day, hour, minute, second, zone = m.groups()
        try:
            moment = datetime(int(year), int(month), int(day), int(hour), int(minute), int(second or 0), tzinfo=UTC)
            if zone and zone != "Z":
                sign = 1 if zone[0] == "+" else -1
                digits = zone[1:].replace(":", "")
                moment -= sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
            out.append((m.start(), moment.timestamp()))
        except (ValueError, OverflowError, OSError):
            continue
    return out


def _epoch_all(text: str) -> list[tuple[int, float]]:
    return [(m.start(), float(m.group(1))) for m in _EPOCH.finditer(text)]


def _relative_all(text: str, now: float) -> list[tuple[int, float]]:
    out: list[tuple[int, float]] = []
    for m in _RELATIVE.finditer(text):
        total = 0.0
        valid = True
        for amount, unit in _UNIT.findall(m.group("dur")):
            factor = _UNIT_SECONDS.get(unit.lower())
            if factor is None:
                valid = False
                break
            total += float(amount) * factor
        if valid and total > 0:
            out.append((m.start(), now + total))
    return out


def _relative(text: str, now: float) -> tuple[int, float] | None:
    found = _relative_all(text, now)
    return found[0] if found else None


def _disambiguate_dst(moment: datetime, now: float) -> float:
    t0 = moment.replace(fold=0).timestamp()
    t1 = moment.replace(fold=1).timestamp()
    if t0 == t1:
        return t0
    candidates = sorted(t for t in (t0, t1) if t > now)
    return candidates[0] if candidates else max(t0, t1)


def _clock_all(text: str, now: float, local: tzinfo | None) -> list[tuple[int, float]]:
    out: list[tuple[int, float]] = []
    for m in _CLOCK.finditer(text):
        ampm = (m.group("ampm") or "").lower()
        tz_token = m.group("tz") or m.group("tz_bare")
        if not ampm and not m.group("minute") and not tz_token:
            continue
        zone = _resolve_zone(tz_token, local)
        if zone is None:
            continue
        hour, minute = int(m.group("hour")), int(m.group("minute") or 0)
        if ampm == "pm" and hour < 12:
            hour += 12
        elif ampm == "am" and hour == 12:
            hour = 0
        if hour > 23 or minute > 59:
            continue
        here = datetime.fromtimestamp(now, zone)
        month = _MONTHS.get((m.group("month") or "")[:3].lower())
        try:
            if month:
                moment = here.replace(
                    month=month, day=int(m.group("day")), hour=hour, minute=minute, second=0, microsecond=0
                )
                if moment < here - timedelta(days=1):
                    moment = moment.replace(year=here.year + 1)
                ts = _disambiguate_dst(moment, now)
            else:
                moment = here.replace(hour=hour, minute=minute, second=0, microsecond=0)
                ts = _disambiguate_dst(moment, now)
                if ts <= now:
                    if now - ts <= 300:
                        out.append((m.start(), now))
                        continue
                    moment += timedelta(days=1)
                    ts = _disambiguate_dst(moment, now)
            out.append((m.start(), ts))
        except (ValueError, OverflowError, OSError):
            continue
    return out
