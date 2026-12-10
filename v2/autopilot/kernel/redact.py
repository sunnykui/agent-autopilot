"""Credential masking for every text that leaves the gate: notices, comments, reports.

One function, :func:`redact`. The gate writes its own texts, but they carry error messages, file names and
agent output that may have picked up a credential on the way; whatever reaches a person, a code host or a
chat channel goes through here first. Masking is blunt on purpose: a false positive costs a few characters
of an error message, a miss costs a credential.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from autopilot.kernel.interfaces import Notice, Notifier

MASK = "[redacted]"

# Shapes of well-known credentials, for finding them in a patch (the write executor refuses a patch that adds
# one). Tight enough that ordinary code does not match; a finding never echoes the matched text.
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("cloud access key id", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("forge token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("chat token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
    ("model api key", re.compile(r"\bsk-(ant-)?[A-Za-z0-9_-]{40,}\b")),
    ("google access token", re.compile(r"\bya29\.[A-Za-z0-9_-]{20,}")),  # the agy rooms' token shape
    ("google api key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("url with credentials", re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]*:[^/\s@]{3,}@")),
)

# What is masked in outgoing text: looser than the shapes above (a truncated token is still a token).
_MASKED: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
    re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{12,}\b"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})\b"),
    re.compile(r"\bxox[a-z]?-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{12,}\b"),
    re.compile(r"\bwhsec_[A-Za-z0-9]{12,}\b"),
    re.compile(r"\bya29\.[A-Za-z0-9._-]{10,}"),  # a Google access token
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}"),  # a Google API key
    re.compile(r"(?<![A-Za-z0-9])1//[0-9A-Za-z_-]{20,}"),  # a Google refresh token
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"),  # a signed web token
    re.compile(r"(?<=://)[^/\s:@]*:[^/\s@]+(?=@)"),  # user:password in a URL (the user may be empty)
)
# "Authorization: Basic abc", "Authorization: ApiKey abc", {"Authorization": "Bearer abc"}: the header's whole
# value, whatever the scheme (2026-12-09: a JSON header and a scheme other than bearer/basic/token kept theirs).
_HEADER = re.compile(
    r"(?i)\b(authorization|proxy-authorization)(\\?[\"']?\s*[:=]\s*)\\?[\"']?(?:[A-Za-z][A-Za-z0-9_-]*\s+)?[^\s'\",;\\]+"
)
# "Cookie: sid=abc; other=def", "Set-Cookie: ...": the rest of the header line.
_COOKIE = re.compile(r"(?i)\b(cookie|set-cookie)(\\?[\"']?\s*:\s*)\\?[\"']?[^\n\"'\\]+")
_BEARER = re.compile(r"(?i)\b(bearer)(\s+)[A-Za-z0-9._~+/=-]{8,}")
# "password=hunter2", "api_key: abc", {"password": "abc"} (also JSON inside a JSON string): the name stays, the
# value goes.
_ASSIGNED = re.compile(
    r"(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|master[_-]?key|credential)"
    r"[A-Za-z0-9_.-]*)(\\?[\"']?\s*[=:]\s*)(?:\\?\"[^\"\n]*\"|'[^'\n]*'|[^\s'\",;&]+)"
)


def redact(text: str) -> str:
    """``text`` with anything that looks like a credential masked."""
    out = str(text or "")
    for pattern in _MASKED:
        out = pattern.sub(MASK, out)
    out = _HEADER.sub(lambda m: f"{m.group(1)}{m.group(2)}{MASK}", out)
    out = _COOKIE.sub(lambda m: f"{m.group(1)}{m.group(2)}{MASK}", out)
    out = _BEARER.sub(lambda m: f"{m.group(1)}{m.group(2)}{MASK}", out)
    return _ASSIGNED.sub(lambda m: f"{m.group(1)}{m.group(2)}{MASK}", out)


@dataclass
class RedactingNotifier:
    """Stands in front of a channel: the notice is masked before the channel sees it."""

    inner: Notifier
    name: str = "redacting"

    def notify(self, notice: Notice) -> None:
        self.inner.notify(Notice(notice.dedupe_key, redact(notice.title), redact(notice.body), notice.urgent,
                                 html=redact(notice.html)))  # fmt: skip
