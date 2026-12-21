"""Rules for text the gate sends out under the owner's account."""

from __future__ import annotations

import re

_CLOSING = re.compile(
    r"\b(close[sd]?|fix(e[sd])?|resolve[sd]?)\b\s*:?\s*"
    r"(#\d+|GH-\d+|[\w.-]+/[\w.-]+#\d+|https?://\S+/(issues|pull)/\d+)",
    re.IGNORECASE,
)
_MARKER = re.compile(r"<!-- op:([0-9a-f]{32}) -->")


def closing_keyword(text: str) -> bool:
    return _CLOSING.search(text) is not None


def with_marker(body: str, op_id: str) -> str:
    """Tag a comment with its operation id."""
    return f"{body.replace('<!-- op:', '<!-- op :').rstrip()}\n\n<!-- op:{op_id} -->"


def marker_of(body: str) -> str | None:
    """The operation id a comment was sent under: its last tag."""
    found = _MARKER.findall(body)
    return found[-1] if found else None
