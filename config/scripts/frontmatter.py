"""Dependency-free YAML frontmatter parser for Skill, Rule, Agent, and Task-State files.

Supports the deterministic YAML subset used in Markdown frontmatter without third-party packages:
top-level ``key: value`` scalars (strings, single/double-quoted strings, booleans, integers),
folded or literal block scalars (``>``, ``>-``, ``|``, ``|-``), inline string lists (``[a, b]``),
and indented ``- item`` string lists. Rejects tabs, unclosed quotes, and malformed mappings.
"""

from __future__ import annotations

import json
import re

FrontmatterValue = str | int | bool | list[str] | None
FrontmatterMap = dict[str, FrontmatterValue]

_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):(?:\s+(.*)|\s*)$")


class FrontmatterError(ValueError):
    """Raised when a frontmatter block is missing or syntactically invalid."""


def _unquote(raw: str) -> str:
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        try:
            loaded = json.loads(raw)
        except json.JSONDecodeError as error:
            raise FrontmatterError(f"invalid double-quoted string: {error.msg}") from error
        if not isinstance(loaded, str):
            raise FrontmatterError("expected string literal")
        return loaded
    if len(raw) >= 2 and raw[0] == "'" and raw[-1] == "'":
        inner = raw[1:-1]
        # Single-quoted YAML escapes literal ' as ''.
        placeholder = "\x00"
        checked = inner.replace("''", placeholder)
        if "'" in checked:
            raise FrontmatterError("unescaped single quote in single-quoted scalar")
        return checked.replace(placeholder, "'")
    if raw and raw[0] in {'"', "'"}:
        raise FrontmatterError("unterminated quoted scalar")
    return raw


def _parse_inline_list(raw: str) -> list[str]:
    inner = raw[1:-1].strip()
    if not inner:
        return []
    items: list[str] = []
    current: list[str] = []
    quote: str | None = None
    escaped = False
    for ch in inner:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if quote == '"' and ch == "\\":
            current.append(ch)
            escaped = True
            continue
        if quote is not None:
            current.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in {'"', "'"}:
            quote = ch
            current.append(ch)
            continue
        if ch == ",":
            token = "".join(current).strip()
            if not token:
                raise FrontmatterError("empty item in inline list")
            items.append(_unquote(token))
            current = []
            continue
        current.append(ch)
    if quote is not None:
        raise FrontmatterError("unterminated quote in inline list")
    tail = "".join(current).strip()
    if tail:
        items.append(_unquote(tail))
    return items


def _strip_inline_comment(raw: str) -> str:
    quote: str | None = None
    escaped = False
    for idx, ch in enumerate(raw):
        if escaped:
            escaped = False
            continue
        if quote == '"' and ch == "\\":
            escaped = True
            continue
        if quote is not None:
            if ch == quote:
                quote = None
            continue
        if ch in {'"', "'"}:
            quote = ch
            continue
        if ch == "#" and (idx == 0 or raw[idx - 1].isspace()):
            return raw[:idx].rstrip()
    return raw.rstrip()


def _parse_scalar(raw: str) -> FrontmatterValue:
    cleaned = _strip_inline_comment(raw).strip()
    if not cleaned or cleaned in {"null", "~"}:
        return None
    if cleaned.startswith("[") and cleaned.endswith("]"):
        return _parse_inline_list(cleaned)
    if cleaned[0] in {'"', "'"}:
        return _unquote(cleaned)
    if cleaned in {"true", "True"}:
        return True
    if cleaned in {"false", "False"}:
        return False
    if re.fullmatch(r"-?\d+", cleaned):
        return int(cleaned)
    if ": " in cleaned:
        raise FrontmatterError(f"unquoted colon in scalar value: {cleaned!r}")
    return cleaned


def parse_yaml_mapping(block: str) -> FrontmatterMap:
    """Parse a YAML frontmatter body (without ``---`` fences) into a flat mapping."""
    lines = block.splitlines()
    result: FrontmatterMap = {}
    idx = 0
    total = len(lines)
    while idx < total:
        line = lines[idx]
        if "\t" in line:
            raise FrontmatterError(f"line {idx + 1}: tabs are not permitted in YAML frontmatter")
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        if line[0].isspace():
            raise FrontmatterError(f"line {idx + 1}: unexpected indentation")
        match = _KEY_RE.match(line)
        if not match:
            raise FrontmatterError(f"line {idx + 1}: expected 'key: value' mapping entry")
        key = match.group(1)
        rest = (match.group(2) or "").strip()
        rest_no_comment = _strip_inline_comment(rest).strip()
        if rest_no_comment in {">", ">-", "|", "|-"}:
            fold = rest_no_comment.startswith(">")
            strip_trailing = rest_no_comment.endswith("-")
            idx += 1
            chunks: list[str] = []
            indent: int | None = None
            while idx < total:
                sub = lines[idx]
                if "\t" in sub:
                    raise FrontmatterError(f"line {idx + 1}: tabs are not permitted in YAML frontmatter")
                if not sub.strip():
                    chunks.append("")
                    idx += 1
                    continue
                leading = len(sub) - len(sub.lstrip(" "))
                if leading == 0:
                    break
                if indent is None:
                    indent = leading
                if leading < indent:
                    raise FrontmatterError(f"line {idx + 1}: inconsistent block scalar indentation")
                chunks.append(sub[indent:])
                idx += 1
            if fold:
                paragraphs: list[str] = []
                buf: list[str] = []
                for chunk in chunks:
                    if chunk == "":
                        if buf:
                            paragraphs.append(" ".join(buf))
                            buf = []
                        paragraphs.append("")
                    else:
                        buf.append(chunk.strip())
                if buf:
                    paragraphs.append(" ".join(buf))
                text_val = "\n".join(paragraphs).strip("\n")
            else:
                text_val = "\n".join(chunks)
                if strip_trailing:
                    text_val = text_val.rstrip("\n")
            result[key] = text_val
            continue
        if rest_no_comment == "":
            idx += 1
            list_items: list[str] = []
            while idx < total:
                sub = lines[idx]
                if "\t" in sub:
                    raise FrontmatterError(f"line {idx + 1}: tabs are not permitted in YAML frontmatter")
                sub_strip = sub.strip()
                if not sub_strip or sub_strip.startswith("#"):
                    idx += 1
                    continue
                if not sub.startswith(" ") and not sub.startswith("-"):
                    break
                item_match = re.match(r"^\s*-\s+(.*)$", sub)
                if not item_match:
                    raise FrontmatterError(f"line {idx + 1}: expected '- item' under {key!r}")
                item_val = _parse_scalar(item_match.group(1))
                if item_val is None or isinstance(item_val, list):
                    raise FrontmatterError(f"line {idx + 1}: invalid list item under {key!r}")
                list_items.append(str(item_val))
                idx += 1
            result[key] = list_items if list_items else None
            continue
        result[key] = _parse_scalar(rest)
        idx += 1
    return result


def split_frontmatter(text: str) -> tuple[FrontmatterMap, str]:
    """Split a Markdown document into ``(frontmatter_dict, remaining_body)``."""
    if not text.startswith("---\n"):
        raise FrontmatterError("missing YAML frontmatter")
    end = text.find("\n---", 4)
    if end < 0:
        raise FrontmatterError("unterminated YAML frontmatter")
    after = end + 4
    if after < len(text) and text[after] not in {"\n", "\r"}:
        raise FrontmatterError("closing frontmatter fence must occupy its own line")
    mapping = parse_yaml_mapping(text[4:end])
    return mapping, text[after:]
