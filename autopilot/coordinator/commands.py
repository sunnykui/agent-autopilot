"""Parse the owner envelope only. Links and cited text are never a control channel."""

from __future__ import annotations

import re

_TASK = re.compile(r"(?<![A-Za-z0-9])S-(\d{6,12})(?!\d)", re.I)
_EDIT = re.compile(r"^(?:改(?:为|成|一下|主意)?|只(?:要|给|需|看)|补(?:充)?|追加|变更|更正|别动|先别|不要|仅|revise\b)")
_ACTIONS = {
    "暂停": "pause",
    "先停": "pause",
    "停一下": "pause",
    "先停一下": "pause",
    "停": "pause",
    "全部暂停": "all",
    "都停": "all",
    "取消": "cancel",
    "继续": "resume",
    "恢复": "resume",
    "最近任务": "list",
    "最近": "list",
    "进度": "status",
    "查询": "status",
    "状态": "status",
    "全文": "read",
    "取回": "read",
    "查看全文": "read",
    "直接可用": "rate",
    "修改后用": "rate",
    "重做完成": "rate",
    "未完成": "rate",
}


def ref(number: int) -> str:
    return f"S-{number:06d}"


def number(task: str) -> int:
    match = _TASK.fullmatch(task)
    if not match:
        raise ValueError("invalid task")
    return int(match[1])


def command(text: str, linked: bool) -> tuple[str, str, set[int]]:
    text = text.strip()
    if text.startswith("新建 ") and not linked:
        return "", text[3:].strip(), set()
    # Only the command line can address a task. Keep pasted continuations
    # explicitly marked as material when appending to the revision history.
    lines = text.splitlines()
    if len(lines) > 1:
        action, head, ids = command(lines[0], linked)
        if not action:
            return "", text, set()
        if action == "edit":
            return action, "\n".join([head, *("补充 " + line for line in lines[1:] if line.strip())]), ids
        if action in ("cancel", "pause", "all"):
            return action, head, ids
        raise ValueError("one control per message")
    trimmed = text.strip(" ，,。:：\t\n！!")
    # A task number is a reference only at a command boundary.
    explicit = re.match(r"^(S-\d{6,12})(?:$|[ ，,。:：\t\n！!])", trimmed, re.I)
    tail = trimmed[explicit.end() :].lstrip(" ，,。:：\t！!") if explicit else trimmed
    if tail.startswith(("补充", "补文", "追加")):
        return "edit", tail, {number(explicit[1])} if explicit else set()
    words = _TASK.sub("", trimmed).strip(" ，,。:：\t\n！!")
    action = _ACTIONS.get(words, "")
    if not explicit and not action and not _EDIT.match(trimmed):
        return ("edit" if linked else ""), text, set()
    found = {int(x) for x in _TASK.findall(trimmed)}
    if not action:
        action = "edit"
    return action, words, found
