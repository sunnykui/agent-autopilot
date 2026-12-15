"""Telling a failure of the room from a failure of the writer (v1 lesson: diagnose before retrying).

A run that fails leaves text: an exception from the room, the end of a tool's output. This module reads that
text without any model and says two things about it:

* its class: a room that could not be set up, a full disk, the network, a rate limit, a login, a git hiccup,
  a tool that crashed, or unknown. Every class but ``UNKNOWN`` is the *environment's* trouble: it passes by
  itself, so the ticket waits for it (growing waits, its own budget) and the writer is never blamed;
* its signature: the last meaningful line with the parts that change between runs (numbers, hashes, paths,
  temporary names) taken out, so the same error recognises itself the next time.

It also reads the lines a writer may end its final message with (``NEEDS_HUMAN_DECISION: ...``,
``ENVIRONMENT: ...``, and ``DISPUTE: ...`` once per point of its feedback it says is wrong).
Nothing here acts on anything; the flow decides what to do with the answer.
"""

from __future__ import annotations

import enum
import hashlib
import re
from dataclasses import dataclass

EVIDENCE_CHARS = 600  # how much of a failure's end goes to the owner as evidence
SIGNAL_LINES = 3  # a writer's signal must be among the last this many non-empty lines of its message
SIGNAL_CHARS = 500  # the longest question or note taken from a signal line
DISPUTE_LINES = 12  # a writer's DISPUTE lines must be among the last this many non-empty lines of its message
DISPUTE_CHARS = 500  # the longest dispute taken from one line
MAX_DISPUTES = 5  # disputes taken from one message
# How long a ticket waits for the environment, by how many times it has waited for the same class already;
# after the last entry every wait is the last one. Seconds.
ENVIRONMENT_WAITS = (300, 600, 1200, 2400, 3600)
ENVIRONMENT_MAX_WAITS = 12  # waits per class (about nine hours in all) before the owner is asked


class FailureClass(enum.Enum):
    ROOM = "room"  # the sandbox could not be set up or died
    DISK = "disk"
    NETWORK = "network"
    RATE_LIMIT = "rate_limit"
    LOGIN = "login"
    GIT_TRANSIENT = "git_transient"
    TOOL_CRASH = "tool_crash"
    UNKNOWN = "unknown"

    @property
    def environment(self) -> bool:
        """The environment's trouble, not the writer's: it is waited out."""
        return self is not FailureClass.UNKNOWN


# First match wins, tried on the last lines of the failure only (never on a long log that merely mentions a word).
_RULES: tuple[tuple[FailureClass, re.Pattern[str]], ...] = (
    (FailureClass.DISK, re.compile(
        r"no space left on device|\bENOSPC\b|disk quota exceeded|disk (?:is )?full|write error: .*space", re.I)),
    (FailureClass.RATE_LIMIT, re.compile(
        r"rate.?limit|too many requests|(?:http|status|error|code)\W{0,3}(?:429|529)\b|secondary rate|usage limit|"
        r"overloaded_error", re.I)),
    (FailureClass.LOGIN, re.compile(
        r"not logged in|login (?:required|expired|is out)|authentication (?:failed|required)|bad credentials|"
        r"token (?:has )?expired|(?:http|status|error|code)\W{0,3}401\b|invalid api key|"
        r"please run .{0,20}login", re.I)),
    (FailureClass.GIT_TRANSIENT, re.compile(
        r"index\.lock|unable to access '|the remote end hung up|early eof|rpc failed|"
        r"could not read from remote|fatal: unable to (?:connect|look up)|"
        r"packfile .{0,40}(?:corrupt|truncated)", re.I)),
    (FailureClass.NETWORK, re.compile(
        r"temporary failure in name resolution|name or service not known|could not resolve host|getaddrinfo|"
        r"\bECONN(?:RESET|REFUSED|ABORTED)\b|\bETIMEDOUT\b|\bENOTFOUND\b|\bEAI_AGAIN\b|connection (?:reset|refused|"
        r"timed out|aborted)|network is unreachable|no route to host|tls handshake timeout|"
        r"\b50[234]\W{1,3}(?:bad gateway|service unavailable|gateway time-?out)|socket hang up|read timed out|"
        # A stream cut mid-answer (meme-sticker#1960: codex over HTTP/2): the next run gets a fresh connection.
        r"\bh2 protocol error|error reading a body from connection|\bbroken ?pipe\b|\bEPIPE\b|"
        r"stream (?:closed|disconnected|reset)\b|connection closed before message completed|"
        r"unexpected eof while reading", re.I)),
    (FailureClass.ROOM, re.compile(
        r"room command failed|\bbwrap\b|bubblewrap|landlock|"
        r"cannot (?:create|enter|set up) (?:the )?(?:room|sandbox|namespace)|"
        r"creating new namespace failed|unshare(?::| failed)|"
        r"failed to (?:start|create|enter) (?:the )?(?:room|container|sandbox|namespace)|"
        r"sandbox (?:failed|error|unavailable|could not)|"
        r"no (?:work|execution|review) room|room (?:did not|could not|is gone)|\bcgroup\b", re.I)),
    (FailureClass.TOOL_CRASH, re.compile(
        r"segmentation fault|core dumped|\bSIGSEGV\b|\bSIGKILL\b|killed by signal|out of memory|\bOOM\b|"
        r"cannot allocate memory|\bpanic: runtime error|bus error|illegal instruction|"
        r"exec runtime was replaced", re.I)),  # codex restarted its tool runtime under the run (meme-sticker#1846)
)

_DISPUTE = re.compile(r"^DISPUTE:[ \t]*(\S.*)$")
_FRAME = re.compile(r'^\s*(?:File ".*", line \d+|Traceback \(most recent call last\)|\^+\s*$|~+\^*~*\s*$)')
_SIGNAL = re.compile(r"^(NEEDS_HUMAN_DECISION|ENVIRONMENT):[ \t]*(\S.*)$")
# A signal line whose text says there is none (a writer that fills in the form anyway).
# "There is nothing to ask", however it is put: "none.", "None needed", "No human decision needed", "Not applicable",
# "N/A — ...", "无需". Followed by an end, a punctuation mark or a dash; a real question is never only these words.
_NEED = r"(needed|required|necessary|applicable|to\s+ask|to\s+report|here)"
_NO_SIGNAL = re.compile(
    r"(?i)^[`*_\s]*("
    r"(none|nothing|n/?a)(\s+(is\s+|are\s+)?" + _NEED + r")?"
    r"|not\s+" + _NEED +
    r"|no(\s+(human|owner|product|further|other))?(\s+(decision|question|input|choice)s?)?"
    r"(\s+(is|are))?(\s+" + _NEED + r")?"
    r"|无需?|没有|不需要"
    r")[`*_\s]*([.。,，:;!！—–-]|$)"
)


def tail_lines(text: str, limit: int = 6) -> list[str]:
    """The last ``limit`` lines a person would call the error: not blank, not a traceback frame."""
    picked: list[str] = []
    for line in reversed(str(text or "").splitlines()):
        stripped = line.strip()
        if not stripped or _FRAME.match(line):
            continue
        picked.append(stripped)
        if len(picked) >= limit:
            break
    return picked[::-1]


# A request the model refuses for what it is (too long, malformed): it fails the same way every time, even when the
# CLI words it as a cut stream ("stream disconnected before completion: ... exceeds the context window").
_REFUSED_REQUEST = re.compile(
    r"context.?window|context.?length|maximum context|exceeds|invalid_request|input_too_large|"
    r"too long|too many tokens",
    re.I,
)


# The model an agent is configured with cannot be used: withdrawn, renamed, or not open to this account. Not the
# environment's (it fails the same way every time) and not the work's: the agent's configuration (2026-12-11: the
# codex family went down at once when gpt-6.2-sol was withdrawn for ChatGPT accounts). "Model metadata for X not
# found" is no such line: codex warns so and then completes the run with fallback metadata. Only words that say it is
# for good: "not available" or "unknown ... for now" pass by themselves.
_MODEL_UNAVAILABLE = re.compile(
    r"\bmodel\b[^\n]{0,80}?(?:\bnot supported|\bdoes not exist|\bhas been (?:deprecated|removed|retired))"
    r"|\b(?:no|not have|lacks?) access to (?:the )?model\b|\bmodel_not_found\b|\bunsupported model\b",
    re.I,
)
_QUOTED = re.compile(r"['`\"]([^'`\"\s]{1,80})['`\"]")
_MODEL_WORD = re.compile(r"\bmodel\b\W{1,3}([\w.:/-]*\d[\w.:/-]*)", re.I)


def model_unavailable(text: str) -> str | None:
    """The model a CLI says it cannot use (``""`` when it names none), or ``None`` for any other failure. Read from
    the end of the text only, like ``classify``."""
    for line in reversed(tail_lines(text)):
        if _MODEL_UNAVAILABLE.search(line):
            # A quoted name with a digit in it (model names carry versions; JSON keys do not), else the word after
            # "model".
            quoted = [m.group(1) for m in _QUOTED.finditer(line) if any(c.isdigit() for c in m.group(1))]
            named = _MODEL_WORD.search(line)
            return quoted[0] if quoted else named.group(1) if named else ""
    return None


def classify(text: str) -> FailureClass:
    """The class of a failure from the end of its text (no model, no network)."""
    tail = "\n".join(tail_lines(text))
    for kind, pattern in _RULES:
        if pattern.search(tail):
            if kind in (FailureClass.NETWORK, FailureClass.ROOM) and _REFUSED_REQUEST.search(tail):
                continue  # not a transient network/room fault: the same request fails again
            return kind
    return FailureClass.UNKNOWN


def signature_of(text: str) -> str:
    """A short stable id of a failure: its last meaningful line without the parts that change between runs."""
    lines = tail_lines(text, 1)
    line = lines[0].lower() if lines else ""
    line = re.sub(r"\b[0-9a-f]{7,64}\b", "<hex>", line)  # commit ids, digests
    line = re.sub(r"(?:[a-z]:)?(?:/[\w.@+~-]+){2,}", "<path>", line)  # absolute paths (temporary directories)
    line = re.sub(r"\b(?:tmp|temp)[\w.-]*\b", "<tmp>", line)  # temporary names left over
    line = re.sub(r"\d+", "<n>", line)
    line = re.sub(r"\s+", " ", line).strip()
    return hashlib.sha1(line.encode("utf-8")).hexdigest()[:12]  # noqa: S324 - an id, not a secret


def evidence(text: str) -> str:
    """The end of a failure as the owner reads it: bounded, one line per line, no control characters."""
    kept = "\n".join(tail_lines(text, 8))
    kept = "".join(ch if ch == "\n" or ch >= " " and ch != "\x7f" else " " for ch in kept)
    return kept[-EVIDENCE_CHARS:]


def wait_seconds(waits_so_far: int) -> int:
    """How long the next environment wait is, after ``waits_so_far`` earlier ones of the same class."""
    return ENVIRONMENT_WAITS[min(max(waits_so_far, 0), len(ENVIRONMENT_WAITS) - 1)]


@dataclass(frozen=True)
class Signal:
    """A line the writer ended its final message with."""

    kind: str  # "NEEDS_HUMAN_DECISION" or "ENVIRONMENT"
    text: str


def writer_signal(final_text: str) -> Signal | None:
    """The writer's signal: only a line of its own, among the last few lines of its message, exactly spelled;
    the last such line counts; the text is cut to ``SIGNAL_CHARS``. A word in the middle of a sentence is none."""
    lines = [line.strip() for line in str(final_text or "").splitlines() if line.strip()]
    for line in reversed(lines[-SIGNAL_LINES:]):
        found = _SIGNAL.match(line)
        if found:
            text = found.group(2).strip()
            if _NO_SIGNAL.match(text) and "?" not in text and "？" not in text:  # a question is never "none"
                return None  # "NEEDS_HUMAN_DECISION: none." says there is nothing to ask
            return Signal(found.group(1), text[:SIGNAL_CHARS])
    return None


def environment_class(note: str) -> FailureClass:
    """What the writer meant by ``ENVIRONMENT: note``: its class when the text names one, else the room."""
    found = classify(note)
    return found if found.environment else FailureClass.ROOM



ASSUMPTION_LINES = 12  # where they are looked for: the last lines of the writer's message
MAX_ASSUMPTIONS = 3
_ASSUMPTION = re.compile(r"^ASSUMPTION:[ \t]*(\S.*)$")


def writer_assumptions(final_text: str) -> list[str]:
    """The choices the writer says it made itself (``ASSUMPTION: <choice> - <why>``, option
    autonomy.decide_ambiguities): lines of their own among the last ``ASSUMPTION_LINES``, at most
    ``MAX_ASSUMPTIONS``, each cut to ``SIGNAL_CHARS``. Never a reason to stop; the gate makes them safe to show."""
    lines = [line.strip() for line in str(final_text or "").splitlines() if line.strip()]
    found = [m.group(1).strip()[:SIGNAL_CHARS] for m in map(_ASSUMPTION.match, lines[-ASSUMPTION_LINES:]) if m]
    return found[:MAX_ASSUMPTIONS]


def writer_disputes(final_text: str) -> list[str]:
    """The points of its feedback the writer says are wrong: each a line of its own (``DISPUTE: <point> - <why>``)
    among the last ``DISPUTE_LINES`` lines of its message, in the order written; at most ``MAX_DISPUTES``."""
    lines = [line.strip() for line in str(final_text or "").splitlines() if line.strip()]
    found = [m.group(1).strip()[:DISPUTE_CHARS] for m in map(_DISPUTE.match, lines[-DISPUTE_LINES:]) if m]
    return found[:MAX_DISPUTES]
