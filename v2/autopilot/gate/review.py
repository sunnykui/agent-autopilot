"""Independent review in the review room (SPEC §5.1 condition 2, §5.3).

The reviewer sees a snapshot of the candidate (read-only task) and the change
as text. The issue's own text is passed as reference data, never as
instructions. The verdict is the reviewer's last JSON object; anything else is
a reviewer fault, which is recorded apart from code defects and does not use
up a review round.
"""

from __future__ import annotations

import enum
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from autopilot.gate.checklist import Entry, questions
from autopilot.gate.mirror import Mirror
from autopilot.gate.rooms import stage_snapshot
from autopilot.kernel.interfaces import (
    AgentAdapter,
    Budget,
    EndReason,
    IsolationBackend,
    LoginUnavailable,
    Role,
    TaskPackage,
)
from autopilot.kernel.ledger import EventKind, Ledger, Verdict

REVIEW = "review"
BLOCKING = frozenset({"high", "medium"})  # SPEC §5.3: medium blocks until the review exam says otherwise

PROMPT = """You are an independent code reviewer. The repository in your working directory is the
candidate after the change. Do not modify any file.

Ticket: {title}

The change under review (base {base} -> candidate {head}):

{fence}diff
{diff}
{fence}

Check, in this order: does the change do what the ticket asks; is it correct for the inputs the
program will really get (errors, concurrency, data invariants); do the tests really test the change
(assertions that would fail without it); does it touch anything outside the ticket's scope; any
security problem. Report every instance of a problem class, not just the first.

Judge the change against the ticket and the conventions of the code around it. Severity:
- high: for realistic inputs the change does not do what the ticket asks, breaks existing behaviour,
  loses or corrupts data, or opens a security hole.
- medium: a real defect a careful maintainer would not merge: a wrong result for a realistic input,
  an error that is hidden, tests that would pass without the change, complexity the ticket does not
  need that makes the code harder to maintain.
- low: everything else, including inputs and conditions outside what the ticket and the surrounding
  code handle, unless the ticket is about them: extreme or special float values, values near type
  limits; files, permissions or database objects changed by someone else while the program runs;
  unusual file names or encodings; text in other writing systems, emoji and grapheme-cluster
  splitting, Unicode normalization and case-folding corner cases (a ticket about plain words is not
  about these). Also low: a weakness the neighbouring code already has and the
  change merely shares, style, naming and alternatives.
Every high or medium finding names a concrete input or scenario and what goes wrong.
When the ticket states acceptance criteria, they define what the change must do: a case they allow or
leave out (a size range, a device, a fallback they permit) is at most low, and a high or medium finding
that says the ticket is not met quotes the criterion it breaks. A claim about what a compiler, type
checker, linter or test run reports is at most low unless you ran it here: the gate runs those itself.
{questions}
End your answer with exactly one JSON object and nothing after it:
{{"verdict": "pass" | "fail", "findings": [{{"severity": "high" | "medium" | "low",
  "category": {categories}, "path": "...", "message": "..."}}]}}
Use "fail" if there is any high or medium finding.
"""


class Outcome(enum.Enum):
    PASSED = "passed"
    DEFECTS = "defects"  # code problems: uses up a round, goes back to the writer
    REVIEWER_FAULT = "reviewer_fault"  # the reviewer itself failed: does not use up a round


@dataclass(frozen=True)
class Finding:
    severity: str
    path: str
    message: str
    category: str = "other"


@dataclass(frozen=True)
class ReviewResult:
    outcome: Outcome
    family: str
    findings: tuple[Finding, ...] = ()
    note: str = ""


SEVERITIES = frozenset({"high", "medium", "low"})
# What a finding is about. The retrospective learns from these, never from the reviewer's own words.
CATEGORIES = ("correctness", "tests", "scope", "edge_cases", "complexity", "security", "other")


def fence_for(text: str) -> str:
    """A code fence longer than any run of backticks in ``text``, so the text cannot close it."""
    longest = max((len(m.group()) for m in re.finditer(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def parse_verdict(text: str) -> tuple[str, tuple[Finding, ...]] | None:
    """The JSON object that ends the answer, if it follows the schema exactly; otherwise ``None``.

    Only the very end counts: an example verdict quoted earlier, or a verdict followed by more text,
    is not a verdict. A malformed object is a reviewer fault, never a pass.
    """
    parsed = parse_answer(text, {})
    return None if parsed is None else parsed[:2]


Answers = dict[str, dict[str, object]]


def extract_final_json(text: str) -> object | None:
    """The JSON value the answer ends with (a closing code fence allowed), or ``None``."""
    tail = text.rstrip()
    if tail.endswith("```"):
        tail = tail[:-3].rstrip()
    for start in [m.start() for m in re.finditer(r"\{", tail)][::-1]:
        try:
            value, end = json.JSONDecoder().raw_decode(tail, start)
        except json.JSONDecodeError:
            continue
        if end == len(tail):
            return value  # type: ignore[no-any-return]
    return None


def parse_answer(text: str, required: Mapping[str, str]) -> tuple[str, tuple[Finding, ...], Answers] | None:
    """As ``parse_verdict``; when checklist questions were asked (``required``: id -> category), the verdict
    must answer every one of them under "checklist", and nothing else, and an answer that reports a problem
    needs a high or medium finding of that category (so the review fails): otherwise it is a reviewer fault,
    never a pass."""
    value = extract_final_json(text)
    if value is not None:
        if not isinstance(value, dict):
            return None
        answers = _answers_of(value.pop("checklist", None), required)
        verdict = _verdict_of(value)
        if verdict is None or answers is None:
            return None
        found = {f.category for f in verdict[1] if f.severity in BLOCKING}
        if any(a["problem"] and required[key] not in found for key, a in answers.items()):
            return None  # a problem said in passing (or as a low finding), with nothing that blocks
        return (*verdict, answers)
    return None


def _answers_of(raw: object, required: Mapping[str, str]) -> Answers | None:
    if not required:
        return {} if raw is None else None
    if not isinstance(raw, dict) or set(raw) != set(required):
        return None
    out: Answers = {}
    for key, answer in raw.items():
        if not isinstance(answer, dict) or not isinstance(answer.get("problem"), bool):
            return None
        note = answer.get("note")
        if not isinstance(note, str) or not note.strip():
            return None
        out[key] = {"problem": answer["problem"], "note": note[:500]}
    return out


def _verdict_of(value: object) -> tuple[str, tuple[Finding, ...]] | None:
    if not isinstance(value, dict) or set(value) != {"verdict", "findings"}:
        return None
    verdict, items = value["verdict"], value["findings"]
    if verdict not in ("pass", "fail") or not isinstance(items, list):
        return None
    findings = []
    for item in items:
        if not isinstance(item, dict) or not {"severity", "path", "message"} <= set(item):
            return None
        severity, path, message = item["severity"], item["path"], item["message"]
        if not all(isinstance(x, str) for x in (severity, path, message)) or severity not in SEVERITIES:
            return None  # checked as text first: a list or object here is malformed, never a crash
        category = item.get("category", "other")
        known = isinstance(category, str) and category in CATEGORIES
        findings.append(Finding(severity, path, message[:2000], category if known else "other"))
    if verdict == "fail" and not any(f.severity in BLOCKING for f in findings):
        return None  # a rejection with nothing blocking gives the writer nothing to act on
    return verdict, tuple(findings)


INCREMENTAL_NOTE = """This is a follow-up review. An earlier version of this change was reviewed and passed. The base
branch has moved since and was merged into the change by the gate; the diff below is only what that
changed in the files of this change. Judge whether the update broke the change or its tests, and whether
the change still does what the ticket asks on the new base; what was reviewed before is not reviewed again.

"""


@dataclass
class Reviewer:
    mirror: Mirror
    ledger: Ledger
    rooms: IsolationBackend
    timeout_seconds: int = 1200
    max_diff_bytes: int = 400_000
    snapshot_bytes: int = 200_000_000

    def review(
        self, agent: AgentAdapter, ticket_id: str, base: str, head: str, title: str, issue_text: str,
        checklist: Sequence[Entry] = (), delta: tuple[str, str] | None = None,
    ) -> ReviewResult:  # fmt: skip
        """``delta`` (two tree-ish ids): an incremental review of just what changed between them (SPEC §5.1,
        keeping up with the base); the evidence is marked so that it does not count as a review round."""
        family = agent.capabilities().family
        diff = self.mirror.diff(*(delta or (base, head)), max_bytes=self.max_diff_bytes)
        prompt = (INCREMENTAL_NOTE if delta else "") + PROMPT.format(
            title=title.replace("\n", " ")[:300],
            base=(delta[0] if delta else base)[:12],
            head=head[:12],
            diff=diff,
            fence=fence_for(diff),
            categories=" | ".join(f'"{c}"' for c in CATEGORIES),
            questions=questions(checklist),
        )
        room = self.rooms.open(Role.REVIEW)
        try:
            stage_snapshot(room, self.mirror.snapshot(self.mirror.tree_of(head), max_bytes=self.snapshot_bytes))
            result = agent.run(
                room,
                TaskPackage(ticket_id, prompt, hints=(f"The ticket as filed:\n{issue_text}",), read_only=True),
                Budget(self.timeout_seconds),
            )
        finally:
            room.close()
        self.ledger.record(
            EventKind.COST,
            ticket_id,
            {"stage": REVIEW, "agent": agent.name, "tokens": result.usage.total_tokens, "usd": result.usage.cost_usd},
        )
        if result.end_reason is EndReason.NOT_LOGGED_IN:
            # The login ran out during the review: a wait for the renewed login, not a fault of the reviewer.
            raise LoginUnavailable(f"{agent.name}: the login ran out during the review")
        asked = {e.id: e.category for e in checklist}
        parsed = parse_answer(result.final_text, asked) if result.end_reason is EndReason.COMPLETED else None
        if parsed is None:
            missing = "no verdict (or a checklist question left unanswered)" if asked else "no verdict in the answer"
            note = f"{result.end_reason.value}: {result.detail or missing}"[:500]
            fault = {"gate": REVIEW, "decision": "reviewer_fault", "family": family, "note": note}
            self.ledger.record(EventKind.GATE_DECISION, ticket_id, fault)
            return ReviewResult(Outcome.REVIEWER_FAULT, family, note=note)
        verdict, findings, answers = parsed
        blocking = [f for f in findings if f.severity in BLOCKING]
        passed = verdict == "pass" and not blocking
        self.ledger.record_evidence(
            ticket_id,
            REVIEW,
            head,
            Verdict.PASS if passed else Verdict.FAIL,
            family=family,
            # Blocking findings first, so the ones kept are the ones that count (checklist blocks, hits).
            detail={"findings": [f.__dict__ for f in sorted(findings, key=lambda f: f.severity not in BLOCKING)][:50],
                    "agent": agent.name,
                    **({"incremental": True} if delta else {}),
                    **({"checklist": answers} if answers else {})},  # fmt: skip
        )
        return ReviewResult(Outcome.PASSED if passed else Outcome.DEFECTS, family, findings)
