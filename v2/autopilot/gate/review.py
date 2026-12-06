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
from dataclasses import dataclass

from autopilot.gate.mirror import Mirror
from autopilot.gate.rooms import stage_snapshot
from autopilot.kernel.interfaces import AgentAdapter, Budget, EndReason, IsolationBackend, Role, TaskPackage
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
  unusual file names or encodings. Also low: a weakness the neighbouring code already has and the
  change merely shares, style, naming and alternatives.
Every high or medium finding names a concrete input or scenario and what goes wrong.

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
    tail = text.rstrip()
    if tail.endswith("```"):
        tail = tail[:-3].rstrip()
    for start in [m.start() for m in re.finditer(r"\{", tail)][::-1]:
        try:
            value, end = json.JSONDecoder().raw_decode(tail, start)
        except json.JSONDecodeError:
            continue
        if end != len(tail):
            continue
        return _verdict_of(value)
    return None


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
        if severity not in SEVERITIES or not isinstance(path, str) or not isinstance(message, str):
            return None
        category = item.get("category", "other")
        findings.append(Finding(severity, path, message[:2000], category if category in CATEGORIES else "other"))
    if verdict == "fail" and not any(f.severity in BLOCKING for f in findings):
        return None  # a rejection with nothing blocking gives the writer nothing to act on
    return verdict, tuple(findings)


@dataclass
class Reviewer:
    mirror: Mirror
    ledger: Ledger
    rooms: IsolationBackend
    timeout_seconds: int = 1200
    max_diff_bytes: int = 400_000
    snapshot_bytes: int = 200_000_000

    def review(
        self, agent: AgentAdapter, ticket_id: str, base: str, head: str, title: str, issue_text: str
    ) -> ReviewResult:
        family = agent.capabilities().family
        diff = self.mirror.diff(base, head, max_bytes=self.max_diff_bytes)
        prompt = PROMPT.format(
            title=title.replace("\n", " ")[:300],
            base=base[:12],
            head=head[:12],
            diff=diff,
            fence=fence_for(diff),
            categories=" | ".join(f'"{c}"' for c in CATEGORIES),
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
        parsed = parse_verdict(result.final_text) if result.end_reason is EndReason.COMPLETED else None
        if parsed is None:
            note = f"{result.end_reason.value}: {result.detail or 'no verdict in the answer'}"[:500]
            fault = {"gate": REVIEW, "decision": "reviewer_fault", "family": family, "note": note}
            self.ledger.record(EventKind.GATE_DECISION, ticket_id, fault)
            return ReviewResult(Outcome.REVIEWER_FAULT, family, note=note)
        verdict, findings = parsed
        blocking = [f for f in findings if f.severity in BLOCKING]
        passed = verdict == "pass" and not blocking
        self.ledger.record_evidence(
            ticket_id,
            REVIEW,
            head,
            Verdict.PASS if passed else Verdict.FAIL,
            family=family,
            detail={"findings": [f.__dict__ for f in findings][:50], "agent": agent.name},
        )
        return ReviewResult(Outcome.PASSED if passed else Outcome.DEFECTS, family, findings)
