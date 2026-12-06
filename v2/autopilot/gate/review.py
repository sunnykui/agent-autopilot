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

```diff
{diff}
```

Check, in this order: does the change do what the ticket asks; is it correct (edge cases, errors,
concurrency, data invariants); do the tests really test the change (assertions that would fail
without it); does it touch anything outside the ticket's scope; any security problem.
Report every instance of a problem class, not just the first.

End your answer with exactly one JSON object and nothing after it:
{{"verdict": "pass" | "fail", "findings": [{{"severity": "high" | "medium" | "low", "path": "...", "message": "..."}}]}}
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


@dataclass(frozen=True)
class ReviewResult:
    outcome: Outcome
    family: str
    findings: tuple[Finding, ...] = ()
    note: str = ""


def parse_verdict(text: str) -> tuple[str, tuple[Finding, ...]] | None:
    """The last JSON object with a verdict, or ``None`` if there is none."""
    for start in [m.start() for m in re.finditer(r"\{", text)][::-1]:
        try:
            value, _ = json.JSONDecoder().raw_decode(text[start:])
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict) and value.get("verdict") in ("pass", "fail"):
            findings = []
            for item in value.get("findings", []) if isinstance(value.get("findings"), list) else []:
                if isinstance(item, dict):
                    severity = str(item.get("severity", "")).lower()
                    findings.append(Finding(severity, str(item.get("path", "")), str(item.get("message", ""))[:2000]))
            return str(value["verdict"]), tuple(findings)
    return None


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
        prompt = PROMPT.format(
            title=title.replace("\n", " ")[:300],
            base=base[:12],
            head=head[:12],
            diff=self.mirror.diff(base, head, max_bytes=self.max_diff_bytes),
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
