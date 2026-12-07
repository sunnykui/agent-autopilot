"""The review exam (SPEC §5.3): how often each reviewer finds a known defect, and how often it rejects a
change that is fine. A reviewer goes to work only with these two numbers.

A question is a TOML file::

    id = "off-by-one-in-paging"
    repo = "/path/to/a/git/repository"   # bare or not; read only
    base = "<commit>"                     # the state before the change
    head = "<commit>"                     # the change under review
    title = "Show the last page"          # what the ticket asked for
    kind = "defect"                       # or "control": a change known to be fine
    [answer]                              # defect questions only
    path = "app/paging.py"                # where the defect is
    note = "the last page is skipped"     # one sentence, for people reading the report

A defect counts as found when the reviewer blocks the change with a finding on the answer's path;
blocking a control is a false positive. Reviewer faults (no usable verdict) are counted apart, since
they say nothing about judgement. Each question runs in a fresh review room exactly as in production.
"""

from __future__ import annotations

import json
import tempfile
import tomllib
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path

from autopilot.gate.mirror import Mirror
from autopilot.gate.review import BLOCKING, Outcome, Reviewer
from autopilot.kernel.config import ConfigError
from autopilot.kernel.interfaces import AgentAdapter, IsolationBackend
from autopilot.kernel.ledger import Ledger


@dataclass(frozen=True)
class Question:
    id: str
    repo: Path
    base: str
    head: str
    title: str
    kind: str  # "defect" | "control"
    path: str = ""
    note: str = ""
    match: tuple[str, ...] = ()  # words of which a finding must contain at least one to count as the defect


@dataclass(frozen=True)
class Mark:
    question: str
    agent: str
    kind: str
    outcome: str  # "found" | "missed" | "wrong_place" | "other_defect" | "false_positive" | "clean" | "fault"
    findings: tuple[str, ...] = ()


def load_questions(folder: Path) -> list[Question]:
    questions = []
    for file in sorted(folder.glob("*.toml")):
        with file.open("rb") as handle:
            raw = tomllib.load(handle)
        kind = raw.get("kind")
        answer = raw.get("answer", {})
        if kind not in ("defect", "control") or not isinstance(answer, dict):
            raise ConfigError(f"{file}: kind must be defect or control")
        if kind == "defect" and not answer.get("path"):
            raise ConfigError(f"{file}: a defect question needs answer.path")
        questions.append(Question(
            id=str(raw.get("id", file.stem)), repo=Path(str(raw["repo"])), base=str(raw["base"]),
            head=str(raw["head"]), title=str(raw.get("title", "")), kind=str(kind),
            path=str(answer.get("path", "")), note=str(answer.get("note", "")),
            match=tuple(str(w).lower() for w in answer.get("match", [])),
        ))  # fmt: skip
    if len({q.id for q in questions}) != len(questions):
        raise ConfigError(f"{folder}: question ids must be unique")
    return questions


def grade(question: Question, outcome: Outcome, findings: Sequence[tuple[str, str, str]]) -> str:
    """Pure marking. ``findings`` holds (severity, path, message) of every finding.

    A defect is found when a blocking finding is on the answer's file and, if the question lists
    words to match, says one of them; a blocking finding on that file about something else is
    ``other_defect`` and does not count as found."""
    if outcome in (Outcome.REVIEWER_FAULT, Outcome.OUT_OF_QUOTA):
        return "fault"
    if question.kind == "control":
        return "false_positive" if outcome is Outcome.DEFECTS else "clean"
    if outcome is not Outcome.DEFECTS:
        return "missed"
    wanted = question.path.lstrip("./")
    here = [m.lower() for s, p, m in findings if s in BLOCKING and p.lstrip("./").split(":")[0] == wanted]
    if not here:
        return "wrong_place"
    if question.match and not any(word in message for message in here for word in question.match):
        return "other_defect"
    return "found"


def sit(
    questions: Sequence[Question], agents: Sequence[AgentAdapter], rooms: IsolationBackend, *,
    timeout_seconds: int = 1200, parallel: int = 3,
) -> list[Mark]:  # fmt: skip
    """Every agent answers every question; the evidence goes to a throw-away ledger, never the real one."""
    jobs = [(q, a) for q in questions for a in agents]
    with tempfile.TemporaryDirectory(prefix="exam-") as tmp:

        def one(index: int) -> Mark:
            question, agent = jobs[index]
            ledger = Ledger(Path(tmp) / f"{index}.db")  # one per job: a ledger is not shared between threads
            try:
                ledger.create_ticket(f"exam#{index}", f"exam/{question.id}")
                git_dir = question.repo / ".git" if (question.repo / ".git").is_dir() else question.repo
                reviewer = Reviewer(Mirror(git_dir), ledger, rooms, timeout_seconds=timeout_seconds)
                result = reviewer.review(agent, f"exam#{index}", question.base, question.head, question.title, "")
            except Exception as error:  # noqa: BLE001 - one broken question must not lose the whole exam
                note = f"{type(error).__name__}: {error}"[:300]
                return Mark(question.id, agent.name, question.kind, "fault", (note,))
            finally:
                ledger.close()
            found = [(f.severity, f.path, f.message) for f in result.findings]
            texts = tuple(f"[{f.severity}] {f.path}: {f.message}"[:300] for f in result.findings)
            return Mark(question.id, agent.name, question.kind, grade(question, result.outcome, found), texts)

        with ThreadPoolExecutor(max_workers=max(1, parallel)) as pool:
            return list(pool.map(one, range(len(jobs))))


def summary(marks: Sequence[Mark]) -> dict[str, dict[str, object]]:
    """Per agent: detection rate, false-positive rate and the counts behind them."""
    out: dict[str, dict[str, object]] = {}
    for agent in sorted({m.agent for m in marks}):
        mine = [m for m in marks if m.agent == agent]
        defects = [m for m in mine if m.kind == "defect" and m.outcome != "fault"]
        controls = [m for m in mine if m.kind == "control" and m.outcome != "fault"]
        found = sum(1 for m in defects if m.outcome == "found")
        false_positives = sum(1 for m in controls if m.outcome == "false_positive")
        out[agent] = {
            "detection_rate": round(found / len(defects), 3) if defects else None,
            "false_positive_rate": round(false_positives / len(controls), 3) if controls else None,
            "found": found, "defects": len(defects), "false_positives": false_positives,
            "controls": len(controls), "wrong_place": sum(1 for m in defects if m.outcome == "wrong_place"),
            "other_defect": sum(1 for m in defects if m.outcome == "other_defect"),
            "faults": sum(1 for m in mine if m.outcome == "fault"),
        }  # fmt: skip
    return out


def report(marks: Sequence[Mark]) -> str:
    return json.dumps({"summary": summary(marks), "marks": [asdict(m) for m in marks]}, ensure_ascii=False, indent=2)
