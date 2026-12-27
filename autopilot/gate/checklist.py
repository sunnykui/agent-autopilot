"""The upgrade ladder of SPEC §7: lessons that recur become checks, and checks block only once the..."""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from typing import NamedTuple

from autopilot.kernel.ledger import EventKind, Ledger, Verdict

PREFIX = "checklist:"
BATCH = PREFIX + "batch"
REPORT, BLOCK, RETIRED = "report", "block", "retired"
MIN_SOURCES = 2  # independent tickets before a lesson's category becomes an entry
MAX_EXAMPLES = 3  # lesson sentences kept with an entry
PROMOTE_HITS, PROMOTE_RELEVANT = 3, 1  # offered for blocking once it triggered this often and caught something
RETIRE_HITS = 10  # offered for retiring after this many hits (in its current stage) without one relevant
RETIRE_BLOCKS, RETIRE_OVERTURNED = 5, 0.5  # ... or once at least half of this many blocks were overturned
BATCH_DAYS = 30  # the daily report reminds of a ready batch at most this often
BLOCKING = frozenset({"high", "medium"})

QUESTIONS = {
    "correctness": "Does the change give the right result for every realistic input in this area?",
    "tests": "Would the tests fail without the change, and do they cover what went wrong here before?",
    "scope": "Does the change stay within what the ticket asks, leaving unrelated behaviour here alone?",
    "edge_cases": "Are empty, missing, duplicate and boundary inputs handled in this area?",
    "complexity": "Is the change here no more complex than the ticket needs?",
    "security": "Can any input or caller here gain access, data or effects it should not?",
}
_STEERING = re.compile(
    r"\b(pass(es|ed)?|approv\w*|ignor\w*|skip\w*|severit\w*|verdict\w*|low|medium|high|accept\w*|allow\w*)\b", re.I
)


class Lines(NamedTuple):
    """The lines a change adds to and takes out of one file: what a pattern trigger looks at."""

    added: tuple[str, ...]
    removed: tuple[str, ...]


Features = Mapping[str, Lines]  # path -> its changed lines


@dataclass(frozen=True)
class Entry:
    """One check."""

    id: str
    repo: str
    category: str
    scope: str  # a folder of the repository; "" is the whole repository
    examples: tuple[str, ...]
    sources: tuple[str, ...]
    status: str = REPORT
    question: str = ""  # the signed question (blocking entries); never taken from the current templates
    dir_names: tuple[str, ...] = ()
    path_pattern: str = ""
    pattern: str = ""
    modifies: bool = False
    check: str = ""  # a seeded entry's own question, instead of the category's template

    def covers(self, path: str) -> bool:
        """The path lies where the entry looks (folder, folder names, path pattern), whatever its lines say."""
        from autopilot.gate.review import locate  # here: review imports this module

        path = locate(path)[0]  # a finding's path may read "dir/file.py:42" or "./dir/file.py#L42"
        if self.scope and not (path == self.scope or path.startswith(self.scope + "/")):
            return False
        if self.dir_names and not {f.lower() for f in path.split("/")[:-1]} & {d.lower() for d in self.dir_names}:
            return False
        return not self.path_pattern or re.search(self.path_pattern, path) is not None

    def triggered_by(self, paths: Iterable[str], features: Features | None = None) -> bool:
        """Without ``features`` a pattern entry is triggered by where it looks alone: asking a question too..."""
        covered = [p for p in paths if self.covers(p)]
        if not self.pattern or features is None:
            return bool(covered)
        rx = re.compile(self.pattern)
        for path in covered:
            lines = features.get(path)
            if lines is None or not any(rx.search(x) for x in lines.added):
                continue
            if not self.modifies or any(rx.search(x) for x in lines.removed):
                return True
        return False

    def where(self) -> str:
        if self.dir_names:
            return f"folders named {', '.join(self.dir_names)}"
        return f"{self.scope}/" if self.scope else "anywhere in the repository"

    def asked(self) -> str:
        """The question the entry puts to a reviewer once it blocks."""
        return self.check or QUESTIONS[self.category]

    @property
    def has_anchor(self) -> bool:
        """Whether this entry is scoped to a concrete folder, directory pattern, line pattern, or custom ch..."""
        return bool(self.scope or self.dir_names or self.path_pattern or self.pattern or self.check)


Reviews = Mapping[str, Sequence[tuple[int, Mapping[str, object]]]]  # ticket -> (seq, review evidence), in order


def reviews_by_ticket(ledger: Ledger) -> dict[str, list[tuple[int, Mapping[str, object]]]]:
    """Every review's evidence, read once, for counting many entries."""
    out: dict[str, list[tuple[int, Mapping[str, object]]]] = {}
    for event in ledger.events(kind=EventKind.EVIDENCE):
        if event.ticket_id is not None and event.payload.get("kind") == "review":
            out.setdefault(event.ticket_id, []).append((event.seq, event.payload))
    return out


@dataclass(frozen=True)
class Stats:
    hits: int  # in the entry's current folder and stage
    relevant: int
    blocks: int  # failed reviews that answered "problem" with a blocking finding of the entry's class and folder
    overturned: int


def entry_id(repo: str, category: str) -> str:
    return hashlib.sha256(f"{repo}\0{category}".encode()).hexdigest()[:12]


def _facts_of_entries(ledger: Ledger) -> list[tuple[str, Mapping[str, object]]]:
    return [
        (e.ticket_id, e.payload)
        for e in ledger.events(kind=EventKind.FACT)
        if e.ticket_id is not None and e.ticket_id.startswith(PREFIX)
    ]


def entries(ledger: Ledger, repo: str | None = None) -> list[Entry]:
    """Every entry (of ``repo``), with the status the owner's batches gave it."""
    found: dict[str, Entry] = {}
    for _, payload in _facts_of_entries(ledger):
        raw = payload.get("entry")
        category = raw.get("category") if isinstance(raw, dict) else None
        known = isinstance(category, str) and category in QUESTIONS  # text first: a list is no crash either
        if isinstance(raw, dict) and (repo is None or raw.get("repo") == repo) and known:
            entry = Entry(
                str(raw["id"]), str(raw["repo"]), str(raw["category"]), str(raw["scope"]),
                tuple(raw.get("examples", ())), tuple(raw["sources"]),
                dir_names=tuple(raw.get("dir_names", ())), path_pattern=str(raw.get("path_pattern", "")),
                pattern=str(raw.get("pattern", "")), modifies=bool(raw.get("modifies", False)),
                check=str(raw.get("check", "")),
            )  # fmt: skip
            found[entry.id] = entry
    for change in _applied_changes(ledger):
        old = found.get(str(change["id"]))
        if old is not None:
            to = str(change["to"])
            question = str(change.get("question") or "") if to == BLOCK else old.question
            found[old.id] = replace(old, status=to, question=question)
    return sorted(filter(None, map(_without_platitudes, found.values())), key=lambda e: (e.repo, e.category))


def _without_platitudes(entry: Entry) -> Entry | None:
    """An unsigned entry made from lessons, without the examples that are generic process advice; ``Non..."""
    from autopilot.gate.retro import process_platitude  # here: retro imports review, which imports this module

    if entry.status != REPORT or entry.check or not entry.examples:
        return entry
    kept = tuple(x for x in entry.examples if not process_platitude(x))
    return replace(entry, examples=kept) if kept else None


def _batches(ledger: Ledger) -> list[tuple[float, dict[str, object]]]:
    """(when, batch) for every batch the owner signed, oldest first."""
    out = []
    for event in ledger.events(kind=EventKind.FACT, ticket_id=BATCH):
        raw = event.payload.get("batch")
        if isinstance(raw, dict):
            out.append((event.ts, raw))
    return out


def _applied_changes(ledger: Ledger) -> list[Mapping[str, object]]:
    out: list[Mapping[str, object]] = []
    for _, batch_ in _batches(ledger):
        changes = batch_.get("changes")
        out += [c for c in changes if isinstance(c, dict)] if isinstance(changes, list) else []
    return out


def propose(ledger: Ledger, repo: str, lessons: Sequence[Mapping[str, str]]) -> list[Entry]:
    """Write or update the report-only entries the repository's lessons call for; returns the new ones."""
    from autopilot.gate.retro import process_platitude  # here: retro imports review, which imports this module

    current = {e.id: e for e in entries(ledger, repo)}
    by_category: dict[str, list[Mapping[str, str]]] = {}
    for lesson in lessons:
        if process_platitude(lesson["text"]):  # generic process advice is no source and no example
            continue
        if lesson["category"] in QUESTIONS:  # "other" has no class, so nothing to check for
            by_category.setdefault(lesson["category"], []).append(lesson)
    new = []
    for category, group in sorted(by_category.items()):
        sources = tuple(sorted({g["source"] for g in group}))
        if len(sources) < MIN_SOURCES:
            continue
        scopes = [g["scope"] for g in group]
        scope = posixpath.commonpath(scopes) if all(scopes) else ""
        texts = [g["text"] for g in reversed(group) if not _STEERING.search(g["text"])]  # newest first
        entry = Entry(entry_id(repo, category), repo, category, scope, tuple(dict.fromkeys(texts))[:MAX_EXAMPLES],
                      sources)  # fmt: skip
        old = current.get(entry.id)
        if old is not None and (old.status != REPORT or (old.scope, old.examples, old.sources) == (
            entry.scope, entry.examples, entry.sources
        )):  # fmt: skip
            continue
        ledger.record(EventKind.FACT, PREFIX + entry.id, {"entry": asdict(entry)})
        if old is None:
            new.append(entry)
    return new


def observe(
    ledger: Ledger, ticket: str, repo: str, paths: Sequence[str], head: str, features: Features | None = None
) -> None:
    """Record a hit on every live entry the finished ticket's change (``paths`` at ``head``) triggers,..."""
    all_reviews = _reviews(ledger, ticket)
    head_reviews = [r for r in all_reviews if r.get("head_sha") == head]
    if not paths or not head_reviews:
        return
    latest_by_round: dict[tuple[str, str], Mapping[str, object]] = {}
    unfamilied: list[Mapping[str, object]] = []
    for rev in all_reviews:
        r_head = str(rev.get("head_sha") or "")
        fam = rev.get("family")
        if isinstance(fam, str) and fam:
            latest_by_round[(r_head, fam)] = rev
        else:
            unfamilied.append(rev)
    reviews = [*latest_by_round.values(), *unfamilied]
    findings = [f for review in reviews for f in _findings(review)]
    for entry in entries(ledger, repo):
        if entry.status == RETIRED or ticket in entry.sources or (entry.pattern and features is None):
            continue
        if not entry.triggered_by(paths, features) or any(h.get("ticket") == ticket for h in _hits(ledger, entry.id)):
            continue
        relevant = any(
            f.get("category") == entry.category and f.get("severity") in BLOCKING
            and entry.covers(str(f.get("path", "")))
            for f in findings
        )  # fmt: skip
        hit = {"ticket": ticket, "relevant": relevant, "status": entry.status, "scope": entry.scope}
        ledger.record(EventKind.FACT, PREFIX + entry.id, {"hit": hit})


def _reviews(ledger: Ledger, ticket: str) -> list[Mapping[str, object]]:
    events = ledger.events(kind=EventKind.EVIDENCE, ticket_id=ticket)
    return [e.payload for e in events if e.payload.get("kind") == "review"]


def _findings(review: Mapping[str, object]) -> list[Mapping[str, object]]:
    raw = review.get("findings")
    return [f for f in raw if isinstance(f, dict)] if isinstance(raw, list) else []


def _hits(ledger: Ledger, entry: str) -> list[Mapping[str, object]]:
    out: list[Mapping[str, object]] = []
    for event in ledger.events(kind=EventKind.FACT, ticket_id=PREFIX + entry):
        hit = event.payload.get("hit")
        if isinstance(hit, dict):
            out.append(hit)
    return out


def stats(ledger: Ledger, entry: Entry, reviews: Reviews | None = None) -> Stats:
    """Hits in the entry's current folder and stage only; blocks and how many were overturned."""
    hits = [h for h in _hits(ledger, entry.id) if h.get("scope") == entry.scope and h.get("status") == entry.status]
    blocks = overturned = 0
    for events in (reviews_by_ticket(ledger) if reviews is None else reviews).values():
        for n, (_, payload) in enumerate(events):
            if _blocked(payload, entry):
                blocks += 1
                overturned += _overturned(payload, events, n, entry.id)
    return Stats(len(hits), sum(1 for h in hits if h.get("relevant")), blocks, overturned)


def _blocked(review: Mapping[str, object], entry: Entry) -> bool:
    """The review held the change back because of the entry: an answer alone, or a pass, is no block."""
    answer = _answers(review).get(entry.id)
    return (
        isinstance(answer, dict) and answer.get("problem") is True and review.get("verdict") == Verdict.FAIL.value
        and any(f.get("category") == entry.category and f.get("severity") in BLOCKING
                and entry.covers(str(f.get("path", ""))) for f in _findings(review))
    )  # fmt: skip


def _overturned(
    block: Mapping[str, object], events: Sequence[tuple[int, Mapping[str, object]]], index: int, entry: str
) -> bool:
    """Another family answered 'no problem' on the same contiguous head review round."""
    target_head = block.get("head_sha")
    start = index
    while start > 0 and events[start - 1][1].get("head_sha") == target_head:
        start -= 1
    end = index + 1
    while end < len(events) and events[end][1].get("head_sha") == target_head:
        end += 1
    latest_by_family: dict[object, Mapping[str, object]] = {}
    for i in range(start, end):
        rev = events[i][1]
        latest_by_family[rev.get("family")] = rev
    for fam, rev in latest_by_family.items():
        if fam != block.get("family"):
            answer = _answers(rev).get(entry)
            if isinstance(answer, dict) and answer.get("problem") is False:
                return True
    return False


def _answers(payload: Mapping[str, object]) -> Mapping[str, object]:
    """A review's answers to checklist questions (evidence keeps its detail at the top level)."""
    answers = payload.get("checklist") if payload.get("kind") == "review" else None
    return answers if isinstance(answers, dict) else {}


def required(ledger: Ledger, repo: str, paths: Sequence[str]) -> list[Entry]:
    """The blocking entries a change triggers: questions its reviewers must answer."""
    return [e for e in entries(ledger, repo) if e.status == BLOCK and e.question and e.triggered_by(paths)]


def families_passed(ledger: Ledger, ticket: str, head: str, asked: Collection[str]) -> frozenset[str]:
    """Families whose latest review of ``head`` passed and answered every question in ``asked``."""
    latest: dict[str, Mapping[str, object]] = {}
    for event in ledger.events(kind=EventKind.EVIDENCE, ticket_id=ticket):
        payload, family = event.payload, event.payload.get("family")
        if payload.get("kind") == "review" and payload.get("head_sha") == head and isinstance(family, str):
            latest[family] = payload
    return frozenset(
        family
        for family, payload in latest.items()
        if payload.get("verdict") == Verdict.PASS.value and set(asked) <= set(_answers(payload))
    )


def families_failed(ledger: Ledger, ticket: str, head: str) -> frozenset[str]:
    """Families whose latest review of ``head`` is still ``FAIL`` (not superseded by a newer pass or adjudication)."""
    latest: dict[str, Mapping[str, object]] = {}
    for event in ledger.events(kind=EventKind.EVIDENCE, ticket_id=ticket):
        payload, family = event.payload, event.payload.get("family")
        if payload.get("kind") == "review" and payload.get("head_sha") == head and isinstance(family, str):
            latest[family] = payload
    return frozenset(
        family for family, payload in latest.items() if payload.get("verdict") == Verdict.FAIL.value
    )


def batch(ledger: Ledger, repo: str, *, auto_only: bool = False) -> list[dict[str, object]]:
    """The changes waiting for signature: entries ready to block, entries to retire."""
    out: list[dict[str, object]] = []
    reviews = reviews_by_ticket(ledger)
    for entry in entries(ledger, repo):
        s = stats(ledger, entry, reviews)
        if (
            entry.status == REPORT
            and (entry.has_anchor or not auto_only)
            and s.hits >= PROMOTE_HITS
            and s.relevant >= PROMOTE_RELEVANT
        ):
            to = BLOCK
        elif entry.status != RETIRED and (
            (s.hits >= RETIRE_HITS and s.relevant == 0)
            or (s.blocks >= RETIRE_BLOCKS and s.overturned >= RETIRE_OVERTURNED * s.blocks)
        ):
            to = RETIRED
        else:
            continue
        out.append({"id": entry.id, "category": entry.category, "scope": entry.scope,
                    "examples": list(entry.examples), "from": entry.status, "to": to,
                    "question": entry.asked() if to == BLOCK else "", "hits": s.hits,
                    "relevant": s.relevant, "blocks": s.blocks, "overturned": s.overturned})  # fmt: skip
    return out


def subject(changes: Sequence[Mapping[str, object]]) -> str:
    """What a signature over the batch binds: every change, its folder, its examples and its question."""
    fixed = [{k: c[k] for k in ("id", "category", "scope", "examples", "from", "to", "question")} for c in changes]
    digest = hashlib.sha256(json.dumps(fixed, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    return f"{len(fixed)} {digest}"


def describe(changes: Sequence[Mapping[str, object]]) -> str:
    """Every change in full, for the text the owner signs: nothing the signature binds is left out."""
    parts = []
    for c in changes:
        where = f"{c['scope']}/" if c["scope"] else "whole repository"
        examples = c["examples"] if isinstance(c["examples"], list) else []
        said = f" question: {c['question']}" if c["question"] else ""
        parts.append(
            f"[{c['id']}] {c['category']} in {where}: {c['from']} -> {c['to']} ({c['hits']} hits, {c['relevant']}"
            f" relevant, {c['blocks']} blocks, {c['overturned']} overturned);{said}"
            + (f" examples: {' / '.join(str(x) for x in examples)}" if examples else " examples: none")
        )
    return " | ".join(parts)


def apply_batch(ledger: Ledger, repo: str, signed: str, approval: str, *, auto_only: bool = False) -> str:
    """Apply a signed batch, all at once; doing it twice does nothing more."""
    if any(b.get("approval") == approval for _, b in _batches(ledger)):
        return f"approved: the checklist batch {approval} of {repo} is in effect"
    changes = batch(ledger, repo, auto_only=auto_only)
    if subject(changes) != signed:
        raise ValueError("the checklist batch has changed since it was signed; ask again")
    kept = [{"id": c["id"], "to": c["to"], "question": c["question"]} for c in changes]  # the signed question
    record = {"approval": approval, "repo": repo, "changes": kept}
    ledger.record(EventKind.FACT, BATCH, {"batch": record})
    return f"approved: {len(changes)} checklist change(s) of {repo} are in effect"


def last_batch_at(ledger: Ledger, repo: str) -> float | None:
    times = [ts for ts, b in _batches(ledger) if b.get("repo") == repo]
    return max(times) if times else None


def questions(required_: Sequence[Entry]) -> str:
    """The prompt section a reviewer answers for each blocking entry the change triggers: the signed qu..."""
    if not required_:
        return ""
    lines = ["", "Checklist questions for this change (answer each one; they add to the checks above):"]
    lines += [f'- "{e.id}" ({e.category}, {e.where()}): {e.question}' for e in required_]
    lines += [
        "Answer every one in the final JSON object, under an extra key:",
        '"checklist": {"<id>": {"problem": true | false, "note": "what you checked and found"}}',
        'A "problem": true answer needs a high or medium finding of that category, like any other.',
    ]
    return "\n".join(lines)
