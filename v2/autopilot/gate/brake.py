"""The quality brake (SPEC §6.5): merging pauses by itself when what the gate merged turns out bad.

Per repository, over a window of days (counted from the moment the brake first looked, so history from before
it existed trips nothing), three signals are read without any model:

* reverts of the gate's merges on the base branch, found in the mirror's history (a ``This reverts commit
  <sha>`` that names a merge the ledger knows, or a ``Revert "<pull request title>"`` that a GitHub revert
  button wrote without a commit id); a merge counts once however often it was reverted;
* acceptance failures (rounds after merge that failed);
* claimed tickets whose worker died or hung without a result, as a share of the claimed tickets (only once a
  minimum number were claimed).

Over a limit: merging stops, the owner hears once, and tickets are still worked and published (they wait
at the merge). Back under every limit, with every signal readable: it opens by itself. A signal that cannot be
read (git failed) never trips the brake and never opens it. A limit of 0 turns its signal off.

The owner may hold the brake stopped or let merging go whatever the signals say; that is a signed approval
(SPEC §3), recorded under its own key, so an evaluation that was slow can never overwrite it. A state that
cannot be read means merging is stopped.
"""

from __future__ import annotations

import contextlib
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from autopilot.gate.mirror import GitError, Mirror
from autopilot.gate.ramp import WORKER_CRASH
from autopilot.kernel.interfaces import Notice, Notifier
from autopilot.kernel.ledger import EventKind, Ledger

KEY = "brake"
DAY = 86400
LOG_LIMIT = 20000  # commits read per look; a longer window is "cannot tell", never "no reverts"
EVALUATE_SECONDS = 600  # how often the signals are read again
HOLDS = ("stop", "go", "")  # "" = the owner lets the signals decide again
_REVERTS_COMMIT = re.compile(r"This reverts commit ([0-9a-f]{7,40})")
_TAKES_BACK = re.compile(r"Takes ([0-9a-f]{7,40}) back out")  # the gate's own revert after a failed release
_REVERT_TITLE = re.compile(r'^Revert "(.+)"(?: \(#\d+\))?\s*$', re.MULTILINE)


@dataclass(frozen=True)
class Rules:
    window_days: int = 7
    max_reverts: int = 2
    max_acceptance_failures: int = 2
    max_no_result_percent: int = 20
    min_runs: int = 5


@dataclass(frozen=True)
class Evidence:
    """What the signals say now; ``None``: could not be read."""

    reverts: int | None
    acceptance_failures: int | None
    runs: int | None
    no_result: int | None


class Unreadable(Exception):
    """The stored brake state is not in the shape the gate writes."""


def one_line(text: str) -> str:
    return " ".join(text.split())


def pull_title(issue_title: str) -> str:
    """The title the gate gives a pull request for a ticket (see the flow's publish step)."""
    return f"autopilot: {one_line(issue_title)}"[:200]


def reverted_tickets(mirror: Mirror, ledger: Ledger, repo: str, rev: str, since: float) -> set[str]:
    """Tickets of ``repo`` whose merge (any merge the ticket ever had, a fix-forward included) was reverted on
    ``rev`` at or after ``since``. Raises ``GitError`` (also when the window holds more commits than are read)."""
    merged: dict[str, set[str]] = {}  # ticket -> every merge commit it ever had (a fix-forward replaces the field)
    titles: dict[str, str] = {}  # pull request title -> ticket
    mine = {t for t in ledger.tickets() if ledger.ticket_repo(t) == repo}
    for event in ledger.events(kind=EventKind.FACT):
        if event.ticket_id not in mine:
            continue
        for field_name in ("merge_sha", "fixed_merge_sha"):
            sha = event.payload.get(field_name)
            if isinstance(sha, str) and sha:
                merged.setdefault(event.ticket_id, set()).add(sha)
    for ticket in merged:
        titles[pull_title(str(ledger.facts(ticket).get("title", "")))] = ticket
    found: set[str] = set()
    for _, _, message in mirror.log(rev, since=since, limit=LOG_LIMIT, complete=True):
        for prefix in _REVERTS_COMMIT.findall(message) + _TAKES_BACK.findall(message):
            found |= {t for t, shas in merged.items() if any(sha.startswith(prefix) for sha in shas)}
        for title in _REVERT_TITLE.findall(message):
            if title.startswith('Revert "') or title.startswith("Reapply"):
                continue  # a revert of a revert puts the change back
            if title in titles:
                found.add(titles[title])
    return found


@dataclass
class Brake:
    ledger: Ledger
    rules: Callable[[str], Rules]  # per repository
    reverts: Callable[[str, float], int | None]  # repo, since -> distinct merges reverted (None: cannot tell)
    notifier: Notifier
    repos: Callable[[], list[str]]
    clock: Callable[[], float] = time.time
    _checked: dict[str, tuple[float, float]] = field(default_factory=dict, repr=False)  # repo -> (armed, checked)

    # -- reading ------------------------------------------------------------

    def _read(self, repo: str) -> tuple[Mapping[str, object], str]:
        """The automatic state and the owner's hold; ``Unreadable`` when either is not what the gate writes."""
        try:
            facts = self.ledger.facts(f"{KEY}:{repo}")
        except Exception as error:  # noqa: BLE001 - any trouble reading the ledger is "cannot read"
            raise Unreadable(str(error)) from error
        auto = facts.get("auto", {})
        if not isinstance(auto, dict):
            raise Unreadable("auto state is not a table")
        if auto:
            paused, since, reason = auto.get("paused"), auto.get("since"), auto.get("reason")
            if (not isinstance(paused, bool) or isinstance(since, bool) or not isinstance(since, (int, float))
                    or not isinstance(reason, str)):  # fmt: skip
                raise Unreadable("auto state has the wrong fields")
        hold = facts.get("hold", {})
        mode = hold.get("mode", "") if isinstance(hold, dict) else None
        if mode not in HOLDS:
            raise Unreadable("the owner's hold has an unknown value")
        return auto, str(mode)

    def stopped(self, repo: str) -> str:
        """Why merging in ``repo`` is stopped by the brake, or "" when it is free. Read fresh on every call."""
        try:
            auto, hold = self._read(repo)
        except Unreadable as error:
            return f"the quality brake state cannot be read ({str(error)[:80]}); merging is stopped"
        if hold == "stop":
            return "the owner holds merging stopped"
        if hold == "go":
            return ""
        return f"quality brake: {auto.get('reason')}" if auto.get("paused") else ""

    def status(self, repo: str) -> str:
        """One line for the owner."""
        try:
            auto, hold = self._read(repo)
        except Unreadable as error:
            return f"UNREADABLE ({error}): merging is stopped"
        state = f"paused since {_when(auto.get('since'))}: {auto.get('reason')}" if auto.get("paused") else "open"
        if not auto:
            state = "not evaluated yet"
        return state + {"stop": "; the owner holds merging stopped", "go": "; the owner lets merging go"}.get(hold, "")

    # -- the owner's hold ---------------------------------------------------

    def hold(self, repo: str, mode: str, approval: str) -> None:
        """Record the owner's hold (``stop``, ``go``, or ``""``). Written under its own field, never by the
        automatic evaluation."""
        if mode not in HOLDS:
            raise ValueError(f"unknown hold {mode!r}")
        now = self.clock()
        payload: dict[str, object] = {"hold": {"mode": mode, "approval": approval, "at": now}}
        if mode == "":
            # Handed back to the signals: the owner has judged what came before (that is why they held it), so the
            # window counts from now; what happens after the hand-back trips it as before.
            with contextlib.suppress(Unreadable):
                auto, _ = self._read(repo)
                if auto:  # the pause itself stays until the next look reads the new window (at once: checked is 0)
                    payload["auto"] = {**auto, "armed": now, "checked": 0.0}
        self._checked.pop(repo, None)
        self.ledger.record(EventKind.FACT, f"{KEY}:{repo}", payload)

    def hold_approval(self, repo: str) -> str:
        """The approval that set the owner's hold now ("" when none)."""
        try:
            hold = self.ledger.facts(f"{KEY}:{repo}").get("hold", {})
        except Exception:  # noqa: BLE001 - unreadable: nothing is known to be applied
            return ""
        return str(hold.get("approval", "")) if isinstance(hold, dict) else ""

    def hold_subject(self, repo: str) -> str:
        """What a signed hold approval is tied to: the brake as it is now (so it cannot be replayed later)."""
        try:
            auto, hold = self._read(repo)
        except Unreadable:
            return "unreadable"
        return f"auto={'paused' if auto.get('paused') else 'open'} hold={hold or 'none'} since={auto.get('since', 0)}"

    # -- evaluating ---------------------------------------------------------

    def run_once(self) -> list[str]:
        """Evaluate every repository whose signals were last read more than ``EVALUATE_SECONDS`` ago."""
        notes = []
        for repo in self.repos():
            try:
                note = self.evaluate(repo)
            except Exception as error:  # noqa: BLE001 - unreadable evidence changes nothing; tried again later
                note = f"not evaluated: {type(error).__name__}: {error}"
            if note:
                notes.append(f"brake {repo}: {note}")
        return notes

    def evaluate(self, repo: str, *, force: bool = False) -> str:
        now = self.clock()
        try:
            auto, _ = self._read(repo)
        except Unreadable:
            return ""  # stopped() already says merging is stopped; nothing automatic can repair a bad state
        if not auto.get("armed"):
            self._write(repo, auto, armed=now, paused=bool(auto.get("paused", False)),
                        since=auto.get("since", now), reason=str(auto.get("reason", "")), checked=now)  # fmt: skip
            self._checked[repo] = (now, now)
            return "armed: counting from now"
        armed = float(str(auto["armed"]))
        stored_checked = float(str(auto.get("checked", 0)))
        mem = self._checked.get(repo)
        last_checked = (
            max(stored_checked, mem[1])
            if stored_checked > 0 and mem is not None and mem[0] == armed
            else stored_checked
        )
        if not force and now - last_checked < EVALUATE_SECONDS:
            return ""
        rules = self.rules(repo)
        since = max(now - rules.window_days * DAY, armed)
        evidence = self.evidence(repo, rules, since)
        trips = self.trips(rules, evidence)
        paused = bool(auto.get("paused"))
        if trips and not paused:
            reason = "; ".join(trips)
            self._write(repo, auto, paused=True, since=now, reason=reason, checked=now, notified=False)
            self._checked[repo] = (armed, now)
            self._tell_paused(repo, now, reason, rules)
            return f"paused: {reason}"
        if trips and paused:
            self._checked[repo] = (armed, now)
            if stored_checked <= 0:
                self._write(repo, auto, checked=now)
            if auto.get("notified") is False:  # the pause was kept but the owner was never told: tell again
                self._tell_paused(repo, float(str(auto["since"])), str(auto.get("reason", "")), rules)
            return ""
        if paused and self.readable(rules, evidence):
            self._write(repo, auto, paused=False, since=now, reason="", checked=now)
            self._checked[repo] = (armed, now)
            self.notifier.notify(Notice(f"brake:{repo}:{int(float(str(auto['since'])))}:open", f"{repo}: merging open",
                                        "The quality brake opened by itself: the window is clean again.", False))
            return "opened: the window is clean"
        self._checked[repo] = (armed, now)
        if stored_checked <= 0:
            self._write(repo, auto, checked=now)
        return ""

    def _tell_paused(self, repo: str, since: float, reason: str, rules: Rules) -> None:
        """The notice has a stable id (the notifier delivers each once); ``notified`` is set only after it went
        out, so a crash or a failing channel between the pause and the notice is retried on the next look."""
        self.notifier.notify(Notice(
            f"brake:{repo}:{int(since)}", f"{repo}: merging paused",
            f"Quality brake: {reason}. Tickets are still worked and published, but nothing is merged until the "
            f"last {rules.window_days} days are clean again. Hold it either way with a signed approval "
            "(autopilot approve ask brake-stop|brake-go REPO).", True))  # fmt: skip
        self.ledger.record(EventKind.FACT, f"{KEY}:{repo}", {"auto": {**self._read(repo)[0], "notified": True}})

    def _write(self, repo: str, auto: Mapping[str, object], **changes: object) -> None:
        # Only the ``auto`` field: the owner's ``hold`` is a different field and is never touched here.
        self.ledger.record(EventKind.FACT, f"{KEY}:{repo}", {"auto": {**auto, **changes}})

    def evidence(self, repo: str, rules: Rules, since: float) -> Evidence:
        try:
            reverts = self.reverts(repo, since) if rules.max_reverts > 0 else 0
        except (GitError, OSError):
            reverts = None
        runs = no_result = acceptance = None
        with contextlib.suppress(Exception):  # unreadable ledger evidence is unknown, not clean
            runs, no_result, acceptance = self._ledger_counts(repo, since)
        return Evidence(reverts, acceptance, runs, no_result)

    def _ledger_counts(self, repo: str, since: float) -> tuple[int, int, int]:
        mine = {t for t in self.ledger.tickets() if self.ledger.ticket_repo(t) == repo}
        runs = no_result = acceptance = 0
        # One failed round is one failure, however many facts carry it, and it counts when it first failed: a fix
        # forward waiting for a slot writes the round again on every try (2026-12-09 review: after a hand-back to
        # the signals, those retries counted the old failures again).
        first_failed: dict[tuple[str, str], float] = {}
        for ticket_id in sorted(mine):
            for event in self.ledger.events(ticket_id=ticket_id):
                if event.kind is EventKind.FACT:
                    round_id = event.payload.get("acceptance_failed")
                    if isinstance(round_id, str) and round_id:
                        first_failed.setdefault((ticket_id, round_id), event.ts)
                        continue
                if event.ts < since:
                    continue
                if event.kind is EventKind.TICKET and event.payload.get("to") == "claimed":
                    runs += 1
                elif event.kind is EventKind.FACT:
                    no_result += 1 if event.payload.get(WORKER_CRASH) else 0
                    if event.payload.get("acceptance_failures"):  # counted before rounds were named
                        acceptance += 1
        return runs, no_result, acceptance + sum(1 for ts in first_failed.values() if ts >= since)

    @staticmethod
    def trips(rules: Rules, e: Evidence) -> list[str]:
        out = []
        if rules.max_reverts and e.reverts is not None and e.reverts >= rules.max_reverts:
            out.append(f"{e.reverts} of its merges were reverted in {rules.window_days} days"
                       f" (limit {rules.max_reverts})")  # fmt: skip
        failures = e.acceptance_failures
        if rules.max_acceptance_failures and failures is not None and failures >= rules.max_acceptance_failures:
            out.append(f"{failures} acceptance failures in {rules.window_days} days"
                       f" (limit {rules.max_acceptance_failures})")  # fmt: skip
        runs, lost = e.runs, e.no_result
        if (rules.max_no_result_percent and runs is not None and lost is not None and runs >= rules.min_runs
                and lost * 100 >= rules.max_no_result_percent * runs):  # fmt: skip
            out.append(f"{lost} of {runs} claimed tickets ended without a result"
                       f" (limit {rules.max_no_result_percent}%)")  # fmt: skip
        return out

    @staticmethod
    def readable(rules: Rules, e: Evidence) -> bool:
        """Every signal that counts could be read: only then may a paused brake open."""
        return not (
            (rules.max_reverts and e.reverts is None)
            or (rules.max_acceptance_failures and e.acceptance_failures is None)
            or (rules.max_no_result_percent and (e.runs is None or e.no_result is None))
        )


def _when(moment: object) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(float(str(moment)))) if moment else "?"
