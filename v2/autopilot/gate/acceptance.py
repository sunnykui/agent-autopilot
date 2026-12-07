"""Acceptance after merge, for a repository deployed by something other than the gate (SPEC §4.3, two-stage close).

Some repositories are deployed by the owner's own routines (a GitOps pin, for example), not by the gate's
delivery. For those, a merged ticket waits until the owner's acceptance command (an allow-listed owner
command, plugins/owner_run.py) has checked it on the live environment; only a pass closes it.

The command gets the merged issues in ``AP_ACCEPT_ISSUES`` (comma separated) and writes
``$AP_RUN_DIR/summary.json``::

    {"passedIssues": [12], "failedIssues": {"13": "why"}, "deferredIssues": [{"issueNo": 14}]}

Passed: the ticket closes (the command itself posts the receipt and closes the issue). Deferred (not
deployed yet) or not mentioned: it waits for the next round. Failed: tried again, and after
``max_failures`` failed rounds the owner gets it. A round without a summary decides nothing; ``max_failures``
such rounds in a row are news for the owner (the command itself is broken).

The round is written to the ledger before the command starts, and forgotten only after its result is
settled, so a crash in between neither starts a second round nor loses the result; settling again is
harmless (a ticket already part of the way to closed is taken the rest of the way).
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from autopilot.kernel.interfaces import Notice, Notifier, OwnerCommands, OwnerRunError, RunState, new_run_id
from autopilot.kernel.ledger import EventKind, Ledger
from autopilot.kernel.states import State

KEY = "acceptance"
STALE_SECONDS = 6 * 3600  # a recorded round whose state cannot be read is given up after this
TRY_LATER = 75  # an owner command's exit code for "could not start its check yet" (its account lock was busy)
SETTLING = (State.MERGED, State.DEPLOYED, State.VERIFIED)


@dataclass(frozen=True)
class AcceptSpec:
    command: str
    interval: int = 600
    max_failures: int = 3


def parse(raw: Mapping[str, Any], where: str) -> AcceptSpec:
    if set(raw) - {"command", "interval", "max_failures"} or not isinstance(raw.get("command"), str):
        raise ValueError(f"{where}: command (an owner command), interval, max_failures")
    interval, failures = raw.get("interval", 600), raw.get("max_failures", 3)
    for key, value in (("interval", interval), ("max_failures", failures)):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"{where}.{key}: a positive whole number")
    return AcceptSpec(str(raw["command"]), int(interval), int(failures))


@dataclass
class Acceptance:
    ledger: Ledger
    owner: OwnerCommands
    specs: Mapping[str, AcceptSpec]  # repository -> how its merged tickets are accepted
    notifier: Notifier
    clock: Callable[[], float] = time.time

    def run_once(self) -> list[str]:
        notes = []
        for repo, spec in self.specs.items():
            try:
                note = self._step(repo, spec)
            except OwnerRunError as error:
                note = f"owner command unavailable: {error}"
            if note:
                notes.append(f"acceptance {repo}: {note}")
        return notes

    def _state(self, repo: str) -> dict[str, Any]:
        raw = self.ledger.facts(f"{KEY}:{repo}").get(KEY)
        return dict(raw) if isinstance(raw, dict) else {}

    def _record(self, repo: str, **changes: Any) -> None:
        self.ledger.record(EventKind.FACT, f"{KEY}:{repo}", {KEY: {**self._state(repo), **changes}})

    def _waiting(self, repo: str, states: tuple[State, ...] = (State.MERGED,)) -> dict[int, str]:
        """Tickets of ``repo`` in ``states`` (merged: waiting for acceptance): issue number -> ticket."""
        out = {}
        for state in states:
            for ticket in self.ledger.tickets(state):
                if self.ledger.ticket_repo(ticket) == repo:
                    issue = self.ledger.facts(ticket).get("issue")
                    if isinstance(issue, int):
                        out[issue] = ticket
        return out

    def _step(self, repo: str, spec: AcceptSpec) -> str:
        state, now = self._state(repo), self.clock()
        run_id = str(state.get("run_id") or "")
        if run_id:
            try:
                seen = self.owner.status(spec.command, run_id)
            except OwnerRunError as error:
                if now - float(state.get("started") or now) < STALE_SECONDS:
                    raise  # still recorded: ask again on the next look
                seen = RunState("lost", None, f"state unreadable: {error}")
            if seen.state == "running":
                return ""
            if seen.state == "done" and seen.exit == TRY_LATER:
                # The shared test account stayed busy for the whole wait: nothing was checked, so nothing is
                # decided and no blind round is counted; the next round starts after the interval.
                self._record(repo, run_id="")
                return "the shared test account was busy; asked again after the interval"
            issues = [int(i) for i in state.get("issues") or [] if isinstance(i, int)]
            note = self._settle(repo, spec, state, issues, seen.files, seen.tail)
            self._record(repo, run_id="")  # forgotten only once settled
            return note
        waiting = self._waiting(repo)
        if not waiting or now < float(state.get("next_at") or 0):
            return ""
        run_id, issues = new_run_id(), sorted(waiting)
        self._record(repo, run_id=run_id, issues=issues, started=now, next_at=now + spec.interval)
        try:
            self.owner.start(spec.command, run_id, {"AP_ACCEPT_ISSUES": ",".join(map(str, issues))})
        except OwnerRunError:
            self._record(repo, run_id="")  # next_at stays: tried again after the interval, not on every look
            raise
        return f"checking {issues} on the live environment"

    def _settle(self, repo: str, spec: AcceptSpec, state: Mapping[str, Any], issues: list[int],
                files: Mapping[str, str], tail: str) -> str:  # fmt: skip
        try:
            summary = json.loads(files["summary.json"])
            assert isinstance(summary, dict)
        except (KeyError, ValueError, AssertionError):
            blind = int(state.get("blind_rounds") or 0) + 1
            self._record(repo, blind_rounds=blind)
            if blind == spec.max_failures:
                self.notifier.notify(Notice(f"acceptance:{repo}:blind:{state.get('run_id')}", f"acceptance {repo}",
                                            f"{blind} rounds in a row gave no summary; merged tickets wait. "
                                            f"Last output:\n{tail[-800:]}", True))  # fmt: skip
            return f"no summary from the acceptance run; nothing decided. Output: {tail[-300:]}"
        self._record(repo, blind_rounds=0)
        waiting = self._waiting(repo, SETTLING)
        passed = {n for n in map(_number, summary.get("passedIssues") or []) if n is not None}
        failed_raw = summary.get("failedIssues") or {}
        if not isinstance(failed_raw, dict):
            failed_raw = {}
        failed = {n: str(v) for k, v in failed_raw.items() if (n := _number(k)) is not None}
        notes = []
        for issue in issues:
            ticket = waiting.get(issue)
            if ticket is None:
                continue
            at = self.ledger.ticket(ticket).state
            if issue in passed:
                for target in SETTLING[SETTLING.index(at) + 1 :] + (State.CLOSED,):
                    self.ledger.move_ticket(ticket, target, reason="accepted on the live environment")
                notes.append(f"#{issue} accepted")
            elif at is not State.MERGED:
                continue
            elif issue in failed:
                facts = self.ledger.facts(ticket)
                if facts.get("acceptance_round") == state.get("run_id"):
                    continue  # this round was counted already (settled again after a crash)
                tries = int(str(facts.get("acceptance_failures") or 0)) + 1
                record = {"acceptance_failures": tries, "acceptance_round": state.get("run_id"),
                          "acceptance_error": failed[issue][:400]}
                self.ledger.record(EventKind.FACT, ticket, record)
                if tries >= spec.max_failures:
                    why = f"failed acceptance on the live environment {tries} times: {failed[issue][:300]}"
                    self.ledger.move_ticket(ticket, State.WAITING_HUMAN, reason=why, wake=f"owner:{ticket}")
                    self.notifier.notify(Notice(f"acceptance:{ticket}:{tries}", f"{ticket}: acceptance", why, True))
                notes.append(f"#{issue} failed ({tries}/{spec.max_failures})")
        return ", ".join(notes) or "nothing settled (not deployed yet)"


def _number(raw: object) -> int | None:
    text = str(raw)
    return int(text) if text.isascii() and text.isdigit() else None
