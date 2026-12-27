"""Routines: the owner's recurring jobs, run as the owner on a schedule."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from autopilot.kernel.interfaces import Notice, Notifier, OwnerCommands, OwnerRunError, RunState, new_run_id
from autopilot.kernel.ledger import EventKind, Ledger

EX_TEMPFAIL = 75  # the owner helper: the shared account's lock was not free within the wait (try at the next look)
KEY = "routine"
STALE_SECONDS = 6 * 3600  # a recorded run whose state cannot be read is given up after this
BACKOFF_AFTER = 3  # failures in a row after which the wait before the next try doubles
MAX_RETRY_SECONDS = 3600  # ... up to this (or retry_seconds, when that is longer): a failing routine is tried hourly


@dataclass(frozen=True)
class Routine:
    name: str
    run: str  # owner command
    interval: int
    probe: str = ""  # owner command; empty: run every interval
    max_per_day: int = 0  # 0: no limit
    retry_seconds: int = 180


def parse(raw: Mapping[str, Any], where: str = "routines") -> tuple[Routine, ...]:
    out = []
    for name, spec in raw.items():
        at = f"{where}.{name}"
        if not isinstance(spec, dict) or set(spec) - {"run", "probe", "interval", "max_per_day", "retry_seconds"}:
            raise ValueError(f"{at}: a table with run, probe, interval, max_per_day, retry_seconds")
        run, probe = spec.get("run"), spec.get("probe", "")
        interval, per_day, retry = spec.get("interval"), spec.get("max_per_day", 0), spec.get("retry_seconds", 180)
        if not isinstance(run, str) or not run or not isinstance(probe, str):
            raise ValueError(f"{at}.run / probe: owner command names")
        if isinstance(interval, bool) or not isinstance(interval, int) or interval < 60:
            raise ValueError(f"{at}.interval: whole seconds (or runs), at least 60")
        if isinstance(per_day, bool) or not isinstance(per_day, int) or per_day < 0:
            raise ValueError(f"{at}.max_per_day: whole seconds (or runs), at least 0")
        if isinstance(retry, bool) or not isinstance(retry, int) or retry < 60:
            raise ValueError(f"{at}.retry_seconds: whole seconds (or runs), at least 60")
        out.append(Routine(str(name), run, interval, probe, per_day, retry))
    return tuple(out)


@dataclass
class Routines:
    ledger: Ledger
    owner: OwnerCommands
    routines: Sequence[Routine]
    notifier: Notifier
    clock: Callable[[], float] = time.time
    _probes: dict[str, tuple[str, float]] = field(default_factory=dict, repr=False)  # name -> (run_id, started)
    _next_at: dict[str, float] = field(default_factory=dict, repr=False)  # name -> next_at

    def run_once(self) -> list[str]:
        """One look at every routine; what happened, for the log. A broken routine never stops the others."""
        notes = []
        for routine in self.routines:
            try:
                note = self._step(routine)
            except OwnerRunError as error:
                note = f"owner command unavailable: {error}"
            if note:
                notes.append(f"routine {routine.name}: {note}")
        return notes

    def _state(self, routine: Routine) -> dict[str, Any]:
        raw = self.ledger.facts(f"{KEY}:{routine.name}").get(KEY)
        return dict(raw) if isinstance(raw, dict) else {}

    def _fact(self, routine: Routine, **changes: Any) -> None:
        if "next_at" in changes and isinstance(changes["next_at"], (int, float)):
            self._next_at[routine.name] = float(changes["next_at"])
        state = {**self._state(routine), **changes}
        self.ledger.record(EventKind.FACT, f"{KEY}:{routine.name}", {KEY: state})

    def _step(self, routine: Routine) -> str:
        state, now = self._state(routine), self.clock()
        mem_probe = self._probes.get(routine.name)
        if mem_probe is not None:
            phase, (run_id, started) = "probe", mem_probe
        else:
            phase = str(state.get("phase") or "")
            run_id = str(state.get("run_id") or "")
            started = float(state.get("started") or now)
        if phase in ("probe", "run"):
            command = routine.probe if phase == "probe" else routine.run
            try:
                seen = self.owner.status(command, run_id)
            except OwnerRunError as error:
                if now - started < STALE_SECONDS:
                    raise  # the run is still recorded: ask again on the next look, never start a second one
                seen = RunState("lost", None, f"state unreadable: {error}")
            if seen.state == "running":
                return ""
            if phase == "probe":
                self._probes.pop(routine.name, None)
            ok = seen.state == "done" and seen.exit == 0
            if phase == "probe" and (ok or (seen.state == "done" and seen.exit in (1, EX_TEMPFAIL))):
                clean = seen.exit == 1 or (ok and state.get("failed_phase") == "probe")
                due = self._next_at.get(routine.name, now + routine.interval)
                if clean and (state.get("failing") or state.get("failures")):
                    self._fact(routine, phase="", failing=False, failures=0, failing_since=None, failed_phase=None,
                               next_at=due)  # fmt: skip
                    if state.get("failing"):
                        self.notifier.notify(Notice(f"routine:{routine.name}:{run_id}", f"routine {routine.name}",
                                                    "works again", False))  # fmt: skip
                elif state.get("phase") == "probe":
                    self._fact(routine, phase="")
                if ok:
                    return self._start(routine, self._state(routine), "run", next_at=due)
                return ""
            return self._finished(routine, {**state, "run_id": run_id}, ok, seen,
                                  "probe" if phase == "probe" else "run")  # fmt: skip
        due = self._next_at.get(routine.name, float(state.get("next_at") or 0))
        if now < due:
            return ""
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        if routine.max_per_day and state.get("day") == day and int(state.get("runs_today") or 0) >= routine.max_per_day:
            return ""
        next_at = now + routine.interval  # the interval is how often to look, work or not
        if routine.probe:
            return self._start_probe(routine, next_at)
        return self._start(routine, state, "run", next_at=next_at)

    def _start_probe(self, routine: Routine, next_at: float) -> str:
        run_id, started = new_run_id(), self.clock()
        self._next_at[routine.name] = next_at
        self._probes[routine.name] = (run_id, started)
        try:
            self.owner.start(routine.probe, run_id)
        except OwnerRunError:
            self._probes.pop(routine.name, None)
            self._next_at[routine.name] = self.clock() + routine.retry_seconds
            raise
        return ""

    def _start(self, routine: Routine, state: Mapping[str, Any], phase: str, *, next_at: float | None = None) -> str:
        run_id = new_run_id()
        changes: dict[str, Any] = {"phase": phase, "run_id": run_id, "started": self.clock()}
        if next_at is not None:
            changes["next_at"] = next_at
        if phase == "run":
            day = time.strftime("%Y-%m-%d", time.gmtime(self.clock()))
            before = int(state.get("runs_today") or 0) if state.get("day") == day else 0
            changes.update(day=day, runs_today=before + 1)
        self._fact(routine, **changes)  # recorded first: a start that times out is found by its state, not redone
        try:
            self.owner.start(routine.probe if phase == "probe" else routine.run, run_id)
        except OwnerRunError:
            self._fact(routine, phase="", next_at=self.clock() + routine.retry_seconds)
            raise
        return "started" if phase == "run" else ""

    def _finished(self, routine: Routine, state: Mapping[str, Any], ok: bool, seen: RunState, what_ran: str) -> str:
        failing = bool(state.get("failing"))
        changes: dict[str, Any] = {"phase": "", "last_result": "ok" if ok else seen.state, "failing": not ok,
                                   "last_exit": seen.exit, "last_tail": seen.tail[-600:]}  # fmt: skip
        if ok:
            changes.update(failures=0, failing_since=None, failed_phase=None)
        else:
            failures = _whole(state.get("failures")) + 1
            changes.update(failures=failures, failing_since=state.get("failing_since") or self.clock(),
                           next_at=self.clock() + retry_after(routine, failures), failed_phase=what_ran)  # fmt: skip
            if what_ran == "run":  # a failed run does not use up the day's runs
                changes["runs_today"] = max(0, _whole(state.get("runs_today")) - 1)
        self._fact(routine, **changes)
        if not ok and not failing:
            what = (
                "ended without an exit code (time limit, or it never started)"
                if seen.state == "lost"
                else f"failed (exit {seen.exit})"
            )
            what = f"{what_ran} {what}"
            self.notifier.notify(Notice(f"routine:{routine.name}:{state.get('run_id')}", f"routine {routine.name}",
                                        f"{what}; it is tried again in {routine.retry_seconds}s. Last output:\n"
                                        f"{seen.tail[-800:]}", True))  # fmt: skip
        if ok and failing:
            self.notifier.notify(Notice(f"routine:{routine.name}:{state.get('run_id')}", f"routine {routine.name}",
                                        "works again", False))  # fmt: skip
        return "done" if ok else f"{what_ran} failed ({seen.state}, exit {seen.exit})"


def retry_after(routine: Routine, failures: int) -> int:
    """Seconds before the next try after ``failures`` failures in a row: ``retry_seconds``, doubled for..."""
    doubled = routine.retry_seconds << min(max(0, failures - BACKOFF_AFTER + 1), 16)
    return max(routine.retry_seconds, min(MAX_RETRY_SECONDS, doubled))


def _whole(value: object) -> int:
    return int(value) if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0
