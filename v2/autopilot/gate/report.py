"""The owner's view: one daily report, a weekly global patrol, and notices merged into the report (SPEC §3, §7).

* ``Digest`` stands in front of the real notification channel. Every notice is kept in the ledger once
  per cause; an urgent one (anything at the production stage) goes out at once, the others wait for the
  daily report, merged by ticket.
* The daily report puts first what has waited for the owner longer than ``pin_days`` (it stays safe and
  is not approved by default, and nobody is nagged twice), then everything else that waits for the
  owner with the one command that moves it, intake stopped by the per-repository allowance, what was
  finished, the notices since the last report, and the week's numbers.
* The weekly patrol adds up the segment times of the tickets finished that week, names the largest one
  or two and their recurring causes, proposes one improvement for the largest with the number it should
  move and by how much, and checks earlier proposals against the same number. It also names reviewers
  whose last ten verdicts were all passes or all rejections (SPEC §5.3).
"""

from __future__ import annotations

import datetime
import posixpath
import statistics
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from autopilot.gate import checklist
from autopilot.gate.approvals import approve_hint
from autopilot.gate.flow import TicketFlow
from autopilot.gate.retro import RETRO
from autopilot.kernel import locks
from autopilot.kernel.interfaces import Notice, Notifier
from autopilot.kernel.ledger import Event, EventKind, Ledger
from autopilot.kernel.redact import redact
from autopilot.kernel.states import State

NOTICE = "notice"
REPORTS = "reports"
WEEK = 7 * 86400
DAY = 86400
EXPECTED_GAIN = 0.25  # a proposal says it cuts its number by a quarter; below that it did not help
MIN_TICKETS = 3  # fewer finished tickets than this: no conclusion either way
STREAK = 10
NORMAL_REWORK = 1  # a ticket sent back this often or less did what review is for: it says nothing
# The gate's own words when a ticket goes to the owner because acceptance failed or review went round in circles:
# the painful cases the retrospective (finished tickets only) never sees. Matched in the gate's reason, not free text.
STUCK_KINDS = (("failed acceptance", "failed acceptance"), ("does not converge", "review does not converge"))
STUCK_PATHS = 8  # touched paths listed per stuck ticket
LONG_WAIT_HOURS = 4  # a wait for a resource (a login, a tool) longer than this is news in the daily report
COST_FACTOR, COST_MIN_TICKETS = 5.0, 5  # a ticket costing this many times its repository's median is flagged,
# once the repository has this many other priced tickets to take a median of
COST_FLOOR_USD = 1.0  # ... and only above this much: a cheap ticket doubling its price is no finding
# Reasons the gate itself gives when it asks the owner because something broke, not because a decision is
# the owner's. Anchored at the start (the reasons are the gate's own words), never searched in free text.
_FAULT_PREFIXES = (
    "unexpected ", "code host", "could not publish", "the outcome of merging", "the code host refused",
    "merge refused", "work room failed", "test runs failed", "reviewer ", "cannot be withdrawn", "needs ",
    "pull request #",
)  # fmt: skip


@dataclass
class Digest:
    """A notifier that keeps every notice once in the ledger and sends only urgent ones right away."""

    ledger: Ledger
    inner: Notifier
    name: str = "digest"
    _seen: set[str] | None = field(default=None, repr=False)

    def notify(self, notice: Notice) -> None:
        if self._seen is not None and notice.dedupe_key in self._seen:
            return
        notice = Notice(notice.dedupe_key, redact(notice.title), redact(notice.body), notice.urgent)
        # The scheduler and its ticket workers each have a digest: the check and the record are made under
        # one lock, against the ledger as it is now, so a notice goes out once whoever sends it.
        with locks.held(self.ledger.lock_path("notice")):
            self._seen = {str(e.payload.get("key")) for e in _notices(self.ledger)}
            if notice.dedupe_key in self._seen:
                return
            if notice.urgent:
                self.inner.notify(notice)  # sent before it is recorded: a crash between repeats it, never loses it
            self.ledger.record(
                EventKind.GATE_DECISION, None,
                {"gate": NOTICE, "key": notice.dedupe_key, "title": notice.title, "body": notice.body[:2000],
                 "urgent": notice.urgent},
            )  # fmt: skip
            self._seen.add(notice.dedupe_key)


@dataclass
class Fanout:
    """Several channels as one: every channel gets the notice, and a failing one does not keep it from the rest
    (its failure is raised after all were tried, so the notice is sent again, never lost)."""

    channels: tuple[Notifier, ...]
    name: str = "fanout"

    def notify(self, notice: Notice) -> None:
        failure: Exception | None = None
        for channel in self.channels:
            try:
                channel.notify(notice)
            except Exception as error:  # noqa: BLE001 - the other channels still get it
                failure = failure or error
        if failure is not None:
            raise failure


def _notices(ledger: Ledger) -> list[Event]:
    return [e for e in ledger.events(kind=EventKind.GATE_DECISION) if e.payload.get("gate") == NOTICE]


@dataclass
class Reports:
    ledger: Ledger
    flow: TicketFlow
    channel: Notifier  # the real channel, not the digest
    clock: Callable[[], float] = time.time
    delivery: Any = None
    pin_days: int = 3
    hour: int = 9  # local hour after which the day's report goes out
    weekday: int = 0  # the patrol runs with the report of this day (0 = Monday)

    def run_once(self) -> None:
        """Send the daily report (and on the patrol day the weekly patrol) once, after ``hour``."""
        now = self.clock()
        local = time.localtime(now)
        if local.tm_hour < self.hour:
            return
        day = time.strftime("%Y-%m-%d", local)
        sent = self.ledger.facts(REPORTS)
        if sent.get("daily") != day:
            if sent.get("due_day") != day:
                # The report's cut is fixed before it is sent: a retry after a crash reports up to the same
                # point, and whatever comes after goes into the next report, never into neither.
                self.ledger.record(EventKind.FACT, REPORTS, {"due_day": day, "due_upto": self._last_seq()})
                sent = self.ledger.facts(REPORTS)
            upto = _int(sent.get("due_upto"))
            body = self.daily(upto=upto)
            self.channel.notify(Notice(f"daily:{day}", f"autopilot daily report {day}", body, False))
            self.ledger.record(EventKind.FACT, REPORTS, {"daily": day, "daily_seq": upto})
        # Due once a patrol day (at or before today) has passed without a patrol: a missed day is caught up.
        patrol_day = (datetime.date.fromisoformat(day) - datetime.timedelta((local.tm_wday - self.weekday) % 7))
        if str(sent.get("weekly") or "") < patrol_day.isoformat():
            body = self.weekly(record=True, period=day)
            self.channel.notify(Notice(f"weekly:{day}", f"autopilot weekly patrol {day}", body, False))
            self.ledger.record(EventKind.FACT, REPORTS, {"weekly": day, "weekly_at": now})

    # -- the daily report ----------------------------------------------------

    def daily(self, *, upto: int | None = None) -> str:
        """The report as of now; notices and finished tickets after the last report (up to ``upto``)."""
        now = self.clock()
        since_seq = _int(self.ledger.facts(REPORTS).get("daily_seq"))
        window = (since_seq, upto if upto is not None else self._last_seq())
        pinned, waiting = self._waiting(now)
        lines = [f"autopilot daily report {time.strftime('%Y-%m-%d %H:%M', time.localtime(now))}"]
        if pinned:
            lines += ["", f"== Waiting for you more than {self.pin_days} days (kept safe, not approved)"]
            lines += pinned
        waiting += self._checklist_due(now)
        lines += ["", "== Waiting for you"] + (waiting or ["- nothing"])
        stopped = self._intake_stopped()
        if stopped:
            lines += ["", "== Not taking new tickets"] + stopped
        long_waits = self._long_resource_waits(now)
        if long_waits:
            lines += ["", f"== Waiting for a resource more than {LONG_WAIT_HOURS} h (not yours to approve)"]
            lines += long_waits
        lines += ["", "== Finished since the last report"] + (self._finished(window) or ["- nothing"])
        lines += ["", "== Notices since the last report"] + (self._notices_since(window) or ["- none"])
        stuck = self._stuck(now)
        if stuck:
            lines += ["", "== Sent to you in the last 7 days for failed acceptance or review that does not converge"]
            lines += stuck
        lines += ["", "== The last 7 days"] + self._numbers(now)
        return redact("\n".join(lines) + "\n")

    def _checklist_due(self, now: float) -> list[str]:
        """A repository's checklist batch, when one is ready and none was signed in the last month (SPEC §7)."""
        out = []
        for repo in sorted({e.repo for e in checklist.entries(self.ledger)}):
            last = checklist.last_batch_at(self.ledger, repo)
            if last is not None and now - last < checklist.BATCH_DAYS * DAY:
                continue  # signed this month: no need to count anything
            changes = checklist.batch(self.ledger, repo)
            if changes:
                out.append(f"- {repo}: this month's checklist batch, {len(changes)} change(s), one signature for all:"
                           f" {checklist.describe(changes)}. {approve_hint('checklist', repo)}")  # fmt: skip
        return out

    def _waiting(self, now: float) -> tuple[list[str], list[str]]:
        pinned: list[str] = []
        waiting: list[str] = []
        for ticket in self.ledger.tickets(State.WAITING_HUMAN, State.EXHAUSTED):
            current = self.ledger.ticket(ticket)
            if self.flow.issue_gone(ticket):
                continue  # its issue was closed or taken from the owner: nothing here is the owner's to do
            moved = self.ledger.events(kind=EventKind.TICKET, ticket_id=ticket)[-1]
            why = str(moved.payload.get("reason", ""))[:300]
            wants = self.ledger.facts(ticket).get("needs_approval")
            if current.state is State.WAITING_HUMAN and isinstance(wants, dict):
                hint = approve_hint("merge", ticket)
            else:
                hint = approve_hint("resume", ticket)
            line = f"- {ticket} [{current.state.value}, {_age(now - moved.ts)}]: {why}\n  {hint}"
            (pinned if now - moved.ts > self.pin_days * DAY else waiting).append(line)
        for row in self.delivery.status() if self.delivery is not None else []:
            for reason, entry in (row.get("freezes") or {}).items():
                since = float(entry.get("since") or now)
                how = (
                    "lifts by itself once each environment records the migration"
                    if reason == "migration"
                    else approve_hint("release", row["repo"], row["target"], reason)
                )
                line = (
                    f"- {row['repo']} {row['target']} frozen ({reason}, {_age(now - since)}): "
                    f"{str(entry.get('why', ''))[:300]}\n  {how}"
                )
                (pinned if now - since > self.pin_days * DAY else waiting).append(line)
        return pinned, waiting

    def _intake_stopped(self) -> list[str]:
        out = []
        for cfg in self.flow.repos.values():
            limit = (cfg.limits or self.flow.limits).max_published_open
            count = self.ledger.published_open(cfg.repo)
            if count >= limit:
                out.append(f"- {cfg.repo}: {count} pushed tickets are not closed yet (allowance {limit})")
        return out

    def _finished(self, window: tuple[int, int]) -> list[str]:
        out = []
        for event in self.ledger.events(kind=EventKind.TICKET):
            ended = event.payload.get("to") in ("closed", "released", "exhausted")
            if not ended or not window[0] < event.seq <= window[1]:
                continue
            ticket = str(event.ticket_id)
            first = self.ledger.events(kind=EventKind.TICKET, ticket_id=ticket)[0]
            out.append(f"- {ticket} {event.payload.get('to')} after {_age(event.ts - first.ts)}")
        return out

    def _notices_since(self, window: tuple[int, int]) -> list[str]:
        grouped: dict[str, list[str]] = defaultdict(list)
        for event in _notices(self.ledger):
            if not window[0] < event.seq <= window[1]:
                continue
            title = str(event.payload.get("title", ""))
            subject, _, rest = title.partition(": ")
            mark = "(sent at once) " if event.payload.get("urgent") else ""
            first = str(event.payload.get("body", "")).splitlines()[0:1]
            grouped[subject].append(f"  {mark}{rest or title}: {(first[0] if first else '')[:240]}")
        return [line for subject, items in grouped.items() for line in [f"- {subject}", *items]]

    def _numbers(self, now: float) -> list[str]:
        durations = [d for _, d in self._closed_within(now - WEEK, now)]
        actions = self._owner_actions(now - WEEK)
        recent = [e.payload for e in self.ledger.events(kind=EventKind.COST) if e.ts >= now - WEEK]
        costs = [payload.get("usd") for payload in recent]
        cost = sum(_number(usd) for usd in costs)
        unpriced = sum(1 for usd in costs if usd is None)
        # Subscription runs have no bill: their cost is the gate's estimate at the configured public list prices.
        estimated = sum(_number(p.get("usd")) for p in recent if p.get("cost_source") == "list_price")
        lines = [f"- tickets closed: {len(durations)}"]
        if durations:
            lines.append(f"- issue to production verified: median {_age(statistics.median(durations))}, "
                         f"P90 {_age(_p90(durations))}")  # fmt: skip
        lines.append(f"- owner actions: {actions} (goal: at most 2 a week)")
        asks = self._owner_asks(now - WEEK)
        if asks:
            parts = ", ".join(f"{name} {asks[name]}" for name in ASK_CAUSES if asks.get(name))
            lines.append(f"- owner asked {sum(asks.values())} times: {parts}"
                         " (system faults are the gate's to fix, they are not approvals)")  # fmt: skip
        # A cost that leaves out calls whose price the CLI did not report is a lower bound, and says so.
        partial = f" (at least: {unpriced} model call(s) reported no cost)" if unpriced else ""
        guess = f" (of which {estimated:.2f} USD estimated at list prices)" if estimated else ""
        lines.append(f"- model cost: {cost:.2f} USD{guess}{partial}")
        lines += self._burning(now)
        return lines

    def _owner_asks(self, start: float) -> Counter[str]:
        """Every time in the window that the owner was called in, by cause (SPEC §2: the measure of autonomy)."""
        out: Counter[str] = Counter()
        for event in self.ledger.events(kind=EventKind.TICKET):
            if event.ts >= start and event.payload.get("to") in ("waiting_human", "exhausted"):
                out[ask_cause(str(event.payload.get("wake") or ""), str(event.payload.get("reason", "")),
                              str(event.payload.get("to")))] += 1  # fmt: skip
        return out

    def _slot_seconds(self, start: float, end: float) -> dict[str, float]:
        """Seconds each ticket held an execution slot (claimed or running) inside the window."""
        out: dict[str, float] = defaultdict(float)
        held: dict[str, float] = {}
        for event in self.ledger.events(kind=EventKind.TICKET):
            ticket, ts = str(event.ticket_id), event.ts
            if ticket in held:
                out[ticket] += max(0.0, min(ts, end) - max(held.pop(ticket), start))
            if event.payload.get("to") in ("claimed", "running"):
                held[ticket] = ts
        for ticket, since in held.items():
            out[ticket] += max(0.0, end - max(since, start))
        return out

    def _burning(self, now: float) -> list[str]:
        """Slot hours spent against what came out, and money spent on tickets that never made a candidate."""
        start = now - WEEK
        hours = sum(self._slot_seconds(start, now).values()) / 3600
        delivered = len(self._closed_within(start, now))
        spent: defaultdict[str, float] = defaultdict(float)
        for event in self.ledger.events(kind=EventKind.COST):
            if event.ts >= start and event.ticket_id is not None:
                spent[event.ticket_id] += _number(event.payload.get("usd"))
        wasted = {t: usd for t, usd in spent.items() if usd > 0 and not self._made_candidate(t)}
        out = [f"- slot hours used: {hours:.1f} h, tickets delivered: {delivered}"]
        if hours >= 1 and delivered == 0:
            out[0] += "  <- burning without output"
        if wasted:
            out.append(f"- model cost on {len(wasted)} ticket(s) that never made a candidate: "
                       f"{sum(wasted.values()):.2f} USD  <- burning without output")  # fmt: skip
        return out

    def _made_candidate(self, ticket: str) -> bool:
        return any(e.payload.get("to") in ("published", "merged") for e in
                   self.ledger.events(kind=EventKind.TICKET, ticket_id=ticket))  # fmt: skip

    def _long_resource_waits(self, now: float) -> list[str]:
        """Tickets that have waited for a resource for hours on one cause. A short wait is a normal refresh."""
        out = []
        for ticket in self.ledger.tickets(State.WAITING_RESOURCE):
            events = self.ledger.events(kind=EventKind.TICKET, ticket_id=ticket)
            last = events[-1]
            cause = _cause(str(last.payload.get("reason", "")))
            since = last.ts
            for event in reversed(events[:-1]):
                target = event.payload.get("to")
                if target == "waiting_resource" and _cause(str(event.payload.get("reason", ""))) == cause:
                    since = event.ts
                elif target not in ("claimed", "running", "waiting_resource"):
                    break
            if now - since > LONG_WAIT_HOURS * 3600:
                out.append(f"- {ticket} [{_age(now - since)}]: {str(last.payload.get('reason', ''))[:300]}")
        return out

    def _stuck(self, now: float) -> list[str]:
        """Tickets that went to the owner in the last 7 days because acceptance failed or review did not converge,
        with the paths their change touched and the gate's reason, masked: the hot spots to turn into hard checks
        in the target repository. Deterministic; the retrospective's isolation (SPEC §7) is not involved."""
        latest: dict[str, tuple[Event, str]] = {}
        for event in self.ledger.events(kind=EventKind.TICKET):
            if event.ticket_id is None or event.ts < now - WEEK or event.payload.get("to") != "waiting_human":
                continue
            reason = str(event.payload.get("reason", ""))
            kind = next((name for word, name in STUCK_KINDS if word in reason), None)
            if kind is not None:
                latest[event.ticket_id] = (event, kind)
        out: list[str] = []
        folders: Counter[str] = Counter()
        for ticket, (event, kind) in sorted(latest.items(), key=lambda item: item[1][0].seq):
            paths = self._touched(ticket)
            folders.update({posixpath.dirname(p) or "." for p in paths})
            when = time.strftime("%m-%d %H:%M", time.localtime(event.ts))
            line = f"- {ticket} [{kind}, {when}]: {redact(str(event.payload.get('reason', '')))[:240]}"
            if paths:
                more = f" (+{len(paths) - STUCK_PATHS})" if len(paths) > STUCK_PATHS else ""
                line += f"\n  touched: {', '.join(paths[:STUCK_PATHS])}{more}"
            out.append(line)
        repeated = [f"{folder} ({n})" for folder, n in folders.most_common(5) if n > 1]
        if repeated:
            out.append(f"- folders in more than one of them: {', '.join(repeated)}")
        return out

    def _touched(self, ticket: str) -> list[str]:
        """The paths a ticket's change touches, from the gate's mirror; none when it cannot be read."""
        facts = self.ledger.facts(ticket)
        if not facts.get("head") or not facts.get("base"):
            return []
        try:
            mirror = self.flow.mirrors(self.ledger.ticket_repo(ticket))
            return sorted(c.path for c in mirror.changes(str(facts["base"]), mirror.tree_of(str(facts["head"]))))
        except Exception:  # noqa: BLE001 - a report never fails on one ticket's history
            return []

    def _closed_within(self, start: float, end: float) -> list[tuple[str, float]]:
        out = []
        for event in self.ledger.events(kind=EventKind.TICKET):
            if event.payload.get("to") == "closed" and start <= event.ts <= end:
                first = self.ledger.events(kind=EventKind.TICKET, ticket_id=event.ticket_id)[0]
                out.append((str(event.ticket_id), event.ts - first.ts))
        return out

    def _owner_actions(self, start: float) -> int:
        """Signed approvals, plus pull requests the owner merged by hand (SPEC §2)."""
        approvals = sum(
            1 for e in self.ledger.events(kind=EventKind.HUMAN_ACTION)
            if e.ts >= start and e.payload.get("action") == "approval"
        )  # fmt: skip
        merged_by_hand = sum(
            1 for e in self.ledger.events(kind=EventKind.TICKET)
            if e.ts >= start and e.payload.get("to") == "merged" and e.payload.get("by_owner")
        )  # fmt: skip
        return approvals + merged_by_hand

    def _last_seq(self) -> int:
        events = self.ledger.events()
        return events[-1].seq if events else 0

    # -- the weekly patrol ---------------------------------------------------

    def weekly(self, *, record: bool = False, period: str = "") -> str:
        now = self.clock()
        tickets = self._week_segments(now - WEEK, now)
        lines = [f"autopilot weekly patrol {time.strftime('%Y-%m-%d', time.localtime(now))}",
                 f"tickets finished in the last 7 days: {len(tickets)}"]  # fmt: skip
        totals: Counter[str] = Counter()
        for segments in tickets.values():
            totals.update(segments)
        whole = sum(totals.values())
        proposal: dict[str, Any] | None = None
        if whole > 0:
            lines += ["", "== Where the time went"]
            for name, seconds in totals.most_common():
                lines.append(f"- {name}: {_age(seconds)} ({seconds / whole:.0%})")
            biggest = [name for name, _ in totals.most_common(2)]
            causes = self._causes(set(tickets), now - WEEK)
            lines += ["", "== Recurring causes"] + (causes or ["- none recorded"])
            proposal = self._propose(biggest[0], tickets, now, causes)
            if proposal is not None:
                lines += ["", "== Proposal (the largest segment only)", f"- {proposal['text']}",
                          f"  measured by: median {proposal['segment']} time per ticket, now "
                          f"{_age(proposal['baseline'])}; expected: down {EXPECTED_GAIN:.0%} or more"]  # fmt: skip
        costly = self._costly(now)
        if costly:
            lines += ["", "== Tickets far more expensive than their repository's usual"] + costly
        checked = self._recheck(now)
        if checked:
            lines += ["", "== Earlier proposals, same measure"] + checked
        stuck = self._stuck(now)
        if stuck:
            lines += ["", "== Stuck hot spots: failed acceptance or review that does not converge (last 7 days)"]
            lines += stuck
        streaks = self._reviewer_streaks()
        if streaks:
            lines += ["", "== Reviewers to look at (SPEC §5.3)"] + streaks
        if record and proposal is not None:
            # One proposal per patrol: a patrol sent again (after a failed send) replaces its own proposal.
            proposal["period"] = period or time.strftime("%Y-%m-%d", time.localtime(now))
            earlier = self.ledger.facts("patrol").get("proposals")
            kept = (
                [p for p in earlier if isinstance(p, dict) and p.get("period") != proposal["period"]]
                if isinstance(earlier, list)
                else []
            )
            self.ledger.record(EventKind.FACT, "patrol", {"proposals": [*kept, proposal][-20:]})
        return redact("\n".join(lines) + "\n")

    def _week_segments(self, start: float, end: float) -> dict[str, dict[str, float]]:
        """Segment seconds of each ticket finished in the window: the retrospective's numbers, plus the time
        from merge to production verified (delivery)."""
        out: dict[str, dict[str, float]] = {}
        for event in self.ledger.events(kind=EventKind.TICKET):
            if event.payload.get("to") not in ("closed", "exhausted", "released") or not start <= event.ts <= end:
                continue
            ticket = str(event.ticket_id)
            retro = self.ledger.facts(ticket).get(RETRO)
            seconds = retro.get("seconds") if isinstance(retro, dict) else None
            segments = {str(k): float(v) for k, v in (seconds or {}).items() if isinstance(v, (int, float))}
            merged = [e.ts for e in self.ledger.events(kind=EventKind.TICKET, ticket_id=ticket)
                      if e.payload.get("to") == "merged"]  # fmt: skip
            if merged and event.payload.get("to") == "closed":
                segments["deliver"] = event.ts - merged[-1]
            out[ticket] = segments
        return out

    def _causes(self, tickets: set[str], start: float) -> list[str]:
        waits: Counter[str] = Counter()
        rework: Counter[str] = Counter()
        defects: Counter[str] = Counter()
        for ticket in tickets:
            for event in self.ledger.events(kind=EventKind.TICKET, ticket_id=ticket):
                if event.payload.get("to") in ("waiting_human", "waiting_resource"):
                    waits[_cause(str(event.payload.get("reason", "")))] += 1
            retro = self.ledger.facts(ticket).get(RETRO)
            if isinstance(retro, dict):
                sent_back = {str(k): int(v) for k, v in (retro.get("rework") or {}).items() if int(v) > 0}
                if sum(sent_back.values()) > NORMAL_REWORK:  # one rework and then approval is not a finding
                    rework.update(sent_back)
                    defects.update({str(k): int(v) for k, v in (retro.get("defect_categories") or {}).items()})
        out = [f"- waited on: {reason} ({n}x)" for reason, n in waits.most_common(3) if n > 1]
        out += [f"- sent back by: {reason} ({n}x)" for reason, n in rework.most_common(3) if n > 1]
        out += [f"- review findings: {category} ({n}x)" for category, n in defects.most_common(3) if n > 1]
        return out

    def _propose(
        self, segment: str, tickets: Mapping[str, Mapping[str, float]], now: float, causes: Sequence[str]
    ) -> dict[str, Any] | None:
        """One improvement for the largest segment, or none: time spent writing or reviewing with no cause that
        came back is the normal cost of the work (one rework and then approval is how review is meant to go)."""
        values = [t.get(segment, 0.0) for t in tickets.values()]
        if segment in ("write", "review") and not causes:
            return None
        cause = next((c[2:] for c in causes), "no single cause stood out")
        text = {
            "waiting": f"cut the most common wait ({cause}): make the resource it waits for available sooner",
            "review": f"cut review rework ({cause}): add a report-only checklist item for the most common finding",
            "write": f"shorten writing ({cause}): hand the writer the repository's lessons and feature map first",
            "ci": "shorten CI: look at the slowest required check of these tickets",
            "tests": "shorten the gate's test runs: look at the slowest test files of these tickets",
            "deliver": f"shorten merge to production verified ({cause}): look at convergence and verification time",
        }.get(segment, f"look at {segment}")
        return {"segment": segment, "text": text, "baseline": statistics.median(values) if values else 0.0,
                "made_at": now, "tickets": len(values)}  # fmt: skip

    def _costly(self, now: float) -> list[str]:
        """Tickets finished this week that cost far more than the median of their own repository's other tickets."""
        priced: dict[str, dict[str, float]] = defaultdict(dict)
        for event in self.ledger.events(kind=EventKind.FACT):
            retro = event.payload.get(RETRO)
            if isinstance(retro, dict) and event.ticket_id is not None and _number(retro.get("cost_usd")) > 0:
                priced[str(retro.get("repo") or self.ledger.ticket_repo(event.ticket_id))][event.ticket_id] = _number(
                    retro["cost_usd"]
                )
        week = {t for t, _ in self._week_segments(now - WEEK, now).items()}
        out = []
        for repo, costs in sorted(priced.items()):
            for ticket in sorted(week & set(costs)):
                others = [c for t, c in costs.items() if t != ticket]
                if len(others) < COST_MIN_TICKETS:
                    continue
                usual = statistics.median(others)
                if costs[ticket] >= COST_FLOOR_USD and costs[ticket] >= COST_FACTOR * usual:
                    out.append(f"- {ticket}: {costs[ticket]:.2f} USD, {costs[ticket] / usual:.1f}x the median"
                               f" {usual:.2f} USD of the {len(others)} other tickets of {repo}")  # fmt: skip
        return out

    def _recheck(self, now: float) -> list[str]:
        earlier = self.ledger.facts("patrol").get("proposals")
        out = []
        for proposal in earlier if isinstance(earlier, list) else []:
            if not isinstance(proposal, dict) or now - float(proposal.get("made_at", now)) < WEEK:
                continue
            segment, baseline = str(proposal.get("segment")), float(proposal.get("baseline") or 0)
            adopted = proposal.get("adopted_at")
            if not isinstance(adopted, (int, float)):
                # Only a change that went live can be judged by what followed it (SPEC §7).
                out.append(f"- {proposal.get('text')}: not adopted; adopting it is a rule change the owner approves")
                continue
            after = [t.get(segment, 0.0) for t in self._week_segments(float(adopted), now).values()]
            if len(after) < MIN_TICKETS:
                verdict = f"too few tickets since ({len(after)}); no conclusion yet"
            elif statistics.median(after) <= baseline * (1 - EXPECTED_GAIN):
                verdict = f"helped: median {segment} {_age(baseline)} -> {_age(statistics.median(after))}; keep it"
            else:
                verdict = (f"did not help: median {segment} {_age(baseline)} -> {_age(statistics.median(after))};"
                           " take it back")  # fmt: skip
            out.append(f"- {proposal.get('text')}: {verdict}")
        return out

    def _reviewer_streaks(self) -> list[str]:
        verdicts: dict[str, list[str]] = defaultdict(list)
        for event in self.ledger.events(kind=EventKind.EVIDENCE):
            if event.payload.get("kind") == "review" and event.payload.get("family"):
                verdicts[str(event.payload["family"])].append(str(event.payload.get("verdict")))
        out = []
        for family, seen in sorted(verdicts.items()):
            last = seen[-STREAK:]
            if len(last) == STREAK and len(set(last)) == 1:
                kind = "passed" if last[0] == "pass" else "rejected"
                out.append(f"- {family}: the last {STREAK} reviews all {kind}; check whether it still judges")
        return out


ASK_CAUSES = ("approval", "system fault", "stuck work")


def ask_cause(wake: str, reason: str, to: str) -> str:
    """Why the owner was called in: a real approval (the gate asked for a signature or a hand merge), a fault of the
    system's own (a host, a reviewer, a tool, a bug), or work that did not converge. Decided from the wake the
    gate set and the start of the gate's own reason, never from free text."""
    if wake.startswith(("approval:", "owner-merge:")):
        return "approval"
    if to != "exhausted" and (reason.startswith(_FAULT_PREFIXES) or reason.endswith("configure more reviewers")):
        return "system fault"
    return "stuck work"


def _cause(reason: str) -> str:
    """A wait reason without its particulars (numbers, hashes, quoted text), so equal causes group."""
    words = []
    for word in reason.split()[:8]:
        if any(ch.isdigit() for ch in word) or word.startswith(("'", '"', "#")):
            words.append("…")
        else:
            words.append(word.strip(":,."))
    return " ".join(words) or "unspecified"


def _age(seconds: float) -> str:
    seconds = max(0.0, seconds)
    if seconds < 3600:
        return f"{seconds / 60:.0f} min"
    if seconds < 2 * DAY:
        return f"{seconds / 3600:.1f} h"
    return f"{seconds / DAY:.1f} days"


def _p90(values: Sequence[float]) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(0.9 * len(ordered)))]


def _number(value: object) -> float:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0.0


def _int(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0
