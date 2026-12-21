"""Command line: ``python -m autopilot config show|describe|check`` (SPEC §4.4)."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import time
import traceback
from collections.abc import Callable
from pathlib import Path
from typing import IO, TYPE_CHECKING

if TYPE_CHECKING:
    from autopilot.gate.workers import Workers
    from autopilot.wiring import Gate

from autopilot.kernel.config import ConfigError
from autopilot.kernel.options import BUILTIN
from autopilot.settings import Selection, effective, read_toml, validate_host, validate_policy


def parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="autopilot")
    commands = parser.add_subparsers(dest="command", required=True)  # config | run
    config = commands.add_parser("config", help="inspect configuration").add_subparsers(dest="action", required=True)
    config.add_parser("describe", help="list every option: type, default, range, what it affects")
    for name, text in (
        ("show", "print the effective configuration for a repository and ticket class, and where each value is from"),
        ("check", "validate the files; exit 1 on any unknown key, wrong type or out-of-range value"),
    ):
        sub = config.add_parser(name, help=text)
        sub.add_argument("--host", type=Path, help="host configuration file (TOML)")
        sub.add_argument("--policy", type=Path, help="the repository's policy file (TOML)")
        if name == "show":
            sub.add_argument("--confirmed", type=Path, help="the owner-confirmed version of the policy file")
            sub.add_argument("--repo", help="repository name as written in the host file")
            sub.add_argument("--risk", help="risk class of the ticket")
            sub.add_argument("--priority", help="priority class of the ticket")
    run = commands.add_parser("run", help="run the gate: one pass, or passes at an interval")
    run.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    run.add_argument("--once", action="store_true", help="one pass, then exit")
    run.add_argument("--interval", type=int, default=300, help="seconds between passes")
    worker = commands.add_parser("work-ticket", help="internal: the scheduler's worker for one ticket")
    worker.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    worker.add_argument("ticket")
    worker.add_argument("--code-version", default="", help="the scheduler's code version (a fault records it)")
    exam = commands.add_parser("exam", help="run the review exam: detection and false-positive rate per reviewer")
    exam.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    exam.add_argument("--questions", type=Path, required=True, help="folder of question files")
    exam.add_argument("--out", type=Path, help="write the full report (JSON) here")
    exam.add_argument("--agents", help="comma-separated reviewer names (default: the configured reviewers)")
    exam.add_argument("--parallel", type=int, default=3)
    ticket = commands.add_parser("ticket", help="see and steer tickets").add_subparsers(dest="action", required=True)
    listing = ticket.add_parser("list", help="every ticket with its state and what it waits for")
    listing.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    holding = ticket.add_parser("hold", help="put the hold label on an issue, release the ticket, and drop its claim")
    holding.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    holding.add_argument("--reason", default="taken over by the owner", help="why the ticket is held and released")
    holding.add_argument("ticket", help="ticket id, for example owner/repo#123")
    delivery = commands.add_parser("delivery", help="see and steer deployment").add_subparsers(
        dest="action", required=True
    )
    status = delivery.add_parser("status", help="what each target runs, has verified, and why it is frozen")
    status.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    report = commands.add_parser("report", help="the daily report (and, with --weekly, the global patrol)")
    report.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    report.add_argument("--weekly", action="store_true", help="the weekly global patrol instead")
    doctor = commands.add_parser("doctor", help="check this host and each repository before merging by itself")
    doctor.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    brake = commands.add_parser("brake", help="the quality brake: is merging paused, and why")
    brake.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    shadow = commands.add_parser("shadow", help="shadow run before the switch from v1 (SPEC §8)").add_subparsers(
        dest="action", required=True
    )
    shadow_run = shadow.add_parser("run", help="one pass: v2's decisions next to v1's, reading only")
    shadow_run.add_argument("--v1", type=Path, required=True, help="v1's state as install/shadow_copy.py prints it")
    shadow_run.add_argument("--out", type=Path, required=True, help="folder for the shadow's records")
    shadow_run.add_argument("--token-file", type=Path, required=True, help="GitHub token file (used for GET only)")
    shadow_run.add_argument("--settings", type=Path, help="per-repository additions v1 does not say (TOML)")
    shadow_fail = shadow.add_parser("failed", help="record a pass that could not start (for the hourly job)")
    shadow_fail.add_argument("--out", type=Path, required=True, help="folder for the shadow's records")
    shadow_fail.add_argument("why", help="what went wrong")
    shadow_sum = shadow.add_parser("summary", help="days observed and every unexplained difference")
    shadow_sum.add_argument("--out", type=Path, required=True, help="folder with the shadow's records")
    checks = commands.add_parser("checklist", help="checks learned from recurring lessons (SPEC §7)").add_subparsers(
        dest="action", required=True
    )
    checks_list = checks.add_parser("list", help="every entry: trigger, status, hits; and what waits to be signed")
    checks_list.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    checks_seed = checks.add_parser("seed", help="install a repository's own report-only checks from a seed file")
    checks_seed.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    checks_seed.add_argument("repo", help="repository, for example owner/name")
    checks_seed.add_argument("file", type=Path, help="seed file, see install/checklist.seeds.example.toml")
    mem = commands.add_parser("memory", help="four-layer repository memory and offline Dreaming").add_subparsers(
        dest="action", required=True
    )
    mem_list = mem.add_parser("list", help="memory status, consolidated topics and pending lessons per repository")
    mem_list.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    mem_show = mem.add_parser("show", help="print a repository's index.md and consolidated topic guides")
    mem_show.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    mem_show.add_argument("repo", help="repository, for example owner/name")
    mem_show.add_argument("--topic", default="", help="optional topic slug (default: index.md and all topics)")
    mem_dream = mem.add_parser("dream", help="run an offline Dreaming consolidation pass now")
    mem_dream.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    mem_dream.add_argument("--repo", default="", help="consolidate only this repository")
    mem_dream.add_argument("--force", action="store_true", help="run even below retro.dream_min_lessons")
    approve = commands.add_parser("approve", help="the owner's signed approvals (SPEC §3)").add_subparsers(
        dest="action", required=True
    )
    listed = approve.add_parser("list", help="approval requests not used and not expired")
    listed.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    give = approve.add_parser("give", help="hand back a request signed on your own device (signature on stdin)")
    give.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    give.add_argument("--automated", action="store_true", help="mark as submitted by an automated proxy")
    give.add_argument("id", help="the request id printed by approve ask")
    asking = approve.add_parser("ask", help="print the text to sign for one approval")
    asking.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    ask = asking.add_subparsers(dest="what", required=True)
    for name, text in (
        ("merge", "merge a ticket's pull request that changes the rules or needs a migration"),
        ("resume", "send a ticket that waits for the owner back to work"),
        ("release", "lift a freeze of a deployment target"),
        ("adopt", "accept the version a target declares now (someone else deployed it)"),
        ("checklist", "the repository's checklist batch: checks that start or stop blocking (SPEC §7)"),
        ("brake-stop", "hold merging in a repository stopped, whatever the quality signals say"),
        ("brake-go", "let merging in a repository go, whatever the quality signals say"),
        ("brake-auto", "hand the quality brake of a repository back to its signals"),
    ):
        sub = ask.add_parser(name, help=text)
        if name in ("merge", "resume"):
            sub.add_argument("ticket", help="ticket id, for example owner/name#12")
        elif name in ("checklist", "brake-stop", "brake-go", "brake-auto"):
            sub.add_argument("repo", help="repository, for example owner/name")
        else:
            sub.add_argument("repo", help="repository, for example owner/name")
            sub.add_argument("target", help="target name, for example prod")
        if name == "release":
            sub.add_argument("reason", help="the freeze to lift, as shown by delivery status")
        if name == "resume":
            sub.add_argument("--fresh", action="store_true", help="drop the current candidate; start from the base")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "exam":
        return _exam(args.config, args.questions, args.out, args.agents, args.parallel)
    if args.command == "ticket":
        return _ticket_hold(args.config, args.ticket, args.reason) if args.action == "hold" else _tickets(args.config)
    if args.command == "run":
        return _run(args.config, once=args.once, interval=args.interval)
    if args.command == "work-ticket":
        return _work_ticket(args.config, args.ticket, args.code_version)
    if args.command == "delivery":
        return _delivery(args)
    if args.command == "approve":
        return _approve(args)
    if args.command == "checklist":
        return _checklist_seed(args.config, args.repo, args.file) if args.action == "seed" else _checklist(args.config)
    if args.command == "memory":
        return _memory(args)
    if args.command == "doctor":
        return _doctor(args.config)
    if args.command == "brake":
        return _brake(args.config)
    if args.command == "shadow":
        return _shadow(args)
    if args.command == "report":
        return _report(args.config, weekly=args.weekly)
    try:
        if args.action == "describe":
            print("\n".join(BUILTIN.describe()))
            return 0
        host = read_toml(args.host) if args.host else {}
        policy = read_toml(args.policy) if args.policy else None
        if args.action == "check":
            validate_host(BUILTIN, host, str(args.host or "host config"))
            from autopilot.wiring import acceptance_config, investigate_config, local_review_config, tests_config

            tests_config(host)
            acceptance_config(host)
            investigate_config(host)
            local_review_config(host)
            if policy is not None:
                validate_policy(BUILTIN, policy, str(args.policy))
            print("ok")
            return 0
        lines, decision = effective(
            BUILTIN,
            host,
            repo=args.repo,
            proposed=policy,
            confirmed=read_toml(args.confirmed) if args.confirmed else None,
            selection=Selection(args.risk, args.priority),
            host_label=str(args.host or "host config"),
        )
        print("\n".join(lines))
        if decision is not None and decision.paused:
            print("\nthis repository is paused: " + "; ".join(decision.reasons))
        return 0
    except (ConfigError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


def _shadow(args: argparse.Namespace) -> int:
    from autopilot import shadow

    if args.action == "summary":
        print("\n".join(shadow.summary(args.out)))
        return 0
    if args.action == "failed":
        shadow.failed_pass(args.out, args.why)
        return 0
    try:
        settings = shadow.read_settings(args.settings)
        record = shadow.run_once(args.v1, args.out, shadow.github_reader(args.token_file), settings=settings)
    except Exception as error:  # noqa: BLE001 - every attempted pass leaves a record
        shadow.failed_pass(args.out, f"{type(error).__name__}: {error}")
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(json.dumps({"summary": record["summary"], "errors": record["errors"]}, ensure_ascii=False))
    return 1 if record["errors"] else 0


def _run(config: Path, *, once: bool, interval: int) -> int:
    from autopilot.wiring import build

    gate = build(config)
    lock = _hold_lock(gate.ledger.path)
    if lock is None:
        print("another gate is running on this ledger; not starting a second one", file=sys.stderr)
        return 75
    workers = gate.flow.workers = _workers(config, gate)
    if once and gate.autonomy is not None:  # one pass: the shadow's referee finishes within it, not in a thread
        gate.autonomy.spawn = lambda work: work()
    if gate.doctor is not None:
        try:  # looked at again on every start (and then once a day); a failed look keeps the old verdict
            for note in gate.doctor.run_once(force=True):
                print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {note}", flush=True)
        except Exception as error:  # noqa: BLE001 - the gate starts either way
            print(f"doctor: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
    if not _any_ticket_worked(gate):
        _clean_rooms(gate.rooms, gate.ledger)  # safe only now: no scheduler or worker can own a room
    return _serve(gate, workers, once=once, interval=interval)


PASS_BACKOFF_FIRST = 60  # seconds before the pass after one that raised; doubled while passes keep raising
PASS_BACKOFF_MAX = 900


def _serve(
    gate: Gate, workers: Workers, *, once: bool, interval: int, sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.time,
) -> int:  # fmt: skip
    """Passes until the service is stopped. A pass that raises something unexpected is logged and told to the owner
    (once an hour), and the next one comes after a wait that doubles up to ``PASS_BACKOFF_MAX``: one bad pass no
    longer kills the service after five restarts. Stopping (a signal, ``Interrupted``, ``SystemExit``) is not
    caught, and neither is anything with ``once``."""
    failures = 0
    while True:
        try:
            _pass(gate, workers, once=once)
        except Exception as error:
            if once:
                raise
            failures += 1
            delay = min(PASS_BACKOFF_MAX, PASS_BACKOFF_FIRST * 2 ** min(failures - 1, 16))
            print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} pass failed ({failures} in a row); next in {delay}s",
                  file=sys.stderr, flush=True)  # fmt: skip
            traceback.print_exc(file=sys.stderr)
            _tell_pass_failed(gate, error, failures, delay, clock())
            sleep(delay)
            continue
        failures = 0
        if once:
            return 0
        sleep(interval)


def _tell_pass_failed(gate: Gate, error: Exception, failures: int, delay: int, now: float) -> None:
    """One urgent notice an hour while passes fail (the digest keeps the hour's key once)."""
    from autopilot.kernel.interfaces import Notice

    hour = time.strftime("%Y-%m-%dT%H", time.localtime(now))
    body = (f"A pass of the gate raised {type(error).__name__}: {str(error)[:300]}\n{failures} pass(es) in a row "
            f"failed; the next comes in {delay}s (the wait doubles up to {PASS_BACKOFF_MAX // 60} minutes while "
            "passes keep failing). The traceback is in journalctl -u autopilot-gate.")  # fmt: skip
    try:
        gate.flow.notifier.notify(Notice(f"gate:pass_failed:{hour}", "gate: a pass failed", body, True))
    except Exception as told:  # noqa: BLE001 - the loop goes on; the journal has it
        print(f"pass failure not told: {type(told).__name__}: {told}", file=sys.stderr, flush=True)


def _pass(gate: Gate, workers: Workers, *, once: bool) -> None:
    """One pass of the scheduler."""
    from autopilot.gate.approve import apply as apply_approvals

    for ticket, step in gate.flow.reap_workers():  # first: nothing below may wait on a hung worker
        print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {ticket} {step.value}", flush=True)
    gate.flow.ramp_step()  # before the approvals, which may fill slots too
    gate.refresh()
    try:
        for note in apply_approvals(gate):
            print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {note}", flush=True)
    except Exception as error:  # noqa: BLE001 - applied on a later pass; the gate goes on
        print(f"approvals: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
    for guard in (gate.doctor, gate.brake):  # before the tickets: what stops merging is known first
        if guard is None:
            continue
        try:
            for note in guard.run_once():
                print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {note}", flush=True)
        except Exception as error:  # noqa: BLE001 - the last verdict stays; tickets go on
            print(f"{type(guard).__name__}: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
    if gate.acceptance is not None:  # before intake: a slot a worker freed goes to a failing live change first
        try:
            for note in gate.acceptance.fix_waiting():
                print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {note}", flush=True)
        except Exception as error:  # noqa: BLE001 - tried again on the next pass; tickets go on
            print(f"acceptance: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
    for ticket, step in gate.flow.run_once():
        print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {ticket} {step.value}", flush=True)
    if once:  # one pass: the workers it started finish within it
        for ticket, what in workers.wait_all():
            print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {ticket} worker {what}", flush=True)
    if gate.delivery is not None:
        gate.delivery.run_once()
    for part in (gate.acceptance, gate.routines, getattr(gate, "lesson_sync", None), getattr(gate, "dreamer", None),
                 getattr(gate, "autonomy", None)):  # sync peer memory/lessons before idle dreaming; shadow runs last
        if part is None:
            continue
        try:
            for note in part.run_once():
                print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {note}", flush=True)
        except Exception as error:  # noqa: BLE001 - tried again on the next pass; tickets go on
            print(f"{type(part).__name__}: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
    if gate.reports is not None:
        try:
            gate.reports.run_once()
        except Exception as error:  # noqa: BLE001 - a report that cannot be written never stops the gate
            print(f"report: {type(error).__name__}: {error}", file=sys.stderr, flush=True)


def _doctor(config: Path) -> int:
    """Every check now, zero model tokens. Exit 1 when something blocks merging."""
    from autopilot.wiring import build

    gate = build(config)
    assert gate.doctor is not None
    lines, clean = gate.doctor.report()
    print("\n".join(lines))
    print("\nnothing blocks merging" if clean else "\nmerging waits for the owner in the repositories marked FAIL")
    return 0 if clean else 1


def _brake(config: Path) -> int:
    from autopilot.wiring import build

    gate = build(config)
    assert gate.brake is not None
    for repo in gate.flow.repos:
        print(f"{repo}\t{gate.brake.status(repo)}")
    return 0


def _tickets(config: Path) -> int:
    from autopilot.wiring import build

    gate = build(config)
    for name in gate.ledger.tickets():
        current = gate.ledger.ticket(name)
        print(f"{name}\t{current.state.value}\t{current.wake or ''}")
    return 0


def _ticket_workers(ticket: str, proc: Path = Path("/proc")) -> list[int]:
    """Pids of the ``work-ticket`` workers running this very ticket (the ticket is the worker's last argument)."""
    found: list[int] = []
    for entry in proc.iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            argv = (entry / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        words = [a.decode("utf-8", "replace") for a in argv if a]
        if "work-ticket" in words and words[-1] == ticket:
            found.append(int(entry.name))
    return found


def _signal_worker(pid: int, sig: int) -> None:
    """Signal a worker's whole process group when it leads one (as ``Workers`` spawns it), else the pid."""
    with contextlib.suppress(ProcessLookupError):
        if os.getpgid(pid) == pid:
            os.killpg(pid, sig)
        else:
            os.kill(pid, sig)


def _stop_ticket_workers(ticket: str, wait: float = 60.0) -> list[int]:
    """Stop a worker that is working the ticket, so the hold below does not queue behind it for as long as it
    runs (a worker holds the ticket's lock for its whole turn: 2026-12-20, a hold waited three minutes and
    would have waited until the writer finished). Its pids; TERM first, then KILL after ``wait`` seconds."""
    import signal

    pids = _ticket_workers(ticket)
    for pid in pids:
        _signal_worker(pid, signal.SIGTERM)
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline and any(_ticket_workers(ticket)):
        time.sleep(0.5)
    for pid in _ticket_workers(ticket):
        _signal_worker(pid, signal.SIGKILL)
    return pids


def _ticket_hold(config: Path, ticket: str, reason: str) -> int:
    from autopilot.gate.workers import holding_lock, ticket_lock
    from autopilot.kernel import locks
    from autopilot.wiring import build

    gate = build(config)
    try:
        with locks.held(holding_lock(gate.ledger, ticket), wait=15.0):
            try:
                stopped = _stop_ticket_workers(ticket)
            except PermissionError as error:
                print(f"cannot stop the worker of {ticket}: {error} (run with sudo)", file=sys.stderr)
                return 1
            if stopped:
                print(f"stopped the worker of {ticket} (pid {', '.join(map(str, stopped))})")
            # A worker may still be shutting down: wait a little for the lock, never for ever.
            with locks.held(ticket_lock(gate.ledger, ticket), wait=120.0):  # the ledger itself, not its file path
                gate.flow.hold_and_release(ticket, reason)
    except locks.Busy:
        print(f"{ticket} is still locked by another process after 120 s; nothing was changed", file=sys.stderr)
        return 75
    print(f"held and released {ticket}")
    return 0


def _memory(args: argparse.Namespace) -> int:
    from autopilot.gate.dream import current_memory, unconsolidated_lessons
    from autopilot.gate.retro import lessons_in
    from autopilot.wiring import build

    gate = build(args.config)
    if args.action == "list":
        for repo in sorted(gate.flow.repos):
            all_l = lessons_in(gate.ledger, repo)
            book = current_memory(gate.ledger, repo)
            pend = unconsolidated_lessons(gate.ledger, repo, book)
            if book is None:
                print(f"{repo}\tno MemoryBook yet\tlessons={len(all_l)}\tpending={len(pend)}")
            else:
                topics = ",".join(s for s, _ in book.topics) or "-"
                print(
                    f"{repo}\tv{book.version} (base {book.base_sha[:10]}, host {book.host})\t"
                    f"topics={topics}\tcovered={len(book.covered_lessons)}\tretired={len(book.retired_lessons)}\t"
                    f"pending={len(pend)}"
                )
        return 0
    if args.action == "show":
        book = current_memory(gate.ledger, args.repo)
        if book is None:
            print(f"no MemoryBook for {args.repo}", file=sys.stderr)
            return 1
        if args.topic:
            body = book.topic_map().get(args.topic)
            if body is None:
                print(f"no topic {args.topic!r} in {args.repo}", file=sys.stderr)
                return 1
            print(body)
            return 0
        print("=== .autopilot-memory/index.md ===")
        print(book.index_md)
        for slug, body in book.topics:
            print(f"\n=== .autopilot-memory/{slug}.md ===")
            print(body)
        return 0
    assert gate.dreamer is not None
    notes = gate.dreamer.run_once(force=bool(args.force), only_repo=str(args.repo or ""))
    if gate.lesson_sync is not None and notes:
        notes += gate.lesson_sync.run_once(force=True)
    for note in notes:
        print(note)
    if not notes:
        print("nothing to consolidate (use --force to consolidate below retro.dream_min_lessons)")
    return 0


def _checklist(config: Path) -> int:
    from autopilot.gate import checklist
    from autopilot.wiring import build

    gate = build(config)
    entries = checklist.entries(gate.ledger)
    if not entries:
        print("no checklist entries yet: one appears when lessons of one category come from two tickets")
    repos = sorted({e.repo for e in entries})
    reviews = checklist.reviews_by_ticket(gate.ledger)
    for entry in entries:
        s = checklist.stats(gate.ledger, entry, reviews)
        print(f"{entry.id}\t{entry.repo}\t{entry.category}\t{entry.where()}\t{entry.status}\t"
              f"hits {s.hits}, relevant {s.relevant}, blocks {s.blocks}, overturned {s.overturned}"
              f"\tfrom {', '.join(entry.sources)}")
        for sentence in entry.examples:
            print(f"\t- {sentence}")
    for repo in repos:
        changes = checklist.batch(gate.ledger, repo)
        if changes:
            print(f"waiting for your signature ({repo}): {checklist.describe(changes)}")
            print(f"  autopilot approve ask --config {config} checklist {repo}")
    return 0


def _checklist_seed(config: Path, repo: str, file: Path) -> int:
    from autopilot.gate import seeds
    from autopilot.wiring import build

    try:
        extra = seeds.load_file(file)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    gate = build(config)
    new = seeds.install(gate.ledger, repo, extra=extra)  # the built-in seeds follow with the repository's tickets
    print(f"{len(new)} report-only check(s) written for {repo}")
    return 0


def _approve(args: argparse.Namespace) -> int:
    """Ask for, or hand back, one signed approval. Nothing changes before a good signature comes back."""
    from autopilot.gate.approvals import ApprovalError
    from autopilot.gate.approve import ask, give
    from autopilot.wiring import build

    gate = build(args.config)
    assert gate.approvals is not None
    try:
        if args.action == "list":
            for request in gate.approvals.open_requests():
                print(f"{request.id}\t{request.action}\t{request.repo}\t{request.target}\t{request.ticket}")
            return 0
        if args.action == "ask":
            request = ask(gate, args)
            sys.stdout.write(request.text())
            print(
                f"\nSign the text above on your own device (ssh-keygen -Y sign -f <your key> -n autopilot-approval"
                f" < request.txt > request.sig), then: autopilot approve give --config <host file> {request.id}"
                " < request.sig   (valid for one hour, once)",
                file=sys.stderr,
            )
            return 0
        print(give(gate, args.id, sys.stdin.buffer.read(), automated=bool(getattr(args, "automated", False))))
        return 0
    except (ApprovalError, KeyError) as error:
        print(f"not approved: {error}", file=sys.stderr)
        return 1


def _report(config: Path, *, weekly: bool) -> int:
    from autopilot.wiring import build

    gate = build(config)
    assert gate.reports is not None
    print(gate.reports.weekly() if weekly else gate.reports.daily())
    return 0


def _delivery(args: argparse.Namespace) -> int:
    import json

    from autopilot.wiring import build

    gate = build(args.config)
    if gate.delivery is None:
        print("no repository in this host file delivers", file=sys.stderr)
        return 1
    print(json.dumps(gate.delivery.status(), indent=1, default=str))
    return 0


def _exam(config: Path, folder: Path, out: Path | None, names: str | None, parallel: int) -> int:
    import json

    from autopilot.exam import load_questions, report, sit, summary
    from autopilot.wiring import build

    gate = build(config)
    # The exam uses rooms like the scheduler does, and a starting scheduler destroys rooms it does not
    # know: the two never run at the same time.
    lock = _hold_lock(gate.ledger.path)
    if lock is None:
        print("the gate is running on this ledger; run the exam while it is stopped", file=sys.stderr)
        return 75
    agents = [a for a in gate.reviewers if names is None or a.name in names.split(",")]
    if not agents:
        print("no reviewer to examine", file=sys.stderr)
        return 1
    marks = sit(load_questions(folder), agents, gate.rooms, parallel=parallel)
    if out is not None:
        out.write_text(report(marks), encoding="utf-8")
    print(json.dumps(summary(marks), indent=2))
    return 0


def _hold_lock(ledger_path: Path) -> IO[str] | None:
    """One scheduler per ledger: an exclusive lock held for the life of the process."""
    import fcntl

    handle = open(f"{ledger_path}.lock", "a")  # noqa: SIM115 - held until the process exits
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        return None
    return handle


WORKER_DEADLINE_SECONDS = 12 * 3600
APP_DIR = Path(__file__).resolve().parent.parent  # the folder that holds the autopilot package
_BOOT = "import sys; sys.path.insert(0, sys.argv[1]); from autopilot.__main__ import main; sys.exit(main(sys.argv[2:]))"


def _workers(config: Path, gate: Gate) -> Workers:
    """Ticket workers for the scheduler: each a fresh ``python3 -I`` of this same code (SPEC §4.1)."""
    import time

    from autopilot.gate.workers import Workers

    flow = gate.flow
    return Workers(
        ledger=gate.ledger,
        # The worker records the scheduler's code version, not its own: a fault pause is retried only once the
        # scheduler itself runs other code (a worker started during a reinstall must not burn the retries).
        command=lambda ticket: [sys.executable, "-I", "-c", _BOOT, str(APP_DIR), "work-ticket", "--config",
                                str(config), "--code-version", flow.code_version, ticket],  # fmt: skip
        clock=time.monotonic,
        # Only for a worker that hangs: each stage (writer, tests, reviews) has its own time limit already.
        deadline_seconds=WORKER_DEADLINE_SECONDS,
        on_too_many=flow.worker_failed,
        clean_rooms=lambda: _clean_rooms(gate.rooms, gate.ledger),
    )


def _work_ticket(config: Path, ticket: str, code_version: str = "") -> int:
    """One ticket's work, by a worker the scheduler started: with the policies read as the scheduler does.
    A failure here exits non-zero, which the scheduler counts against the worker."""
    import signal

    from autopilot.kernel.interfaces import Interrupted
    from autopilot.wiring import build

    def stopping(signum: int, frame: object) -> None:
        raise Interrupted(f"signal {signum}")

    signal.signal(signal.SIGTERM, stopping)  # the gate is stopping: hand back what this run counted
    gate = build(config)
    gate.flow.code_version = code_version
    only_repo = gate.ledger.ticket_repo(ticket)
    print(f"{ticket} {gate.flow.work_owned(ticket, lambda: gate.refresh(only_repo)).value}", flush=True)
    return 0


def _any_ticket_worked(gate: Gate) -> bool:
    """Whether some process (a worker left from before) still holds a ticket's lock."""
    from autopilot.gate.workers import ticket_lock
    from autopilot.kernel import locks

    return any(locks.is_held(ticket_lock(gate.ledger, t)) for t in gate.ledger.tickets())


def _clean_rooms(rooms: object, ledger: object) -> None:
    """After a restart no room of the previous run is in use: destroy what is left (if the backend can list)."""
    from autopilot.kernel.interfaces import Role

    stale, adopt = getattr(rooms, "stale_runs", None), getattr(rooms, "adopt", None)
    if stale is None or adopt is None:
        return
    for role in (Role.WORK, Role.EXEC, Role.REVIEW, Role.VERIFY_DEV, Role.VERIFY_PROD):
        for run_id in stale(role):
            adopt(role, run_id).close()


if __name__ == "__main__":
    sys.exit(main())
