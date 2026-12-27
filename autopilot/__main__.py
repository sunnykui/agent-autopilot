"""Command line entrypoint for ``autopilot``."""

from __future__ import annotations

import argparse
import contextlib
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

from autopilot.gate.approvals import ApprovalError
from autopilot.kernel.config import ConfigError
from autopilot.kernel.ledger import EventKind, LedgerError
from autopilot.kernel.options import BUILTIN
from autopilot.settings import Selection, effective, read_toml, validate_policy


def _add_host_arg(sub: argparse.ArgumentParser, *, required: bool = True, suppress_default: bool = False) -> None:
    help_text = "host configuration file (TOML; --config and --host are interchangeable)"
    if suppress_default:
        sub.add_argument(
            "--config", "--host", dest="config", type=Path,
            required=required, default=argparse.SUPPRESS, help=help_text,
        )
    else:
        sub.add_argument("--config", "--host", dest="config", type=Path, required=required, help=help_text)


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="autopilot")
    commands = root.add_subparsers(dest="command", required=True)

    config = commands.add_parser("config", help="inspect and validate configuration").add_subparsers(
        dest="action", required=True
    )
    config.add_parser("describe", help="list every option: type, default, range, what it affects")
    for name, text in (
        ("show", "print the effective configuration for a repository and risk class, and where each value is from"),
        ("check", "validate host and/or policy TOML files; exit 1 on any unknown key, bad type or invalid setting"),
    ):
        sub = config.add_parser(name, help=text)
        _add_host_arg(sub, required=False)
        sub.add_argument("--policy", type=Path, help="the repository's policy file (TOML)")
        if name == "show":
            sub.add_argument("--confirmed", type=Path, help="the owner-confirmed version of the policy file")
            sub.add_argument("--repo", help="repository name as written in the host file (owner/name)")
            sub.add_argument("--risk", help="risk class of the ticket (normal or high)")

    run = commands.add_parser("run", help="run the gate: one pass, or passes at an interval")
    _add_host_arg(run)
    run.add_argument("--once", action="store_true", help="one pass, then exit")
    run.add_argument("--interval", type=int, default=300, help="seconds between passes (>= 1)")

    worker = commands.add_parser("work-ticket", help="internal: the scheduler's worker for one ticket")
    _add_host_arg(worker)
    worker.add_argument("ticket")
    worker.add_argument("--code-version", default="", help="the scheduler's code version")

    ticket = commands.add_parser("ticket", help="see and steer tickets").add_subparsers(dest="action", required=True)
    listing = ticket.add_parser("list", help="every ticket with its state and what it waits for")
    _add_host_arg(listing)
    holding = ticket.add_parser("hold", help="put the hold label on an issue, release the ticket, and drop its claim")
    _add_host_arg(holding)
    holding.add_argument("--reason", default="taken over by the owner", help="why the ticket is held and released")
    holding.add_argument("ticket", help="ticket id, for example owner/repo#123")

    report = commands.add_parser("report", help="the daily report (and, with --weekly, the global patrol)")
    _add_host_arg(report)
    report.add_argument("--weekly", action="store_true", help="the weekly global patrol instead")

    exam = commands.add_parser("exam", help="take the review again on merges whose outcome is known")
    _add_host_arg(exam)
    exam.add_argument("--repo", required=True, help="owner/name")
    exam.add_argument("--clean", type=int, default=None, help="merges that held to include (default: as many as "
                                                               "leaked)")  # fmt: skip
    exam.add_argument("--agent", action="append", default=[], help="a review agent's name (default: all of them)")
    exam.add_argument("--run", action="store_true", help="run the reviews (they cost model time); without it the "
                                                         "cases are only listed")  # fmt: skip
    exam.add_argument("--out", type=Path, default=None, help="write every row as JSON here")

    doctor = commands.add_parser("doctor", help="check this host and each repository before merging by itself")
    _add_host_arg(doctor)

    brake = commands.add_parser("brake", help="the quality brake: is merging paused, and why")
    _add_host_arg(brake)

    checks = commands.add_parser("checklist", help="checks learned from recurring lessons").add_subparsers(
        dest="action", required=True
    )
    checks_list = checks.add_parser("list", help="every entry: trigger, status, hits; and what waits to be signed")
    _add_host_arg(checks_list)
    checks_seed = checks.add_parser("seed", help="install a repository's own report-only checks from a seed file")
    _add_host_arg(checks_seed)
    checks_seed.add_argument("repo", help="repository, for example owner/name")
    checks_seed.add_argument("file", type=Path, help="seed file (TOML)")

    mem = commands.add_parser("memory", help="four-layer repository memory and offline Dreaming").add_subparsers(
        dest="action", required=True
    )
    mem_list = mem.add_parser("list", help="memory status, consolidated topics and pending lessons per repository")
    _add_host_arg(mem_list)
    mem_show = mem.add_parser("show", help="print a repository's index.md and consolidated topic guides")
    _add_host_arg(mem_show)
    mem_show.add_argument("repo", help="repository, for example owner/name")
    mem_show.add_argument("--topic", default="", help="optional topic slug (default: index.md and all topics)")
    mem_dream = mem.add_parser("dream", help="run an offline Dreaming consolidation pass now")
    _add_host_arg(mem_dream)
    mem_dream.add_argument("--repo", default="", help="consolidate only this repository")
    mem_dream.add_argument("--force", action="store_true", help="run even below retro.dream_min_lessons")

    approve = commands.add_parser("approve", help="the owner's signed approvals").add_subparsers(
        dest="action", required=True
    )
    listed = approve.add_parser("list", help="approval requests not used and not expired")
    _add_host_arg(listed)
    give = approve.add_parser("give", help="hand back a request signed on your own device (signature on stdin)")
    _add_host_arg(give)
    give.add_argument("--automated", action="store_true", help="mark as submitted by an automated proxy")
    give.add_argument("id", help="the request id printed by approve ask")
    asking = approve.add_parser("ask", help="print the text to sign for one approval")
    _add_host_arg(asking, required=False)
    ask = asking.add_subparsers(dest="what", required=True)
    for name, text in (
        ("merge", "merge a ticket's pull request that changes the rules or needs a migration"),
        ("resume", "send a ticket that waits for the owner back to work"),
        ("checklist", "the repository's checklist batch: checks that start or stop blocking"),
        ("brake-stop", "hold merging in a repository stopped, whatever the quality signals say"),
        ("brake-go", "let merging in a repository go, whatever the quality signals say"),
        ("brake-auto", "hand the quality brake of a repository back to its signals"),
    ):
        sub = ask.add_parser(name, help=text)
        _add_host_arg(sub, required=False, suppress_default=True)
        if name in ("merge", "resume"):
            sub.add_argument("ticket", help="ticket id, for example owner/name#12")
        else:
            sub.add_argument("repo", help="repository, for example owner/name")
        if name == "resume":
            sub.add_argument("--fresh", action="store_true", help="drop the current candidate; start from the base")
    return root


def _require_configured_repo(gate: Gate, repo: str) -> None:
    if repo not in gate.flow.repos:
        configured = ", ".join(sorted(gate.flow.repos)) or "(none)"
        raise ConfigError(f"unknown repository {repo!r}; configured: {configured}")


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "ticket":
            if args.action == "hold":
                return _ticket_hold(args.config, args.ticket, args.reason)
            return _tickets(args.config)
        if args.command == "run":
            if args.interval < 1:
                raise ConfigError(f"--interval must be at least 1 second, got {args.interval}")
            return _run(args.config, once=args.once, interval=args.interval)
        if args.command == "work-ticket":
            return _work_ticket(args.config, args.ticket, args.code_version)
        if args.command == "approve":
            if getattr(args, "config", None) is None:
                raise ConfigError("approve ask requires --config (or --host) naming the host TOML file")
            return _approve(args)
        if args.command == "checklist":
            return (
                _checklist_seed(args.config, args.repo, args.file)
                if args.action == "seed"
                else _checklist(args.config)
            )
        if args.command == "memory":
            return _memory(args)
        if args.command == "doctor":
            return _doctor(args.config)
        if args.command == "brake":
            return _brake(args.config)
        if args.command == "report":
            return _report(args.config, weekly=args.weekly)
        if args.command == "exam":
            return _exam(args)
        if args.action == "describe":
            print("\n".join(BUILTIN.describe()))
            return 0
        if args.action == "check":
            if args.config is None and args.policy is None:
                raise ConfigError("config check requires --config/--host and/or --policy")
            if args.config is not None:
                from autopilot.wiring import validate_full_host

                host_raw = read_toml(args.config)
                validate_full_host(host_raw, args.config)
            if args.policy is not None:
                policy_raw = read_toml(args.policy)
                validate_policy(BUILTIN, policy_raw, str(args.policy))
            print("ok")
            return 0
        host = read_toml(args.config) if args.config else {}
        policy = read_toml(args.policy) if args.policy else None
        repos_map = host.get("repos")
        if args.repo and isinstance(repos_map, dict) and repos_map and args.repo not in repos_map:
            configured = ", ".join(sorted(str(k) for k in repos_map))
            raise ConfigError(f"unknown repository {args.repo!r}; configured: {configured}")
        lines, decision = effective(
            BUILTIN,
            host,
            repo=args.repo,
            proposed=policy,
            confirmed=read_toml(args.confirmed) if args.confirmed else None,
            selection=Selection(args.risk),
            host_label=str(args.config or "host config"),
        )
        print("\n".join(lines))
        if decision is not None and decision.paused:
            print("\nthis repository is paused: " + "; ".join(decision.reasons))
        return 0
    except (ConfigError, LedgerError, ApprovalError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


def _run(config: Path, *, once: bool, interval: int) -> int:
    from autopilot.wiring import build

    gate = build(config)
    lock = _hold_lock(gate.ledger.path)
    if lock is None:
        print("another gate is running on this ledger; not starting a second one", file=sys.stderr)
        return 75
    workers = gate.flow.workers = _workers(config, gate)
    if once and gate.autonomy is not None:
        gate.autonomy.spawn = lambda work: work()
    if once and gate.live is not None:
        gate.live.spawn = lambda work: work()
    if gate.doctor is not None:
        try:
            for note in gate.doctor.run_once(force=True):
                print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {note}", flush=True)
        except Exception as error:  # noqa: BLE001 - the gate starts either way
            print(f"doctor: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
    if not _any_ticket_worked(gate):
        _clean_rooms(gate.rooms, gate.ledger, gate.autonomy, gate.live)
    return _serve(gate, workers, once=once, interval=interval)


PASS_BACKOFF_FIRST = 60
PASS_BACKOFF_MAX = 900


def _serve(
    gate: Gate,
    workers: Workers,
    *,
    once: bool,
    interval: int,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.time,
) -> int:
    failures = 0
    while True:
        try:
            _pass(gate, workers, once=once)
        except Exception as error:
            if once:
                raise
            failures += 1
            delay = min(PASS_BACKOFF_MAX, PASS_BACKOFF_FIRST * 2 ** min(failures - 1, 16))
            print(
                f"{time.strftime('%Y-%m-%d %H:%M:%S')} pass failed ({failures} in a row); next in {delay}s",
                file=sys.stderr,
                flush=True,
            )
            traceback.print_exc(file=sys.stderr)
            _tell_pass_failed(gate, error, failures, delay, clock())
            sleep(delay)
            continue
        failures = 0
        if once:
            return 0
        sleep(interval)


def _tell_pass_failed(gate: Gate, error: Exception, failures: int, delay: int, now: float) -> None:
    from autopilot.kernel.interfaces import Notice

    hour = time.strftime("%Y-%m-%dT%H", time.localtime(now))
    body = (
        f"A pass of the gate raised {type(error).__name__}: {str(error)[:300]}\n{failures} pass(es) in a row "
        f"failed; the next comes in {delay}s (the wait doubles up to {PASS_BACKOFF_MAX // 60} minutes while "
        "passes keep failing). The traceback is in journalctl -u autopilot-gate."
    )
    try:
        gate.flow.notifier.notify(Notice(f"gate:pass_failed:{hour}", "gate: a pass failed", body, True))
    except Exception as told:  # noqa: BLE001
        print(f"pass failure not told: {type(told).__name__}: {told}", file=sys.stderr, flush=True)


def _pass(gate: Gate, workers: Workers, *, once: bool) -> None:
    from autopilot.gate.approve import apply as apply_approvals

    for ticket, step in gate.flow.reap_workers():
        print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {ticket} {step.value}", flush=True)
    gate.flow.ramp_step()
    gate.refresh()
    try:
        for note in apply_approvals(gate):
            print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {note}", flush=True)
    except Exception as error:  # noqa: BLE001
        print(f"approvals: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
    for guard in (gate.doctor, gate.brake):
        if guard is None:
            continue
        try:
            for note in guard.run_once():
                print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {note}", flush=True)
        except Exception as error:  # noqa: BLE001
            print(f"{type(guard).__name__}: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
    if gate.acceptance is not None:
        try:
            for note in gate.acceptance.fix_waiting():
                print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {note}", flush=True)
        except Exception as error:  # noqa: BLE001
            print(f"acceptance: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
    for ticket, step in gate.flow.run_once():
        print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {ticket} {step.value}", flush=True)
    if once:
        for ticket, what in workers.wait_all():
            print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {ticket} worker {what}", flush=True)
    for part in (
        getattr(gate, "live", None),  # before the acceptance: a verdict frees its ticket for the same pass
        gate.acceptance,
        gate.routines,
        getattr(gate, "lesson_sync", None),
        getattr(gate, "dreamer", None),
        getattr(gate, "autonomy", None),
    ):
        if part is None:
            continue
        try:
            for note in part.run_once():
                print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {note}", flush=True)
        except Exception as error:  # noqa: BLE001
            print(f"{type(part).__name__}: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
    if gate.reports is not None:
        try:
            gate.reports.run_once()
        except Exception as error:  # noqa: BLE001
            print(f"report: {type(error).__name__}: {error}", file=sys.stderr, flush=True)


def _doctor(config: Path) -> int:
    from autopilot.wiring import build

    gate = build(config)
    if gate.doctor is None:
        raise ConfigError("doctor is not configured on this gate")
    lines, clean = gate.doctor.report()
    print("\n".join(lines))
    print("\nnothing blocks merging" if clean else "\nmerging waits for the owner in the repositories marked FAIL")
    return 0 if clean else 1


def _brake(config: Path) -> int:
    from autopilot.wiring import build

    gate = build(config)
    if gate.brake is None:
        raise ConfigError("quality brake is not configured on this gate")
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


def _matches_config(words: list[str], config: Path | None) -> bool:
    if config is None:
        return True
    for flag in ("--config", "--host"):
        if flag in words:
            idx = words.index(flag)
            if idx + 1 < len(words):
                try:
                    return Path(words[idx + 1]).resolve() == config.resolve()
                except OSError:
                    return False
    return True


def _ticket_workers(ticket: str, proc: Path = Path("/proc"), config: Path | None = None) -> list[int]:
    """Pids of the ``work-ticket`` workers running this ticket under the same ``--config``."""
    found: list[int] = []
    for entry in proc.iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            argv = (entry / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        words = [a.decode("utf-8", "replace") for a in argv if a]
        if "work-ticket" in words and words[-1] == ticket and _matches_config(words, config):
            found.append(int(entry.name))
    return found


def _signal_worker(pid: int, sig: int) -> None:
    with contextlib.suppress(ProcessLookupError):
        if os.getpgid(pid) == pid:
            os.killpg(pid, sig)
        else:
            os.kill(pid, sig)


def _stop_ticket_workers(ticket: str, wait: float = 60.0, config: Path | None = None) -> list[int]:
    import signal

    pids = _ticket_workers(ticket, config=config)
    for pid in pids:
        _signal_worker(pid, signal.SIGTERM)
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline and any(_ticket_workers(ticket, config=config)):
        time.sleep(0.5)
    for pid in _ticket_workers(ticket, config=config):
        _signal_worker(pid, signal.SIGKILL)
    return pids


def _ticket_hold(config: Path, ticket: str, reason: str) -> int:
    from autopilot.gate.workers import holding_lock, ticket_lock
    from autopilot.kernel import locks
    from autopilot.wiring import build

    gate = build(config)
    if "#" not in ticket:
        raise ConfigError(f"invalid ticket id {ticket!r}; expected 'owner/name#number'")
    repo, _, num_str = ticket.partition("#")
    _require_configured_repo(gate, repo)
    if not num_str.isdigit() or int(num_str) < 1:
        raise ConfigError(f"invalid ticket issue number in {ticket!r}")
    try:
        with locks.held(holding_lock(gate.ledger, ticket), wait=15.0):
            if ticket in gate.ledger.tickets():
                gate.ledger.record(EventKind.FACT, ticket, {"held_by_cli": True})
            try:
                stopped = _stop_ticket_workers(ticket, config=config)
            except PermissionError as error:
                print(f"cannot stop the worker of {ticket}: {error} (run with sudo)", file=sys.stderr)
                return 1
            if stopped:
                print(f"stopped the worker of {ticket} (pid {', '.join(map(str, stopped))})")
            with locks.held(ticket_lock(gate.ledger, ticket), wait=120.0):
                gate.flow.hold_and_release(ticket, reason)
    except locks.Busy:
        print(f"{ticket} is still locked by another process after 120 s; nothing was changed", file=sys.stderr)
        return 75
    print(f"held and released {ticket}")
    return 0


def _memory(args: argparse.Namespace) -> int:
    from autopilot.gate.dream import current_memory, unconsolidated_lessons
    from autopilot.gate.retro import lessons_in
    from autopilot.kernel import locks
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
        _require_configured_repo(gate, args.repo)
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
    if args.repo:
        _require_configured_repo(gate, args.repo)
    if gate.dreamer is None:
        raise ConfigError("dreamer is not configured on this gate")
    with locks.held(gate.ledger.lock_path("dream-room")):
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
        print(
            f"{entry.id}\t{entry.repo}\t{entry.category}\t{entry.where()}\t{entry.status}\t"
            f"hits {s.hits}, relevant {s.relevant}, blocks {s.blocks}, overturned {s.overturned}"
            f"\tfrom {', '.join(entry.sources)}"
        )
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
    _require_configured_repo(gate, repo)
    cfg = gate.flow.repos[repo]
    new = seeds.install(gate.ledger, repo, high_risk_dirs=cfg.high_risk_dirs, extra=extra)
    print(f"{len(new)} report-only check(s) written for {repo}")
    return 0


def _approve(args: argparse.Namespace) -> int:
    from autopilot.gate.approve import ask, give
    from autopilot.wiring import build

    gate = build(args.config)
    if gate.approvals is None:
        raise ConfigError("approvals are not configured on this gate")
    try:
        if args.action == "list":
            for request in gate.approvals.open_requests():
                print(f"{request.id}\t{request.action}\t{request.repo}\t{request.target}\t{request.ticket}")
            return 0
        if args.action == "ask":
            request = ask(gate, args)
            sys.stdout.write(request.text())
            print(
                "\nSign the text above on your own device (ssh-keygen -Y sign -f <your key> -n autopilot-approval"
                f" < request.txt > request.sig), then: autopilot approve give --config {args.config} {request.id}"
                " < request.sig   (valid for one hour, once)",
                file=sys.stderr,
            )
            return 0
        print(give(gate, args.id, sys.stdin.buffer.read(), automated=bool(getattr(args, "automated", False))))
        return 0
    except (ApprovalError, KeyError) as error:
        print(f"not approved: {error}", file=sys.stderr)
        return 1


def _exam(args: argparse.Namespace) -> int:
    import json
    import time

    from autopilot.gate import exam
    from autopilot.kernel import locks
    from autopilot.wiring import build

    gate = build(args.config)
    if args.repo not in gate.flow.repos:
        raise ConfigError(f"{args.repo} is not a repository of this gate")
    todo = exam.cases(gate.ledger, args.repo, time.time(), args.clean)
    for case in todo:
        print(f"{case.ticket}\t{'leaked: ' + case.leaked[:80] if case.leaked else 'held'}\t{case.head[:12]}")
    if not args.run or not todo:
        print(f"{len(todo)} case(s); nothing was run" + ("" if todo else " (no leaked merge old enough to judge)"))
        return 0
    agents = [a for a in gate.flow.review_agents if not args.agent or a.name in args.agent]
    if not agents:
        raise ConfigError("no review agent of that name")
    with locks.held(gate.ledger.lock_path("dream-room")):  # the running gate leaves the review rooms alone meanwhile
        rows = exam.run(todo, gate.flow.reviewers(args.repo), agents, print)
    if args.out is not None:
        args.out.write_text(json.dumps(rows, indent=1), encoding="utf-8")
    print("\n".join(exam.score(rows)))
    return 0


def _report(config: Path, *, weekly: bool) -> int:
    from autopilot.wiring import build

    gate = build(config)
    if gate.reports is None:
        raise ConfigError("reports are not configured on this gate")
    print(gate.reports.weekly() if weekly else gate.reports.daily())
    return 0


def _hold_lock(ledger_path: Path) -> IO[str] | None:
    import fcntl

    handle = open(f"{ledger_path}.lock", "a", encoding="utf-8")  # noqa: SIM115
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        return None
    return handle


WORKER_DEADLINE_SECONDS = 12 * 3600
APP_DIR = Path(__file__).resolve().parent.parent
_BOOT = "import sys; sys.path.insert(0, sys.argv[1]); from autopilot.__main__ import main; sys.exit(main(sys.argv[2:]))"


def _workers(config: Path, gate: Gate) -> Workers:
    from autopilot.gate.workers import Workers

    flow = gate.flow
    return Workers(
        ledger=gate.ledger,
        command=lambda ticket: [
            sys.executable, "-I", "-c", _BOOT, str(APP_DIR), "work-ticket", "--config",
            str(config), "--code-version", flow.code_version, ticket,
        ],
        clock=time.monotonic,
        deadline_seconds=WORKER_DEADLINE_SECONDS,
        on_too_many=flow.worker_failed,
        clean_rooms=lambda: _clean_rooms(gate.rooms, gate.ledger, gate.autonomy, gate.live),
    )


def _work_ticket(config: Path, ticket: str, code_version: str = "") -> int:
    import signal

    from autopilot.kernel.interfaces import Interrupted
    from autopilot.wiring import build

    def stopping(signum: int, _frame: object) -> None:
        raise Interrupted(f"signal {signum}")

    signal.signal(signal.SIGTERM, stopping)
    gate = build(config)
    gate.flow.code_version = code_version
    only_repo = gate.ledger.ticket_repo(ticket)
    print(f"{ticket} {gate.flow.work_owned(ticket, lambda: gate.refresh(only_repo)).value}", flush=True)
    return 0


def _any_ticket_worked(gate: Gate) -> bool:
    from autopilot.gate.workers import ticket_lock
    from autopilot.kernel import locks

    return any(locks.is_held(ticket_lock(gate.ledger, t)) for t in gate.ledger.tickets())


def _clean_rooms(rooms: object, ledger: object, *background: object | None) -> None:
    from autopilot.kernel import locks
    from autopilot.kernel.interfaces import Role

    stale, adopt = getattr(rooms, "stale_runs", None), getattr(rooms, "adopt", None)
    if stale is None or adopt is None:
        return
    lock_path_fn = getattr(ledger, "lock_path", None)
    inflight = [getattr(part, "has_inflight", None) for part in background if part is not None]
    review_in_use = bool(
        any(callable(fn) and fn() for fn in inflight)
        or (callable(lock_path_fn) and locks.is_held(lock_path_fn("dream-room")))
    )
    roles = (Role.WORK, Role.EXEC) if review_in_use else (Role.WORK, Role.EXEC, Role.REVIEW)
    for role in roles:
        for run_id in stale(role):
            adopt(role, run_id).close()


if __name__ == "__main__":
    sys.exit(main())
