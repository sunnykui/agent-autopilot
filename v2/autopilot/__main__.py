"""Command line: ``python -m autopilot config show|describe|check`` (SPEC §4.4)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import IO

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
    exam = commands.add_parser("exam", help="run the review exam: detection and false-positive rate per reviewer")
    exam.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    exam.add_argument("--questions", type=Path, required=True, help="folder of question files")
    exam.add_argument("--out", type=Path, help="write the full report (JSON) here")
    exam.add_argument("--agents", help="comma-separated reviewer names (default: the configured reviewers)")
    exam.add_argument("--parallel", type=int, default=3)
    ticket = commands.add_parser("ticket", help="see and steer tickets").add_subparsers(dest="action", required=True)
    listing = ticket.add_parser("list", help="every ticket with its state and what it waits for")
    listing.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    resume = ticket.add_parser("resume", help="send a ticket that waits for the owner back to work")
    resume.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    resume.add_argument("ticket", help="ticket id, for example owner/name#12")
    resume.add_argument("--fresh", action="store_true", help="drop the current candidate and start from the base")
    delivery = commands.add_parser("delivery", help="see and steer deployment").add_subparsers(
        dest="action", required=True
    )
    status = delivery.add_parser("status", help="what each target runs, has verified, and why it is frozen")
    status.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
    for name, text in (
        ("release", "lift a freeze of a target"),
        ("adopt", "accept the version a target declares now (someone else deployed it)"),
    ):
        sub = delivery.add_parser(name, help=text)
        sub.add_argument("--config", type=Path, required=True, help="host configuration file (TOML)")
        sub.add_argument("repo", help="repository, for example owner/name")
        sub.add_argument("target", help="target name, for example prod")
        if name == "release":
            sub.add_argument("reason", help="the freeze to lift, as shown by delivery status")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "exam":
        return _exam(args.config, args.questions, args.out, args.agents, args.parallel)
    if args.command == "ticket":
        return _ticket(args.config, args.action, getattr(args, "ticket", ""), fresh=getattr(args, "fresh", False))
    if args.command == "run":
        return _run(args.config, once=args.once, interval=args.interval)
    if args.command == "delivery":
        return _delivery(args)
    try:
        if args.action == "describe":
            print("\n".join(BUILTIN.describe()))
            return 0
        host = read_toml(args.host) if args.host else {}
        policy = read_toml(args.policy) if args.policy else None
        if args.action == "check":
            validate_host(BUILTIN, host, str(args.host or "host config"))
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


def _run(config: Path, *, once: bool, interval: int) -> int:
    import time

    from autopilot.wiring import build

    gate = build(config)
    lock = _hold_lock(gate.ledger.path)
    if lock is None:
        print("another gate is running on this ledger; not starting a second one", file=sys.stderr)
        return 75
    _clean_rooms(gate.rooms, gate.ledger)  # safe only now: no other scheduler can own a room
    while True:
        gate.refresh()
        for ticket, step in gate.flow.run_once():
            print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {ticket} {step.value}", flush=True)
        if gate.delivery is not None:
            gate.delivery.run_once()
        if once:
            return 0
        time.sleep(interval)


def _ticket(config: Path, action: str, ticket: str, *, fresh: bool) -> int:
    from autopilot.gate.flow import ResumeError
    from autopilot.kernel.ledger import LedgerError
    from autopilot.kernel.states import TransitionError
    from autopilot.wiring import build

    gate = build(config)
    if action == "list":
        for name in gate.ledger.tickets():
            current = gate.ledger.ticket(name)
            print(f"{name}\t{current.state.value}\t{current.wake or ''}")
        return 0
    try:
        target = gate.flow.resume(ticket, fresh=fresh)
    except (ResumeError, TransitionError, LedgerError) as error:
        print(f"cannot resume: {error}", file=sys.stderr)
        return 1
    print(f"{ticket} goes back to {target.value}; the next pass picks it up")
    return 0


def _delivery(args: argparse.Namespace) -> int:
    import json

    from autopilot.wiring import build

    gate = build(args.config)
    if gate.delivery is None:
        print("no repository in this host file delivers", file=sys.stderr)
        return 1
    if args.action == "status":
        print(json.dumps(gate.delivery.status(), indent=1, default=str))
        return 0
    reason = "outside" if args.action == "adopt" else args.reason
    try:
        gate.delivery.request(args.repo, args.target, reason, adopt=args.action == "adopt")
    except KeyError as error:
        print(f"cannot: {error}", file=sys.stderr)
        return 1
    print(f"recorded; the next pass applies it ({args.repo} {args.target}: {reason})")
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
