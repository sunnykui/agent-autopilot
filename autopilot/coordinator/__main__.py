"""Stand-alone operations. Only an explicit serve command can contact the owner."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sqlite3
import sys
import threading
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from autopilot.coordinator.bridge import Controller
from autopilot.coordinator.isolation import LaunchDenied
from autopilot.coordinator.lark import Binding, Channel, TransportError
from autopilot.coordinator.operations import health, restore, trial_export, write_minutes
from autopilot.coordinator.runtime import Runtime
from autopilot.coordinator.service import RunPolicy
from autopilot.coordinator.store import Address, Envelope, Store


def parser() -> argparse.ArgumentParser:
    cli = argparse.ArgumentParser(prog="python -m autopilot.coordinator")
    commands = cli.add_subparsers(dest="action", required=True)
    for name in ("replay", "serve", "health", "status", "backup", "restore", "disable", "prune", "export", "minutes"):
        cmd = commands.add_parser(name)
        cmd.add_argument("--state", required=True, type=Path)
        if name not in ("replay", "health"):
            cmd.add_argument("--binding", required=True, type=Path)
        if name in ("backup", "restore"):
            cmd.add_argument("--file", required=True, type=Path)
        if name == "serve":
            cmd.add_argument("--policy", required=True, type=Path)
            cmd.add_argument("--seconds", required=True, type=int)
            cmd.add_argument("--enable-owner-channel", required=True, action="store_true")
        if name == "minutes":
            cmd.add_argument("--task", required=True)
            for metric in ("baseline", "brief", "review", "rework"):
                cmd.add_argument("--" + metric, required=True, type=int)
    return cli


def serve(state: Path, binding: Binding, config: Path, seconds: int) -> None:
    if (
        config.is_symlink()
        or config.stat().st_mode & 0o077
        or config.stat().st_uid != os.geteuid()
        or not 1 <= seconds <= 172800
        or sys.platform != "linux"
    ):
        raise PermissionError("require Linux isolation, private settings and a bounded run")
    raw = json.loads(config.read_text())
    raw["gateway"]["approved"] = list(binding.allowed)
    policy = RunPolicy.load(raw)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    controller = Controller(state, binding.address, policy)
    with Runtime(controller, Channel(binding)) as live:
        live.serve(seconds, stop)


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    name = args.action
    try:
        if name == "replay":
            db = Store(args.state, Address("offline", "test", "owner", "local"))
            event = json.load(sys.stdin)
            receipt = db.accept(Envelope(db.address, event["message"], event["sent_ms"], event["text"]))
            print(json.dumps(asdict(receipt)))
            return 0
        if name == "health":
            probe = health(args.state)
            print(json.dumps(probe))
            return int(bool(probe["alarms"]))
        binding = Binding.load(args.binding)
        if name == "restore":
            db = restore(args.file, args.state, binding.address)
        elif name == "serve":
            serve(args.state, binding, args.policy, args.seconds)
            return 0
        else:
            if not (args.state / "inbox.db").is_file():
                raise FileNotFoundError("no existing ledger")
            db = Store(args.state, binding.address)
        if name == "backup":
            db.backup(args.file)
        elif name == "disable":
            db.freeze()
        elif name == "prune":
            db.prune()
        elif name == "export":
            print(json.dumps(trial_export(db), ensure_ascii=False))
            return 0
        elif name == "minutes":
            write_minutes(
                db, args.task, baseline=args.baseline, brief=args.brief, review=args.review, rework=args.rework
            )
        print(json.dumps(db.stats() | {"frozen": db.frozen()}))
        return 0
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        sqlite3.Error,
        LaunchDenied,
        TransportError,
    ) as exc:
        message = str(exc) if name == "replay" and str(exc) == "unknown task" else type(exc).__name__
        print(f"steward stopped ({message})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
