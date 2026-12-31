"""Independent entrypoint. Offline replay cannot send or read external data."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from autopilot.coordinator.store import Address, Envelope, Store


def main() -> int:
    cli = argparse.ArgumentParser(prog="python -m autopilot.coordinator")
    commands = cli.add_subparsers(dest="action", required=True)
    replay = commands.add_parser("replay", help="ingest one local synthetic event from stdin")
    replay.add_argument("--state", required=True, type=Path)
    args = cli.parse_args()
    try:
        store = Store(args.state, Address("offline", "test", "owner", "local"))
        event = json.load(sys.stdin)
        receipt = store.accept(Envelope(store.address, event["message"], event["sent_ms"], event["text"]))
        print(json.dumps(asdict(receipt)))
        return 0
    except (ValueError, PermissionError, KeyError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
