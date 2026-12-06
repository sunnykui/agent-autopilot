"""Delivery drills on the testbed (SPEC §9 step 5): the real driver, environments, code host and CI,
with a separate drill ledger so tickets can be set up exactly. Run as the gate's user:

    drill.py ticket  --config HOST --id ID --issue N --merge SHA   a ticket of this gate whose change is merged
    drill.py pass    --config HOST [--crash-after-write]          one delivery pass (optionally die right after
                                                                  the target accepted a write)
    drill.py adopt   --config HOST REPO TARGET                    the owner adopts what a target declares
    drill.py release --config HOST REPO TARGET REASON             the owner lifts a freeze
    drill.py show    --config HOST                                targets, holds and tickets as JSON

HOST is a host configuration whose ledger is the drill ledger; nothing here touches the real ledger.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from autopilot.kernel.ledger import EventKind
from autopilot.kernel.states import State
from autopilot.wiring import build


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["ticket", "pass", "adopt", "release", "show"])
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--id")
    parser.add_argument("--issue", type=int)
    parser.add_argument("--merge")
    parser.add_argument("--crash-after-write", action="store_true")
    parser.add_argument("rest", nargs="*")
    args = parser.parse_args()
    gate = build(args.config)
    if "drill" not in str(gate.ledger.path):
        sys.exit("refusing: the ledger of this configuration is not a drill ledger")
    delivery = gate.delivery
    assert delivery is not None
    if args.command == "ticket":
        repo = next(iter(delivery.repos))
        gate.ledger.create_ticket(args.id, repo)
        for state in (State.CLAIMED, State.RUNNING, State.PUBLISHED, State.ENQUEUED, State.MERGED):
            gate.ledger.move_ticket(args.id, state, reason="drill set-up", slot_limit=99)
        gate.ledger.record(EventKind.FACT, args.id, {"issue": args.issue, "merge_sha": args.merge, "drill": True})
    elif args.command == "pass":
        if args.crash_after_write:
            for cfg in delivery.repos.values():
                real = cfg.driver.write

                def write_then_die(target, new, *, expected, real=real):  # type: ignore[no-untyped-def]
                    real(target, new, expected=expected)
                    print(f"wrote {target} -> {new.digest[:19]}; dying before recording it", flush=True)
                    os._exit(3)

                object.__setattr__(cfg.driver, "write", write_then_die)
        gate.refresh()
        gate.flow.broker.reconcile()
        delivery.run_once()
    elif args.command == "adopt":
        print(delivery.release(args.rest[0], args.rest[1], "outside", adopt=True))
    elif args.command == "release":
        print(delivery.release(args.rest[0], args.rest[1], args.rest[2]))
    else:
        tickets = {t: gate.ledger.ticket(t).state.value for t in gate.ledger.tickets()}
        print(json.dumps({"delivery": delivery.status(), "tickets": tickets}, indent=1, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
