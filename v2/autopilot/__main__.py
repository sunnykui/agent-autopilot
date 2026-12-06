"""Command line: ``python -m autopilot config show|describe|check`` (SPEC §4.4)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from autopilot.kernel.config import ConfigError
from autopilot.kernel.options import BUILTIN
from autopilot.settings import Selection, effective, read_toml, validate_host, validate_policy


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="autopilot")
    commands = parser.add_subparsers(dest="command", required=True)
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
    args = parser.parse_args(argv)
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


if __name__ == "__main__":
    sys.exit(main())
