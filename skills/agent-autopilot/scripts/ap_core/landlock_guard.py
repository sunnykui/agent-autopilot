#!/usr/bin/python3 -I
"""Landlock network limits inside the delegated guard (see ap_core/delegated_guard.py). Standard library only.

Two ways in:

* `landlock_guard --ports 22,80,443,PORT -- cmd...` (the guard's entry): TCP connect only to the listed ports, TCP listen only on
  kernel-assigned ports (a fixed port could be grabbed when a host tunnel such as the Mac CLI bridge drops), and no connecting to
  abstract unix sockets created outside (the desktop X server listens on one) or signalling processes outside. Ports, not addresses:
  Landlock cannot tell 127.0.0.1 from the internet, which is why loopback services on other ports become unreachable.
* invoked as `bwrap` (bound over the real bwrap inside the guard): Ubuntu's AppArmor profile does not let a process already inside
  bwrap create another user namespace, so a repository script's `bwrap [--die-with-parent] --unshare-net --bind / / -- cmd` cannot
  run. This stand-in keeps the filesystem view (`--bind / /` is the identity there) and removes TCP entirely. Unlike a real network
  namespace there is no private loopback either: a test that serves and connects on 127.0.0.1 fails here. Other bwrap usage is
  refused, loudly.
"""

from __future__ import annotations

import ctypes
import os
import signal
import sys

SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
LANDLOCK_CREATE_RULESET_VERSION = 1
LANDLOCK_RULE_NET_PORT = 2
LANDLOCK_ACCESS_NET_BIND_TCP = 1
LANDLOCK_ACCESS_NET_CONNECT_TCP = 2
LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET = 1
LANDLOCK_SCOPE_SIGNAL = 2
PR_SET_PDEATHSIG = 1
PR_SET_NO_NEW_PRIVS = 38


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64), ("scoped", ctypes.c_uint64)]


class _NetPortAttr(ctypes.Structure):
    # The kernel struct is packed, but two u64 fields have no padding either way, so the natural layout matches.
    _fields_ = [("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64)]


def _die(who: str, msg: str) -> "None":
    print(f"{who} (autopilot guard): {msg}", file=sys.stderr)
    raise SystemExit(1)


def _libc() -> ctypes.CDLL:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc


def abi() -> int:
    return int(_libc().syscall(SYS_LANDLOCK_CREATE_RULESET, None, ctypes.c_size_t(0), ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION)))


def restrict(*, connect_ports: tuple[int, ...] | None, bind_ports: tuple[int, ...] | None, who: str) -> None:
    """connect_ports/bind_ports: None = none at all, else only these (bind port 0 = kernel-assigned). Abstract-unix and signal scoping
    when available."""
    libc = _libc()
    version = abi()
    if version < 4:
        _die(who, f"kernel Landlock ABI {version} cannot restrict networking (need >= 4); refusing to run unrestricted")
    handled = LANDLOCK_ACCESS_NET_CONNECT_TCP | LANDLOCK_ACCESS_NET_BIND_TCP
    attr = _RulesetAttr(0, handled, (LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL) if version >= 6 else 0)
    size = ctypes.sizeof(_RulesetAttr) if version >= 6 else 16
    fd = libc.syscall(SYS_LANDLOCK_CREATE_RULESET, ctypes.byref(attr), ctypes.c_size_t(size), ctypes.c_uint32(0))
    if fd < 0:
        _die(who, f"landlock_create_ruleset failed: {os.strerror(ctypes.get_errno())}")
    rules = [(LANDLOCK_ACCESS_NET_CONNECT_TCP, p) for p in connect_ports or ()]
    rules += [(LANDLOCK_ACCESS_NET_BIND_TCP, p) for p in bind_ports or ()]
    for access, port in rules:
        rule = _NetPortAttr(access, port)
        if libc.syscall(SYS_LANDLOCK_ADD_RULE, ctypes.c_int(fd), ctypes.c_int(LANDLOCK_RULE_NET_PORT), ctypes.byref(rule),
                        ctypes.c_uint32(0)) != 0:
            _die(who, f"landlock_add_rule(port {port}) failed: {os.strerror(ctypes.get_errno())}")
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        _die(who, "prctl(NO_NEW_PRIVS) failed")
    if libc.syscall(SYS_LANDLOCK_RESTRICT_SELF, ctypes.c_int(fd), ctypes.c_uint32(0)) != 0:
        _die(who, f"landlock_restrict_self failed: {os.strerror(ctypes.get_errno())}")
    os.close(fd)


def parse_bwrap(argv: list[str]) -> tuple[bool, list[str]]:
    """(die_with_parent, command). Only `[--die-with-parent] --unshare-net [--bind|--ro-bind|--dev-bind / /] [--] cmd...`."""
    die = net = False
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--die-with-parent":
            die = True
        elif a == "--unshare-net":
            net = True
        elif a in ("--bind", "--ro-bind", "--dev-bind") and argv[i + 1:i + 3] == ["/", "/"]:
            i += 2
        elif a == "--":
            i += 1
            break
        elif a.startswith("-"):
            _die("bwrap", f"only `--unshare-net --bind / /` is supported inside the delegated guard (got {a})")
        else:
            break
        i += 1
    cmd = argv[i:]
    if not net:
        _die("bwrap", "only `--unshare-net --bind / /` is supported inside the delegated guard (missing --unshare-net)")
    if not cmd:
        _die("bwrap", "no command")
    return die, cmd


def parse_entry(argv: list[str]) -> tuple[tuple[int, ...], list[str]]:
    if len(argv) < 4 or argv[0] != "--ports" or argv[2] != "--":
        _die("landlock_guard", "usage: landlock_guard --ports P1,P2,... -- cmd...")
    try:
        ports = tuple(sorted({int(p) for p in argv[1].split(",") if p}))
    except ValueError:
        _die("landlock_guard", f"bad port list {argv[1]!r}")
    if not ports or any(not 0 < p < 65536 for p in ports):
        _die("landlock_guard", f"bad port list {argv[1]!r}")
    return ports, argv[3:]


def _exec(who: str, cmd: list[str]) -> None:
    try:
        os.execvp(cmd[0], cmd)
    except OSError as exc:
        _die(who, f"cannot run {cmd[0]}: {exc}")


def main() -> None:
    if os.path.basename(sys.argv[0]) == "bwrap":
        die, cmd = parse_bwrap(sys.argv[1:])
        if die:
            _libc().prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
        restrict(connect_ports=None, bind_ports=None, who="bwrap")
        _exec("bwrap", cmd)
    else:
        ports, cmd = parse_entry(sys.argv[1:])
        restrict(connect_ports=ports, bind_ports=(0,), who="landlock_guard")
        _exec("landlock_guard", cmd)


if __name__ == "__main__":
    main()
