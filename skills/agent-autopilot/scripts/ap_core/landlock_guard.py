#!/usr/bin/python3 -I
"""Landlock and seccomp network limits inside the delegated guard (see ap_core/delegated_guard.py). Standard library only.

Two ways in:

* `landlock_guard --ports 22,80,443,PORT -- cmd...` (the guard's entry): TCP connect only to the listed ports, TCP listen only on
  kernel-assigned ports (a fixed port could be grabbed when a host tunnel such as the Mac CLI bridge drops), and no connecting to
  abstract unix sockets created outside (the desktop X server listens on one) or signalling processes outside. Ports, not addresses:
  Landlock cannot tell 127.0.0.1 from the internet, which is why loopback services on other ports become unreachable.
  Landlock's port rules only cover plain TCP sockets, so a seccomp filter leaves no other stream transport to use instead (MPTCP, SMC,
  SCTP, vsock; io_uring too, since it creates sockets without the filtered system call). UDP stays open: DNS needs it.
* invoked as `bwrap` (bound over the real bwrap inside the guard): Ubuntu's AppArmor profile does not let a process already inside
  bwrap create another user namespace, so a repository script's `bwrap [--die-with-parent] --unshare-net --bind / / -- cmd` cannot
  run. This stand-in keeps the filesystem view (`--bind / /` is the identity there) and removes TCP and UDP. Unlike a real network
  namespace there is no private loopback either: a test that serves and connects on 127.0.0.1 fails here. Other bwrap usage is
  refused, loudly.
"""

from __future__ import annotations

import ctypes
import os
import errno
import signal
import socket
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
PR_SET_SECCOMP = 22
PR_SET_NO_NEW_PRIVS = 38
MIN_ABI = 6  # 4 has TCP ports; 6 adds the abstract-unix-socket and signal scopes the guard relies on

SECCOMP_MODE_FILTER = 2
_RET_KILL, _RET_ERRNO, _RET_ALLOW = 0x80000000, 0x00050000, 0x7FFF0000
_LD, _AND, _JEQ, _JGE, _RET = 0x20, 0x54, 0x15, 0x35, 0x06
SYS_IO_URING_SETUP = 425
# machine -> (audit arch, socket(2) number). Little-endian 64-bit only: the filter reads the low half of each argument.
_ARCHES = {"x86_64": (0xC000003E, 41), "aarch64": (0xC00000B7, 198)}
_IP_PROTOCOLS = (0, socket.IPPROTO_TCP, socket.IPPROTO_UDP, socket.IPPROTO_ICMP, socket.IPPROTO_ICMPV6)


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64), ("scoped", ctypes.c_uint64)]


class _NetPortAttr(ctypes.Structure):
    # The kernel struct is packed, but two u64 fields have no padding either way, so the natural layout matches.
    _fields_ = [("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64)]


class _SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8), ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_uint16), ("filter", ctypes.POINTER(_SockFilter))]


def _die(who: str, msg: str) -> "None":
    print(f"{who} (autopilot guard): {msg}", file=sys.stderr)
    raise SystemExit(1)


def _libc() -> ctypes.CDLL:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc


def abi() -> int:
    return int(_libc().syscall(SYS_LANDLOCK_CREATE_RULESET, None, ctypes.c_size_t(0), ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION)))


def socket_filter(machine: str, *, udp: bool) -> list[tuple[int, int, int, int]]:
    """BPF program: sockets are unix, netlink, or IPv4/IPv6 with an ordinary TCP/UDP/ping protocol; no io_uring. KeyError on an
    unknown machine."""
    arch, sys_socket = _ARCHES[machine]

    def ret(value: int) -> tuple[int, int, int, int]:
        return (_RET, 0, 0, value)

    def only(values: tuple[int, ...], otherwise: int) -> list[tuple[int, int, int, int]]:
        """Fall through when the loaded value is one of `values`, else return `otherwise`."""
        n = len(values)
        return [*((_JEQ, n - i, 0, v) for i, v in enumerate(values)), ret(otherwise)]

    prog = [(_LD, 0, 0, 4), *only((arch,), _RET_KILL)]  # another ABI (32-bit) has other numbers and socketcall(2)
    prog += [(_LD, 0, 0, 0), (_JGE, 0, 1, 0x40000000), ret(_RET_ERRNO | errno.ENOSYS)]  # x32
    prog += [(_JEQ, 0, 1, SYS_IO_URING_SETUP), ret(_RET_ERRNO | errno.ENOSYS)]
    prog += [(_JEQ, 1, 0, sys_socket), ret(_RET_ALLOW)]
    prog += [(_LD, 0, 0, 16), *only((socket.AF_UNIX, socket.AF_NETLINK, socket.AF_INET, socket.AF_INET6), _RET_ERRNO | errno.EAFNOSUPPORT)]
    prog += [(_JEQ, 2, 0, socket.AF_INET), (_JEQ, 1, 0, socket.AF_INET6), ret(_RET_ALLOW)]
    prog += [(_LD, 0, 0, 32), *only(_IP_PROTOCOLS, _RET_ERRNO | errno.EPROTONOSUPPORT)]
    if not udp:
        prog += [(_LD, 0, 0, 24), (_AND, 0, 0, 0xF), *only((int(socket.SOCK_STREAM),), _RET_ERRNO | errno.EACCES)]
    return [*prog, ret(_RET_ALLOW)]


def _install_socket_filter(libc: ctypes.CDLL, *, udp: bool, who: str) -> None:
    """Needs NO_NEW_PRIVS."""
    machine = os.uname().machine
    if machine not in _ARCHES:
        _die(who, f"no socket filter for {machine}; refusing to run unrestricted")
    prog = socket_filter(machine, udp=udp)
    insns = (_SockFilter * len(prog))(*(_SockFilter(*i) for i in prog))
    fprog = _SockFprog(len(prog), insns)
    if libc.prctl(PR_SET_SECCOMP, ctypes.c_ulong(SECCOMP_MODE_FILTER), ctypes.byref(fprog), ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
        _die(who, f"installing the socket filter failed: {os.strerror(ctypes.get_errno())}")


def restrict(*, connect_ports: tuple[int, ...] | None, bind_ports: tuple[int, ...] | None, who: str) -> None:
    """connect_ports/bind_ports: None = none at all, else only these (bind port 0 = kernel-assigned). UDP goes with
    connect_ports=None."""
    libc = _libc()
    version = abi()
    if version < MIN_ABI:
        _die(who, f"kernel Landlock ABI {version} is too old (need >= {MIN_ABI}, Linux 6.12); refusing to run without its limits")
    handled = LANDLOCK_ACCESS_NET_CONNECT_TCP | LANDLOCK_ACCESS_NET_BIND_TCP
    attr = _RulesetAttr(0, handled, LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL)
    fd = libc.syscall(SYS_LANDLOCK_CREATE_RULESET, ctypes.byref(attr), ctypes.c_size_t(ctypes.sizeof(attr)), ctypes.c_uint32(0))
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
    _install_socket_filter(libc, udp=connect_ports is not None, who=who)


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
