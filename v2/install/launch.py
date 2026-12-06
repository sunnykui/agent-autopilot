#!/usr/bin/python3 -I
"""Root-side launcher: the only thing the gate user may run with elevated rights (SPEC §4.1).

The gate user gets one sudoers entry, for this file. It lets the gate start a
command as one of a fixed set of unprivileged role users, inside a throw-away
home directory and its own control group — and nothing else. It never runs
anything as root or as the gate, and it reads no file the caller names.

    launch create ROLE                         -> prints a run id
    launch run ROLE RUN_ID --timeout SEC [--env NAME=VALUE]... -- ARGV...
    launch destroy ROLE RUN_ID
    launch list ROLE                           -> prints existing run ids

``run`` passes stdin, stdout and stderr through, so files go in and out as
streams handled by the role user itself (for example ``tar``); the launcher
copies nothing. Callers must connect pipes, never a terminal. When the command
exits, every process it started is killed by control group.

Inside a run, the command sees only its own run home: other runs (also of the
same role), the role users' own directories, other processes, the system bus
and link-local addresses (cloud metadata) are out of reach.

``--env`` values are NOT secret: they appear in process listings and unit
properties on the host. Pass secrets through stdin.

Exit status: the command's own; 124 on timeout; 75 when an exclusive role is
busy; 64 for a refused request; 70 for an internal failure.

Configuration is read from a fixed, root-owned file; the caller cannot point
the launcher at another one.
"""

import fcntl
import json
import os
import pwd
import re
import resource
import secrets
import shutil
import signal
import stat
import subprocess
import sys

CONFIG_PATH = "/etc/autopilot/launcher.json"

EX_USAGE, EX_SOFTWARE, EX_TEMPFAIL, EX_TIMEOUT = 64, 70, 75, 124

RUN_ID = re.compile(r"^[0-9a-f]{16}$")
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
RESERVED_ENV = {"HOME", "USER", "LOGNAME", "PATH", "SHELL", "LANG"}
NAME = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
# Cloud metadata services live on link-local addresses; runs must never reach them.
DENIED_ADDRESSES = "169.254.0.0/16 fe80::/10 fd00:ec2::/32"
TRASH = ".trash"


class Refused(Exception):
    pass


def trusted(path, *, directory):
    """True if ``path`` and every ancestor can only be changed by root."""
    if not os.path.isabs(path) or path.startswith("//") or os.path.normpath(path) != path:
        return False
    current = path
    first = True
    while True:
        try:
            st = os.lstat(current)
        except OSError:
            return False
        kind_ok = stat.S_ISDIR(st.st_mode) if (directory or not first) else stat.S_ISREG(st.st_mode)
        if not kind_ok or st.st_uid != 0 or st.st_mode & 0o022:
            return False
        parent = os.path.dirname(current)
        if parent == current:
            return True
        current, first = parent, False


def load_config():
    if not trusted(CONFIG_PATH, directory=False):
        raise RuntimeError(f"{CONFIG_PATH} and its parents must be root-owned and not writable by others")
    with open(CONFIG_PATH, encoding="utf-8") as handle:
        cfg = json.load(handle)
    prefix, runs_dir, roles = cfg["prefix"], cfg["runs_dir"], cfg["roles"]
    if not isinstance(prefix, str) or not NAME.match(prefix):
        raise RuntimeError("bad prefix in launcher config")
    if not isinstance(runs_dir, str) or not trusted(runs_dir, directory=True):
        raise RuntimeError("runs_dir and its parents must be root-owned and not writable by others")
    if not roles or not all(isinstance(r, str) and NAME.match(r) for r in roles):
        raise RuntimeError("bad roles in launcher config")
    if cfg.get("gate_role") in roles:
        raise RuntimeError("the gate role must not be launchable")
    exclusive = cfg.get("exclusive_roles", [])
    if not set(exclusive) <= set(roles):
        raise RuntimeError("exclusive_roles must be a subset of roles")
    limits = {}
    for key in ("max_timeout_seconds", "max_tasks", "max_memory_mb"):
        value = cfg[key]
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise RuntimeError(f"bad {key} in launcher config")
        limits[key] = value
    path = cfg["path"]
    if not isinstance(path, str) or not all(trusted(p, directory=True) for p in path.split(":")):
        raise RuntimeError(
            "every PATH directory and its parents must be root-owned and not writable by others"
        )
    hidden = cfg["hidden_dirs"]
    if not isinstance(hidden, list) or not all(
        isinstance(h, str) and trusted(h, directory=True) for h in hidden
    ):
        raise RuntimeError("bad hidden_dirs in launcher config")
    if not any(runs_dir == h or runs_dir.startswith(h.rstrip("/") + "/") for h in hidden):
        raise RuntimeError("hidden_dirs must cover runs_dir")
    return {
        "prefix": prefix,
        "runs_dir": runs_dir,
        "roles": roles,
        "exclusive": exclusive,
        "max_timeout": limits["max_timeout_seconds"],
        "max_tasks": limits["max_tasks"],
        "max_memory_mb": limits["max_memory_mb"],
        "path": path,
        "hidden": hidden,
    }


def role_user(cfg, role):
    if role not in cfg["roles"]:
        raise Refused(f"role not allowed: {role!r}")
    entry = pwd.getpwnam(f"{cfg['prefix']}-{role}")
    if entry.pw_uid == 0 or entry.pw_gid == 0:
        raise RuntimeError("role user must not be root")
    return entry


def role_dir(cfg, role):
    """The root-owned directory holding this role's run homes."""
    path = os.path.join(cfg["runs_dir"], role)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        raise RuntimeError(f"{path} must be a root-owned directory, not writable by others")
    return path


class RoleLock:
    """Serialises create and destroy for one role, so checks and changes cannot interleave."""

    def __init__(self, parent):
        self.fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)

    def __enter__(self):
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        os.close(self.fd)


def run_ids(parent):
    return sorted(
        name[4:] for name in os.listdir(parent) if name.startswith("run.") and RUN_ID.match(name[4:])
    )


def run_home(cfg, role, run_id, user):
    if not RUN_ID.match(run_id):
        raise Refused("bad run id")
    home = os.path.join(role_dir(cfg, role), f"run.{run_id}")
    try:
        st = os.lstat(home)
    except FileNotFoundError:
        raise Refused("no such run") from None
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != user.pw_uid:
        raise RuntimeError(f"{home} is not a run home of {user.pw_name}")
    return home


def unit_prefix(cfg, role, run_id):
    return f"{cfg['prefix']}-run-{role}-{run_id}-"


def remove_tree(path):
    """Remove a tree an untrusted user filled, without following anything out of it."""
    if not shutil.rmtree.avoids_symlink_attacks:
        raise RuntimeError("this platform cannot remove a directory tree safely")
    try:
        shutil.rmtree(path)
    except OSError:
        # Second attempt with a different implementation (handles shapes the first one may not).
        subprocess.run(
            ["/usr/bin/rm", "-rf", "--one-file-system", "--", path], check=False, capture_output=True
        )
    return not os.path.lexists(path)


def stop_units(pattern):
    """Kill every unit matching ``pattern`` and make sure none is left running."""
    for action in (["kill", "--signal=KILL"], ["stop"], ["reset-failed"]):
        subprocess.run(["/usr/bin/systemctl", *action, pattern], check=False, capture_output=True)
    listing = subprocess.run(
        ["/usr/bin/systemctl", "list-units", "--all", "--no-legend", "--plain", pattern],
        check=False,
        capture_output=True,
        text=True,
    )
    if listing.returncode != 0 or listing.stdout.strip():
        raise RuntimeError(f"units still present: {listing.stdout.strip() or listing.stderr.strip()}")


def empty_trash(cfg):
    """Retry removing what earlier destroys could not; returns the names still left."""
    trash = os.path.join(cfg["runs_dir"], TRASH)
    st = os.lstat(trash)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
        raise RuntimeError(f"{trash} must be a root-only directory")
    return [name for name in os.listdir(trash) if not remove_tree(os.path.join(trash, name))]


def cmd_create(cfg, args):
    if len(args) != 1:
        raise Refused("usage: create ROLE")
    role = args[0]
    user = role_user(cfg, role)
    parent = role_dir(cfg, role)
    empty_trash(cfg)
    with RoleLock(parent):
        # A create that died half-way leaves only a ".new." directory, never a run.
        for name in os.listdir(parent):
            if name.startswith(".new."):
                remove_tree(os.path.join(parent, name))
        if role in cfg["exclusive"] and run_ids(parent):
            print("role is busy: another run exists", file=sys.stderr)
            return EX_TEMPFAIL
        run_id = secrets.token_hex(8)
        staging = os.path.join(parent, f".new.{run_id}")
        # The parent is root-owned, so nobody else can swap the directory before the chown.
        os.mkdir(staging, 0o700)
        os.chown(staging, user.pw_uid, user.pw_gid, follow_symlinks=False)
        os.rename(staging, os.path.join(parent, f"run.{run_id}"))
    print(run_id)
    return 0


def cmd_list(cfg, args):
    if len(args) != 1:
        raise Refused("usage: list ROLE")
    role_user(cfg, args[0])
    for run_id in run_ids(role_dir(cfg, args[0])):
        print(run_id)
    return 0


def parse_run_options(cfg, rest):
    timeout = None
    env = {}
    while rest and rest[0] != "--":
        flag = rest.pop(0)
        if not rest:
            raise Refused(f"{flag} needs a value")
        value = rest.pop(0)
        if flag == "--timeout":
            if not value.isascii() or not value.isdigit():
                raise Refused("timeout must be a whole number of seconds")
            timeout = int(value)
        elif flag == "--env":
            name, sep, content = value.partition("=")
            if not sep or not ENV_NAME.match(name) or name in RESERVED_ENV or name.startswith("LD_"):
                raise Refused(f"environment variable not allowed: {name!r}")
            if "\x00" in content or "\n" in content:
                raise Refused(f"bad value for {name}")
            env[name] = content
        else:
            raise Refused(f"unknown option: {flag}")
    if not rest or rest[0] != "--" or len(rest) < 2:
        raise Refused("missing -- ARGV")
    argv = rest[1:]
    if timeout is None or not 1 <= timeout <= cfg["max_timeout"]:
        raise Refused(f"--timeout must be between 1 and {cfg['max_timeout']}")
    if not argv[0] or argv[0].startswith("-"):
        raise Refused("bad command")
    # Only bare names, looked up in the configured root-only directories: a path chosen by the
    # caller could point somewhere that changes between this check and the start.
    if "/" in argv[0]:
        raise Refused("give the program by name; it is looked up on the run's PATH")
    program = shutil.which(argv[0], path=cfg["path"])
    if program is None or os.path.dirname(program) not in cfg["path"].split(":"):
        raise Refused(f"command not found on the run's PATH: {argv[0]!r}")
    target = os.stat(program)
    if not stat.S_ISREG(target.st_mode) or target.st_uid != 0 or target.st_mode & 0o022:
        raise Refused(f"refusing to start a program others can modify: {program}")
    return timeout, env, [program, *argv[1:]]


def cmd_run(cfg, args):
    if len(args) < 2:
        raise Refused("usage: run ROLE RUN_ID --timeout SEC [--env NAME=VALUE]... -- ARGV...")
    role, run_id, rest = args[0], args[1], args[2:]
    user = role_user(cfg, role)
    home = run_home(cfg, role, run_id, user)
    timeout, env, argv = parse_run_options(cfg, rest)

    unit = unit_prefix(cfg, role, run_id) + secrets.token_hex(4)
    fixed_env = {
        "HOME": home,
        "USER": user.pw_name,
        "LOGNAME": user.pw_name,
        "PATH": cfg["path"],
        "LANG": "C.UTF-8",
    }
    command = [
        "/usr/bin/systemd-run",
        "--quiet",
        "--wait",
        "--pipe",
        f"--unit={unit}",
        f"--uid={user.pw_uid}",
        f"--gid={user.pw_gid}",
        f"--working-directory={home}",
        "-p", "NoNewPrivileges=yes",
        "-p", "SupplementaryGroups=",
        "-p", "UMask=0077",
        # Lifetime: everything dies with the command, or at the timeout.
        "-p", "KillMode=control-group",
        "-p", f"RuntimeMaxSec={timeout}",
        "-p", "TimeoutStopSec=5",
        # Resources.
        "-p", f"TasksMax={cfg['max_tasks']}",
        "-p", f"MemoryMax={cfg['max_memory_mb']}M",
        "-p", "MemorySwapMax=0",
        # Files: read-only system, private scratch space, only this run's home visible.
        "-p", "ProtectSystem=strict",
        "-p", "ProtectHome=tmpfs",
        "-p", "PrivateTmp=yes",
        "-p", "TemporaryFileSystem=/dev/shm:mode=1777",
        *[x for hidden in cfg["hidden"] for x in ("-p", f"TemporaryFileSystem={hidden}:ro")],
        "-p", f"BindPaths={home}",
        "-p", "InaccessiblePaths=-/run/dbus/system_bus_socket",
        # Other processes and IPC objects, also of the same user, are out of sight.
        "-p", "PrivatePIDs=yes",
        "-p", "ProtectProc=invisible",
        "-p", "PrivateIPC=yes",
        # No cloud metadata service.
        "-p", f"IPAddressDeny={DENIED_ADDRESSES}",
    ]  # fmt: skip
    for name, content in {**env, **fixed_env}.items():
        command.append(f"--setenv={name}={content}")
    command += ["--", *argv]
    result = ""
    try:
        status = subprocess.run(command, check=False).returncode
        result = subprocess.run(
            ["/usr/bin/systemctl", "show", unit, "-p", "Result", "--value"],
            check=False,
            capture_output=True,
            text=True,
        ).stdout.strip()
    finally:
        # Also reached when the caller gives up and terminates us: nothing may outlive the call.
        stop_units(unit)
    if result == "timeout":
        return EX_TIMEOUT
    return status


def cmd_destroy(cfg, args):
    if len(args) != 2:
        raise Refused("usage: destroy ROLE RUN_ID")
    role, run_id = args
    user = role_user(cfg, role)
    parent = role_dir(cfg, role)
    with RoleLock(parent):
        home = run_home(cfg, role, run_id, user)
        # The role is released only once nothing of the run is alive.
        stop_units(unit_prefix(cfg, role, run_id) + "*.service")
        # Move it out first: whatever happens to the cleanup, the role is free again.
        trash = os.path.join(cfg["runs_dir"], TRASH)
        os.rename(home, os.path.join(trash, f"{role}.{run_id}.{secrets.token_hex(4)}"))
    left = empty_trash(cfg)
    if left:
        # Out of reach of every run; retried on every later create and destroy.
        print(f"warning: {len(left)} removed run home(s) still on disk in {trash}", file=sys.stderr)
    return 0


def terminate(signum, frame):
    # One request is enough; further signals must not interrupt the clean-up it triggers.
    for again in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(again, signal.SIG_IGN)
    raise SystemExit(EX_SOFTWARE)


def main(argv):
    if os.geteuid() != 0:
        print("the launcher must run as root (through the gate's sudoers entry)", file=sys.stderr)
        return EX_USAGE
    for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(signum, terminate)
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    os.umask(0o077)
    commands = {"create": cmd_create, "run": cmd_run, "destroy": cmd_destroy, "list": cmd_list}
    try:
        if len(argv) < 2 or argv[1] not in commands:
            raise Refused("usage: launch create|run|destroy|list ...")
        return commands[argv[1]](load_config(), list(argv[2:]))
    except Refused as error:
        print(f"refused: {error}", file=sys.stderr)
        return EX_USAGE
    except Exception as error:  # noqa: BLE001 - anything unexpected is an internal failure, never a pass
        print(f"launcher failure: {type(error).__name__}: {error}", file=sys.stderr)
        return EX_SOFTWARE


if __name__ == "__main__":
    sys.exit(main(sys.argv))
