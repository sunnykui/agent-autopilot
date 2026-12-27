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
    launch login ROLE RUN_ID NAME --min-valid SEC   -> puts a model login into the run home
    launch login-check ROLE NAME --min-valid SEC    -> exit 0 when `login` would succeed; 75 and the reason when not
    launch keep ROLE RUN_ID KEY                -> moves the run's .gate-deps/KEY into the dependency cache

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
import math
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
import time

CONFIG_PATH = "/etc/autopilot/launcher.json"

EX_USAGE, EX_SOFTWARE, EX_TEMPFAIL, EX_TIMEOUT = 64, 70, 75, 124

RUN_ID = re.compile(r"^[0-9a-f]{16}$")
DEPS_KEY = re.compile(r"^[0-9a-f]{64}$")
MAX_FILES = 1_000_000  # entries in one kept dependency tree
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
RESERVED_ENV = {"HOME", "USER", "LOGNAME", "PATH", "SHELL", "LANG"}
NAME = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
# Cloud metadata services live on link-local addresses; runs must never reach them.
DENIED_ADDRESSES = "169.254.0.0/16 fe80::/10 fd00:ec2::/32"
TRASH = ".trash"


SEED_MAX_BYTES = 1 << 20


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
        raise RuntimeError("every PATH directory and its parents must be root-owned and not writable by others")
    hidden = cfg["hidden_dirs"]
    if not isinstance(hidden, list) or not all(isinstance(h, str) and trusted(h, directory=True) for h in hidden):
        raise RuntimeError("bad hidden_dirs in launcher config")
    if not any(runs_dir == h or runs_dir.startswith(h.rstrip("/") + "/") for h in hidden):
        raise RuntimeError("hidden_dirs must cover runs_dir")
    custodian = cfg.get("custodian")
    seeds_dir = cfg.get("seeds_dir")
    logins = cfg.get("logins", {})
    if logins:
        if custodian not in roles or not isinstance(seeds_dir, str) or not os.path.isabs(seeds_dir):
            raise RuntimeError("logins need a custodian role and a seeds_dir")
        # The seed directory itself belongs to the custodian; everything above it must be root's.
        if os.path.normpath(seeds_dir) != seeds_dir or not trusted(
            os.path.dirname(os.path.dirname(seeds_dir)), directory=True
        ):
            raise RuntimeError("the parents of the custodian's home must be root-owned")
    for name, login in logins.items():
        dest = login.get("dest") if isinstance(login, dict) else None
        allowed = login.get("roles") if isinstance(login, dict) else None
        if not NAME.match(name) or not isinstance(dest, str) or not isinstance(allowed, list):
            raise RuntimeError(f"bad login entry {name!r}")
        if (
            os.path.isabs(dest)
            or os.path.normpath(dest) != dest
            or dest.startswith("..")
            or not set(allowed) <= set(roles)
        ):
            raise RuntimeError(f"bad login entry {name!r}")
        # Rooms that run repository code hold no credentials at all (SPEC §4.1).
        if set(allowed) & (set(exclusive) | {custodian}):
            raise RuntimeError(f"login {name!r} may not go to a code-execution room or the custodian")
    deps = cfg.get("deps_cache")
    if deps is not None:
        ok = isinstance(deps, dict) and isinstance(deps.get("dir"), str) and trusted(deps["dir"], directory=True)
        for key in ("max_entries", "max_bytes"):
            value = deps.get(key) if isinstance(deps, dict) else None
            ok = ok and not isinstance(value, bool) and isinstance(value, int) and value > 0
        if not ok:
            raise RuntimeError("deps_cache: a root-only dir, max_entries and max_bytes")
        if any(deps["dir"] == h or deps["dir"].startswith(h.rstrip("/") + "/") for h in hidden):
            raise RuntimeError("deps_cache must be visible to runs (outside hidden_dirs)")
    return {
        "deps_cache": deps,
        "custodian": custodian,
        "seeds_dir": seeds_dir,
        "logins": logins,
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
    return sorted(name[4:] for name in os.listdir(parent) if name.startswith("run.") and RUN_ID.match(name[4:]))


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
    except Exception:  # noqa: BLE001 - an OSError, or a RecursionError on a very deep tree: never crash the launcher
        # Second attempt with other tools (they handle shapes the first one may not). First make locked
        # directories (mode 000 or 0500) enterable again: chmod -R does not follow links and works with
        # descriptors, so a deep tree and a link out of the tree are both safe. Then remove, staying on
        # one filesystem.
        subprocess.run(["/usr/bin/chmod", "-R", "u+rwX", "--", path], check=False, capture_output=True)
        subprocess.run(["/usr/bin/rm", "-rf", "--one-file-system", "--", path], check=False, capture_output=True)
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
    return start_unit(cfg, role, run_id, user, home, timeout, env, argv)


def start_unit(cfg, role, run_id, user, home, timeout, env, argv, stdin=None):
    """Run ``argv`` as the role user inside the sandbox; returns the exit status."""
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
        # A memory-hungry child dies alone (exit 137) instead of stopping the whole agent room.
        "-p", "OOMPolicy=continue",
        # Below everything else on the host: a heavy test run slows itself, never the gate or the machine.
        "-p", "Nice=10",
        "-p", "CPUWeight=50",
        "-p", "IOWeight=50",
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
        status = subprocess.run(command, check=False, stdin=stdin).returncode
        result = subprocess.run(
            ["/usr/bin/systemctl", "show", unit, "-p", "Result", "--value"],
            check=False,
            capture_output=True,
            text=True,
        ).stdout.strip()
    finally:
        # Also reached when the caller gives up and terminates us: nothing may outlive the call. With the suffix: the
        # check that no unit is left lists by pattern, and a name without it matches nothing (2026-12-09 review).
        stop_units(f"{unit}.service")
    if result == "timeout":
        return EX_TIMEOUT
    return status


def open_seed(cfg, name):
    """Open a file in the custodian's seed directory without following links.

    The directory belongs to an unprivileged user, so every step is checked: the
    result must be a plain file owned by the custodian, with a single name.
    """
    custodian = role_user(cfg, cfg["custodian"])
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent = os.open(cfg["seeds_dir"], flags | os.O_DIRECTORY)
    try:
        if os.fstat(parent).st_uid != custodian.pw_uid:
            raise RuntimeError("the seed directory does not belong to the custodian")
        try:
            fd = os.open(name, flags | os.O_NONBLOCK, dir_fd=parent)
        except FileNotFoundError:
            return None
    finally:
        os.close(parent)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != custodian.pw_uid or st.st_nlink != 1 or st.st_size > SEED_MAX_BYTES:
        os.close(fd)
        raise RuntimeError(f"seed {name!r} is not a plain file owned by the custodian")
    return fd


def valid_seed(cfg, role, name, wanted):
    """The login's content when it is available to ``role`` and stays valid for ``wanted`` seconds, else None
    (after saying why on stderr: the caller answers with a temporary failure). Reads only; prints no secret."""
    login = cfg["logins"].get(name)
    if login is None or role not in login["roles"]:
        raise Refused(f"login {name!r} is not available to role {role!r}")
    if not wanted.isascii() or not wanted.isdigit() or int(wanted) > cfg["max_timeout"] * 2:
        raise Refused("bad --min-valid")

    # One file holds the login and its expiry, so the two always belong to the same sync.
    seed_fd = open_seed(cfg, f"{name}.json")
    if seed_fd is None:
        print(f"login {name!r} has no seed", file=sys.stderr)
        return None, login
    with os.fdopen(seed_fd, encoding="utf-8") as handle:
        seed = json.loads(handle.read(SEED_MAX_BYTES + 1))
    expires_at, content = (seed.get("expires_at"), seed.get("login")) if isinstance(seed, dict) else (None, None)
    if (
        isinstance(expires_at, bool)
        or not isinstance(expires_at, (int, float))
        or not math.isfinite(expires_at)  # "NaN" would compare as never expired
        or not isinstance(content, dict)
    ):
        raise RuntimeError("the seed has no expiry or no login")
    remaining = expires_at - time.time()
    if remaining < int(wanted):
        print(f"login {name!r} stays valid for {max(0, int(remaining))}s, {wanted}s needed", file=sys.stderr)
        return None, login
    return content, login


def cmd_login_check(cfg, args):
    """Say whether a login would be handed over, without handing it over: the gate asks before it stages a room,
    so a login that is missing or too near its end costs no staging. Same refusals as ``login``."""
    if len(args) != 4 or args[2] != "--min-valid":
        raise Refused("usage: login-check ROLE NAME --min-valid SEC")
    role, name, _, wanted = args
    role_user(cfg, role)
    content, _ = valid_seed(cfg, role, name, wanted)
    return EX_TEMPFAIL if content is None else 0


def cmd_login(cfg, args):
    """Hand a model login to a run: the custodian's seed goes straight into the run home.

    The caller names a login, never a file. The content does not pass through
    the caller. Refused with a temporary failure when the login is missing or
    does not stay valid for the requested time (the gate records "waiting for a
    resource"; the launcher never renews anything).
    """
    if len(args) != 5 or args[3] != "--min-valid":
        raise Refused("usage: login ROLE RUN_ID NAME --min-valid SEC")
    role, run_id, name, _, wanted = args
    user = role_user(cfg, role)
    home = run_home(cfg, role, run_id, user)
    content, login = valid_seed(cfg, role, name, wanted)
    if content is None:
        return EX_TEMPFAIL
    dest = login["dest"]
    # Written next to the destination and renamed, so a run never sees half a login.
    script = 'umask 077 && mkdir -p -- "$1" && cat > "$2.new.$$" && mv -f -- "$2.new.$$" "$2"'
    argv = ["/usr/bin/sh", "-c", script, "sh", os.path.dirname(dest) or ".", dest]
    payload = os.memfd_create("login", os.MFD_CLOEXEC)
    try:
        os.write(payload, json.dumps(content).encode())
        os.lseek(payload, 0, os.SEEK_SET)
        status = start_unit(cfg, role, run_id, user, home, 30, {}, argv, stdin=payload)
    finally:
        os.close(payload)
    if status != 0:
        raise RuntimeError(f"could not place the login in the run home (status {status})")
    return 0


def cmd_keep(cfg, args):
    """Move a dependency tree a run prepared into the shared, read-only dependency cache.

    The gate calls this only for a room where nothing but the install of reviewed code has run, right after
    that run (every process of it is gone: ``run`` kills its control group). The copy belongs to root, has no
    write, set-user or set-group bits, and holds only directories, regular files and symbolic links; runs read
    it and copy it into their own home. The key is the gate's hash of what the install reads.
    """
    if len(args) != 3:
        raise Refused("usage: keep ROLE RUN_ID KEY")
    role, run_id, key = args
    deps = cfg["deps_cache"]
    if deps is None:
        raise Refused("no deps_cache in the launcher config")
    if role not in cfg["exclusive"]:
        raise Refused("only a test room's dependencies are kept")
    if not DEPS_KEY.match(key):
        raise Refused("bad key")
    user = role_user(cfg, role)
    parent = role_dir(cfg, role)
    # The role's lock keeps the run as it is; the cache's lock keeps two lanes from keeping or pruning at once.
    with RoleLock(parent), RoleLock(deps["dir"]):
        home = run_home(cfg, role, run_id, user)
        stop_units(unit_prefix(cfg, role, run_id) + "*.service")  # nothing of the run may change the tree now
        final = os.path.join(deps["dir"], key)
        if os.path.lexists(final):
            return 0
        source_fd = open_run_dir(home, (".gate-deps", key), user.pw_uid)
        try:
            return _keep_from(deps, key, final, source_fd)
        finally:
            os.close(source_fd)


def _keep_from(deps, key, final, source_fd):
    """Copy the tree open as ``source_fd`` (a descriptor, so it cannot be swapped for a link) into the cache. The
    copy program gets that descriptor under the same number (``pass_fds``): ``/proc/self/fd/N`` names it in the
    copy's own process too, and without it N is closed there, or is some other file of the copy's own."""
    source = f"/proc/self/fd/{source_fd}"
    # Measured before anything is copied, without following links: a huge tree never reaches the disk.
    total = files = 0
    for top, dirs, names in os.walk(source):
        for name in dirs + names:
            st = os.lstat(os.path.join(top, name))
            total, files = total + max(st.st_size, st.st_blocks * 512), files + 1  # a sparse file counts whole
            if total > deps["max_bytes"] or files > MAX_FILES:
                raise Refused(f"more than {deps['max_bytes']} bytes or {MAX_FILES} entries")
    staging = os.path.join(deps["dir"], f".new.{key}.{secrets.token_hex(4)}")
    os.mkdir(staging, 0o700)
    try:
        copy = ["/usr/bin/cp", "-R", "--no-dereference", "--preserve=mode,timestamps,links",
                "--no-preserve=ownership", "--one-file-system", "--", source + "/.", staging]
        done = subprocess.run(copy, check=False, capture_output=True, text=True, pass_fds=(source_fd,))
        if done.returncode != 0:
            raise RuntimeError(f"copy failed: {done.stderr.strip()[-300:]}")
        total = 0
        for top, dirs, files in os.walk(staging):
            for name in dirs + files:
                path = os.path.join(top, name)
                st = os.lstat(path)
                if stat.S_ISLNK(st.st_mode):
                    continue
                if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                    raise Refused(f"not a file, directory or link: {os.path.relpath(path, staging)}")
                total += st.st_size
                if total > deps["max_bytes"]:
                    raise Refused(f"more than {deps['max_bytes']} bytes")
                os.chmod(path, _readable(st.st_mode), follow_symlinks=False)
        os.chmod(staging, 0o755)
        os.utime(staging, None)  # kept now: a time the room set (copied with the tree) must not pin it against _prune
        os.rename(staging, final)
    finally:
        if os.path.lexists(staging):
            remove_tree(staging)
    try:
        _prune(deps)
    except OSError as error:  # kept all the same; the next keep prunes again
        print(f"warning: prune: {error}", file=sys.stderr)
    return 0


def open_run_dir(home, parts, uid):
    """Open ``home/part/part...`` one step at a time without following a link, and check each step is a
    directory of ``uid``. The run's own processes may swap names at any moment; the returned descriptor
    names the directory that passed the check, so what is copied is what was checked."""
    fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts:
            try:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except OSError:
                raise Refused(f"{part} is not a directory of the run") from None
            os.close(fd)
            fd = nxt
            if os.fstat(fd).st_uid != uid:
                raise Refused(f"{part} is not a directory of the run")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _readable(mode):
    """Owner's read and execute bits for everyone, write for nobody, no set-user, set-group or sticky bit."""
    own = stat.S_IMODE(mode) & 0o500
    return own | own >> 3 | own >> 6


def _prune(deps):
    """Keep the newest ``max_entries`` trees (by the time they were kept); drop leftovers of crashed keeps."""
    for entry in os.scandir(deps["dir"]):
        age = time.time() - entry.stat(follow_symlinks=False).st_mtime
        if entry.name.startswith((".new.", ".old.")) and age > 3600:
            remove_tree(entry.path)
    entries = [e for e in os.scandir(deps["dir"]) if DEPS_KEY.match(e.name)]
    entries.sort(key=lambda e: e.stat(follow_symlinks=False).st_mtime, reverse=True)
    for entry in entries[deps["max_entries"]:]:
        old = os.path.join(deps["dir"], f".old.{entry.name}.{secrets.token_hex(4)}")
        os.rename(entry.path, old)  # out of sight first: a run never finds half a tree
        remove_tree(old)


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
        # A run that was admitted just before the move cannot start a unit in a home that is gone, but one that
        # got through is stopped now, before the role is released.
        stop_units(unit_prefix(cfg, role, run_id) + "*.service")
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
    commands = {"create": cmd_create, "run": cmd_run, "destroy": cmd_destroy, "list": cmd_list, "login": cmd_login,
                "login-check": cmd_login_check, "keep": cmd_keep}
    try:
        if len(argv) < 2 or argv[1] not in commands:
            raise Refused("usage: launch create|run|destroy|list|login|login-check|keep ...")
        return commands[argv[1]](load_config(), list(argv[2:]))
    except Refused as error:
        print(f"refused: {error}", file=sys.stderr)
        return EX_USAGE
    except Exception as error:  # noqa: BLE001 - anything unexpected is an internal failure, never a pass
        print(f"launcher failure: {type(error).__name__}: {error}", file=sys.stderr)
        return EX_SOFTWARE


if __name__ == "__main__":
    sys.exit(main(sys.argv))
