#!/usr/bin/python3 -I
"""Run one of the owner's allow-listed commands as the owner (root helper; installed by owner.sh).

Routines and post-merge acceptance run on the host as the owner, the way they ran before v2 (they use the
owner's cluster, cloud and code-host logins, and a browser). The gate may only name a command; the command
text, its directory, time limit and the environment it may be given live in a root-owned file:

    /etc/autopilot/owner-commands.json
    {"owner": "ubuntu", "slice": "app-autopilot.slice", "log_dir": "/var/lib/ap2-owner/runs",
     "commands": {"NAME": {"run": "shell command", "cwd": "/abs/dir", "timeout": 600,
                           "env": ["KEY", ...], "account_lock": "shared-test-account", "account_wait": 1500}}}

``account_lock`` (optional) names a shared test account the command logs in with. Every command naming the same
account takes turns on this host: it waits (up to ``account_wait`` seconds, default 1500)
for a lock file under ``log_dir/locks/`` and then runs; a wait that runs out ends with exit 75, which is "try
later", not a failure of what was checked, and a lock file that cannot be opened ends with exit 74 without
running the command. The time limit counts from the moment the lock is held, not from the start of the wait.
Two browsers logging in with one account rotate each other's session
and both fail for no product reason. A hand-run script can take part by holding the same lock file
(``flock log_dir/locks/NAME``).

    autopilot-owner-run start NAME RUN_ID [KEY=VALUE ...]   start it in the background (a user unit)
    autopilot-owner-run status NAME RUN_ID                  {"state": running|done|lost, "exit": n, "tail": ...}
    autopilot-owner-run stop NAME RUN_ID

Values handed in must be plain (letters, digits, a few separators). ``AP_RUN_DIR`` is always set: a
directory for this run that the command may write results into (for example a summary JSON), read back
with ``status`` (``files``). Output is kept in the log directory, readable by the gate's group.
"""

import json
import os
import pwd
import re
import shlex
import stat
import subprocess
import sys

CONFIG = "/etc/autopilot/owner-commands.json"
NAME = re.compile(r"[a-z][a-z0-9-]{1,40}")
RUN_ID = re.compile(r"[a-z0-9]{8,32}")
VALUE = re.compile(r"[A-Za-z0-9,._:/#@+=-]{0,2000}")
TAIL = 4000
FILE_MAX = 1 << 20
ACCOUNT = re.compile(r"[a-z][a-z0-9-]{1,40}")
LOCK_WAIT = 1500  # seconds a command waits for its account's lock unless it says otherwise
EX_TEMPFAIL = 75
EX_LOCK_UNUSABLE = 74  # the lock file could not be opened: a fault of this host, not "try later"
KILL_GRACE = 15  # seconds between the time limit's TERM and KILL


def config():
    st = os.lstat(CONFIG)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        sys.exit(f"{CONFIG} must be a root-owned file others cannot write")
    with open(CONFIG, encoding="utf-8") as handle:
        return json.load(handle)


def unit(name, run_id):
    return f"ap2-owner-{name}-{run_id}.service"


def user_systemctl(cfg, *args):
    return subprocess.run(["systemctl", "--user", "-M", f"{cfg['owner']}@", *args],
                          capture_output=True, text=True, timeout=30, check=False)


_RUNNER_PY = """
import errno, fcntl, os, signal, subprocess, sys, time

cmd, lock_path, wait_s, timeout_s, grace_s, ex_unusable, ex_tempfail = (
    sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), int(sys.argv[6]), int(sys.argv[7])
)
run_dir = os.environ["AP_RUN_DIR"]
cwd = os.environ["AP_CWD"]

def write_exit(code: int) -> None:
    tmp = os.path.join(run_dir, "exit.tmp")
    dst = os.path.join(run_dir, "exit")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(f"{code}\\n")
    os.replace(tmp, dst)

child = None

class _Terminated(BaseException):
    def __init__(self, sig: int) -> None:
        super().__init__(sig)
        self.sig = sig

def kill_child_group() -> None:
    if child is None or child.poll() is not None:
        return
    try:
        os.killpg(child.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + grace_s
    while time.monotonic() < deadline:
        if child.poll() is not None:
            return
        time.sleep(0.05)
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.wait()

def on_signal(sig: int, _frame: object) -> None:
    raise _Terminated(sig)

lock_fd = None
SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
for _sig in SIGNALS:
    signal.signal(_sig, on_signal)

code = 1
try:
    try:
        os.chdir(cwd)
    except OSError:
        code = 97
        sys.exit(97)

    if lock_path:
        try:
            lock_fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC, 0o644)
        except OSError:
            code = ex_unusable
            sys.exit(ex_unusable)
        deadline = time.monotonic() + max(0, wait_s)
        acquired = False
        while True:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except OSError as err:
                if err.errno not in (errno.EACCES, errno.EAGAIN):
                    code = ex_unusable
                    sys.exit(ex_unusable)
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.05)
        if not acquired:
            code = ex_tempfail
            sys.exit(ex_tempfail)

    log_path = os.path.join(run_dir, "output.log")
    with open(log_path, "wb") as log_fh:
        child = subprocess.Popen(["/bin/bash", "-c", cmd], stdout=log_fh, stderr=subprocess.STDOUT, process_group=0)
        try:
            code = child.wait(timeout=timeout_s if timeout_s > 0 else None)
        except subprocess.TimeoutExpired:
            kill_child_group()
            code = 124
        if code < 0:
            code = 128 + (-code)
except _Terminated as term:
    for _sig in SIGNALS:
        signal.signal(_sig, signal.SIG_IGN)
    code = 128 + term.sig
    kill_child_group()
finally:
    write_exit(code)
    if lock_fd is not None:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            os.close(lock_fd)
sys.exit(code)
"""


def build_script(run, lock_path=None, wait=LOCK_WAIT, timeout=None):
    """Pure Python 3.12 stdlib supervisor command (fcntl.flock + process-group timeout, zero flock/timeout CLI
    or login-shell profile pollution). Atomically writes ``$AP_RUN_DIR/exit`` on every exit path."""
    args = [
        "python3", "-I", "-c", _RUNNER_PY,
        str(run),
        str(lock_path or ""),
        str(int(wait)),
        str(int(timeout) if timeout else 0),
        str(int(KILL_GRACE)),
        str(int(EX_LOCK_UNUSABLE)),
        str(int(EX_TEMPFAIL)),
    ]
    return "exec " + " ".join(shlex.quote(a) for a in args)


def lock_file(cfg, command):
    """Where the command's account lock lives (the directory is made for the owner), or None."""
    account = command.get("account_lock")
    if not account:
        return None
    if not ACCOUNT.fullmatch(str(account)):
        sys.exit("account_lock must be a plain name")
    locks = os.path.join(cfg["log_dir"], "locks")
    owner = pwd.getpwnam(cfg["owner"])
    os.makedirs(locks, mode=0o755, exist_ok=True)
    os.chown(locks, owner.pw_uid, owner.pw_gid)
    return os.path.join(locks, str(account))


def start(cfg, name, run_id, pairs):
    command = cfg["commands"][name]
    env = {}
    for pair in pairs:
        key, _, value = pair.partition("=")
        if key not in command.get("env", []) or not VALUE.fullmatch(value):
            sys.exit(f"{key!r} may not be handed to {name}")
        env[key] = value
    lock = lock_file(cfg, command)  # refused before anything is made
    wait = int(command.get("account_wait", LOCK_WAIT)) if lock else 0
    owner = pwd.getpwnam(cfg["owner"])
    run_dir = os.path.join(cfg["log_dir"], f"{name}-{run_id}")
    os.mkdir(run_dir, 0o750)
    os.chown(run_dir, owner.pw_uid, owner.pw_gid)  # the command writes here; root reads back without following links
    env["AP_RUN_DIR"] = run_dir
    log = os.path.join(run_dir, "output.log")
    script = build_script(command["run"], lock, wait, int(command["timeout"]))
    backstop = int(command["timeout"]) + wait + 2 * KILL_GRACE  # the unit's own limit: wait, run and the kill grace
    argv = ["systemd-run", "--user", "-M", f"{cfg['owner']}@", "--unit", unit(name, run_id), "--collect",
            "--quiet", "-p", f"Slice={cfg['slice']}", "-p", f"RuntimeMaxSec={backstop}",
            "-p", "KillMode=control-group", "--setenv", f"AP_CWD={command['cwd']}"]
    for key, value in env.items():
        argv += ["--setenv", f"{key}={value}"]
    argv += ["/bin/bash", "-c", script]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False)
    if done.returncode != 0:
        os.rmdir(run_dir)
        sys.exit(f"could not start {name}: {done.stderr.strip()[-300:]}")
    print(json.dumps({"started": unit(name, run_id), "log": log}))


def read_owned(run_dir, entry, limit, tail=False):
    """A regular file the command wrote, never through a link, a pipe or a device (root reads it); None if not."""
    try:
        fd = os.open(os.path.join(run_dir, entry), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if tail:
            os.lseek(fd, max(0, st.st_size - limit), os.SEEK_SET)
        elif st.st_size > limit:
            return None
        return os.read(fd, limit).decode("utf-8", "replace")
    finally:
        os.close(fd)


def status(cfg, name, run_id):
    run_dir = os.path.join(cfg["log_dir"], f"{name}-{run_id}")
    active = user_systemctl(cfg, "is-active", unit(name, run_id)).stdout.strip()
    out = {"state": "running" if active in ("active", "activating", "deactivating") else "lost"}
    code = (read_owned(run_dir, "exit", 32) or "").strip()
    if code.lstrip("-").isdigit():
        out = {"state": "done", "exit": int(code)}
    out["tail"] = read_owned(run_dir, "output.log", TAIL, tail=True) or ""
    files = {}
    if out["state"] == "done" and os.path.isdir(run_dir):
        for entry in os.listdir(run_dir):
            if entry.endswith(".json") and (text := read_owned(run_dir, entry, FILE_MAX)) is not None:
                files[entry] = text
    out["files"] = files
    print(json.dumps(out))


def main(argv):
    if os.geteuid() != 0:
        sys.exit("must run as root")
    if len(argv) < 3 or argv[0] not in ("start", "status", "stop"):
        sys.exit(__doc__)
    action, name, run_id, rest = argv[0], argv[1], argv[2], argv[3:]
    cfg = config()
    if not NAME.fullmatch(name) or name not in cfg["commands"] or not RUN_ID.fullmatch(run_id):
        sys.exit("unknown command or bad run id")
    if action == "start":
        start(cfg, name, run_id, rest)
    elif action == "status":
        status(cfg, name, run_id)
    else:
        user_systemctl(cfg, "stop", unit(name, run_id))
        print(json.dumps({"stopped": unit(name, run_id)}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
