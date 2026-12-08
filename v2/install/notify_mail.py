#!/usr/bin/python3 -I
"""Mail the owner what the gate wants them to see (run as root, by a timer, every minute).

The gate writes every notice it sends as one JSON line to its notices log (``plugins/notify_log.py``):
urgent ones at once (a ticket that waits for the owner, a fault), the daily report once a day. Its own
account cannot reach the owner's mail tool, so this script reads that log and hands each new line that is
urgent, or a daily or weekly report, to a mail command run as the owner. Nothing else is read; the
notices are already redacted by the gate.

Configuration: /etc/autopilot/notify-mail.json, root-owned (the recipient lives only there):

    {"log": "/var/lib/PREFIX/gate/notices.log", "state": "/var/lib/PREFIX-notify/state.json",
     "run_as": "OWNER",
     "argv": ["/usr/local/bin/mail-tool", "send", "--to", "someone@example.com",
              "--subject", "{subject}", "--body", "{body}"]}

``{subject}`` and ``{body}`` are replaced in whole arguments only (never a shell line). The body is HTML.
A notice that cannot be sent stops the pass and is tried again on the next one, so the order holds; after
``MAX_TRIES`` failed tries it is given up (and that is printed, so the journal shows it). The first run
starts at the end of the log: notices from before the mailer existed are not mailed.
"""

import html
import json
import os
import pwd
import stat
import subprocess
import sys
import tempfile

CONFIG_PATH = "/etc/autopilot/notify-mail.json"
MAX_TRIES = 30
MAX_BODY = 6000
TIMEOUT = 60


def wanted(entry):
    """Mailed: what the gate sent at once, and the daily and weekly reports. The rest waits for the report."""
    key = str(entry.get("key", ""))
    return entry.get("urgent") is True or key.startswith(("daily:", "weekly:"))


def subject_of(entry):
    key = str(entry.get("key", ""))
    title = str(entry.get("title", ""))[:150]
    if key.startswith("daily:"):
        return f"[Autopilot 日报] {title}"
    if key.startswith("weekly:"):
        return f"[Autopilot 周报] {title}"
    if any(cause in key for cause in (":waiting_human:", ":exhausted:", ":approval:")):
        return f"[Autopilot 待你处理] {title}"
    return f"[Autopilot 提醒] {title}"


def body_of(entry):
    body = str(entry.get("body", ""))
    if len(body) > MAX_BODY:
        body = body[:MAX_BODY] + "\n…"
    return f"<pre style=\"white-space:pre-wrap;font-family:monospace\">{html.escape(body)}</pre>"


def command(argv, entry):
    values = {"{subject}": subject_of(entry), "{body}": body_of(entry)}
    return [values.get(part, part) for part in argv]


def read_new(path, offset):
    """Complete lines after ``offset``, and the offset after the last one. A log that shrank starts over."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as handle:
        size = os.fstat(handle.fileno()).st_size
        if offset > size:
            offset = 0
        handle.seek(offset)
        data = handle.read()
    lines, position = [], offset
    for raw in data.split(b"\n")[:-1]:  # the last piece has no newline yet: still being written
        position += len(raw) + 1
        lines.append((position, raw))
    return lines, size


def load_state(path, log_size):
    try:
        with open(path, encoding="utf-8") as handle:
            state = json.load(handle)
        if isinstance(state.get("offset"), int):
            return state
    except FileNotFoundError:
        pass
    return {"offset": log_size, "tries": 0}  # first run: from now on


def save_state(path, state):
    directory = os.path.dirname(path)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".new.", dir=directory)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(state, handle)
    os.replace(tmp, path)


def send(argv, user, entry):
    owner = pwd.getpwnam(user)
    env = {"HOME": owner.pw_dir, "USER": owner.pw_name, "LOGNAME": owner.pw_name,
           "PATH": "/usr/local/bin:/usr/bin:/bin"}  # fmt: skip

    def drop():
        os.setgroups([])
        os.setgid(owner.pw_gid)
        os.setuid(owner.pw_uid)

    done = subprocess.run(command(argv, entry), env=env, cwd=owner.pw_dir, preexec_fn=drop,
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT, check=False)  # fmt: skip
    return done.returncode == 0


def run(cfg, sender=send):
    """One pass: mail what is new. Returns how many notices could not be sent (0 or 1)."""
    state = load_state(cfg["state"], os.stat(cfg["log"]).st_size)
    lines, _ = read_new(cfg["log"], state["offset"])
    for position, raw in lines:
        try:
            entry = json.loads(raw)
        except ValueError:
            entry = None
        if isinstance(entry, dict) and wanted(entry):
            try:
                ok = sender(cfg["argv"], cfg["run_as"], entry)
            except (OSError, subprocess.SubprocessError):
                ok = False
            if not ok:
                state["tries"] = int(state.get("tries", 0)) + 1
                if state["tries"] < MAX_TRIES:
                    save_state(cfg["state"], state)
                    print(f"not sent yet: {str(entry.get('key'))[:80]} (try {state['tries']})", file=sys.stderr)
                    return 1
                print(f"given up after {MAX_TRIES} tries: {str(entry.get('key'))[:80]}", file=sys.stderr)
            else:
                print(f"sent: {str(entry.get('key'))[:80]}")
        state = {"offset": position, "tries": 0}
        save_state(cfg["state"], state)
    if not lines:
        save_state(cfg["state"], state)
    return 0


def main():
    if os.geteuid() != 0:
        print("must run as root", file=sys.stderr)
        return 2
    st = os.lstat(CONFIG_PATH)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        print(f"{CONFIG_PATH} must be a root-owned file others cannot write", file=sys.stderr)
        return 2
    with open(CONFIG_PATH, encoding="utf-8") as handle:
        cfg = json.load(handle)
    if not all(isinstance(cfg.get(k), str) and cfg[k] for k in ("log", "state", "run_as")) \
            or not isinstance(cfg.get("argv"), list) or not all(isinstance(a, str) and a for a in cfg["argv"]) \
            or not os.path.isabs(cfg["argv"][0]):
        print("config: log, state, run_as and argv (absolute program first) are required", file=sys.stderr)
        return 2
    return run(cfg)


if __name__ == "__main__":
    sys.exit(main())
