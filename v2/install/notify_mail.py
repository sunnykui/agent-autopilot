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
              "--subject", "{subject}", "--body", "{body}"],
     "host": "NAME", "kinds": ["daily", "weekly"], "deadman_hour": 10}

``host`` (optional) leads each title, for an owner several hosts mail. ``kinds`` (optional, default all three)
names what is mailed: "urgent" (sent at once), "daily", "weekly"; ["daily"] mails only the daily report,
["daily", "weekly"] both reports. ``deadman_hour`` (optional, default 10): when the local time is past it and the
log holds no daily report of today, one fixed mail says so (once a day, whatever ``kinds`` says): the gate that
writes the report has probably stopped, and nothing else would tell the owner. The day the mailer starts (or first
runs with this check) is not checked: it did not see that morning's log. Nor is a gate that only just started (the
host came back after that hour): the mail waits until the log has a line of today older than ``DEADMAN_GRACE``
seconds, or, with no line of today at all, until the hour after ``deadman_hour``.
``deadman_hour`` must be later than the hour the gate writes its daily report (its host.toml); this script cannot read
that file, so nothing checks it: set it at least an hour after the report hour, or the mail comes every day.
``{subject}`` and ``{body}`` are replaced in whole arguments only (never a shell line). The body is HTML: the
report's own (the gate escaped everything in it) when the line carries one of at most ``MAX_HTML`` bytes, else the
text, escaped, in a ``<pre>``.
A notice that cannot be sent stops the pass and is tried again on the next one, so the order holds; after
``MAX_URGENT_TRIES`` failed tries (a day of passes) an urgent notice or a daily or weekly report is given up, after
``MAX_TRIES`` anything else (and that is printed, so the journal shows it). The first run
starts at the end of the log: notices from before the mailer existed are not mailed.
"""

import hashlib
import html
import json
import os
import pwd
import socket
import stat
import subprocess
import sys
import tempfile
import time
from html.parser import HTMLParser

CONFIG_PATH = "/etc/autopilot/notify-mail.json"
MAX_TRIES = 30
MAX_URGENT_TRIES = 1440  # a day of passes: a notice the mail tool always refuses must not hold the rest forever
DEADMAN_HOUR = 10  # local hour by which the day's report is expected in the log (after the gate's report hour)
DEADMAN_GRACE = 1800  # seconds the gate has been writing today before a missing report counts
MAX_BODY = 6000
MAX_HTML = 65536  # bytes of a report's HTML mailed as it is; one argument may hold 128 KiB, the HTML stays well under
TIMEOUT = 60
MAX_READ = 4 << 20


KINDS = ("urgent", "daily", "weekly")


def kind_of(entry):
    key = str(entry.get("key", ""))
    if key.startswith("daily:"):
        return "daily"
    if key.startswith("weekly:"):
        return "weekly"
    return "urgent" if entry.get("urgent") is True else ""


def wanted(entry, kinds=KINDS):
    """Mailed: what the gate sent at once, and the daily and weekly reports, as far as ``kinds`` names them (the
    owner may take only the daily report: it lists what waits for them). The rest waits for the report."""
    return kind_of(entry) in kinds


def max_tries(entry):
    """How many failed tries a notice gets: a day of passes for what the owner reads (what waits for them, and the
    reports, which list it), half an hour for anything else."""
    return MAX_URGENT_TRIES if kind_of(entry) in KINDS else MAX_TRIES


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
    """The report's own HTML when it has one that fits, else the text, escaped. The HTML is never cut: half a page
    could leave a tag open. It is measured in bytes, since one argument of a command is limited in bytes."""
    page = entry.get("html")
    if isinstance(page, str) and page and len(page.encode("utf-8")) <= MAX_HTML and plain_markup(page):
        return page
    body = str(entry.get("body", ""))
    if len(body) > MAX_BODY:
        body = body[:MAX_BODY] + "\n…"
    return f"<pre style=\"white-space:pre-wrap;font-family:monospace\">{html.escape(body)}</pre>"


class _Markup(HTMLParser):
    """Finds anything the report's HTML never holds: a tag outside its few, an attribute other than ``style``, a
    style that loads or runs something, a comment or a declaration."""

    TAGS = frozenset({"div", "span", "p", "h2", "h3", "h4", "table", "thead", "tbody", "tr", "th", "td", "ul", "li",
                      "b", "code", "small", "br"})  # fmt: skip
    STYLE_WORDS = ("url(", "expression", "@import", "javascript", "\\", "behavior", "image-set", "image(", "element(",
                   "src(")  # fmt: skip

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.bad = False

    def handle_starttag(self, tag, attrs):
        self.bad |= tag not in self.TAGS
        for name, value in attrs:
            words = str(value or "").lower()
            self.bad |= name != "style" or any(word in words for word in self.STYLE_WORDS)

    def handle_endtag(self, tag):
        self.bad |= tag not in self.TAGS

    def handle_comment(self, data):
        self.bad = True

    def handle_decl(self, decl):
        self.bad = True

    def handle_pi(self, data):
        self.bad = True

    def unknown_decl(self, data):
        self.bad = True


def plain_markup(page):
    """The HTML uses only what the gate's report uses. Root mails it as the owner, and the gate's account wrote it:
    a link, an image or a script in it is never passed on (the text is mailed instead)."""
    parser = _Markup()
    try:
        parser.feed(page)
        parser.close()
    except Exception:  # noqa: BLE001 - markup the parser cannot read is not passed on
        return False
    return not parser.bad


def label(entry):
    """What the journal shows of a notice: a digest of its key, never the key itself (it is the gate's text)."""
    return hashlib.sha256(str(entry.get("key", "")).encode()).hexdigest()[:12]


def command(argv, entry):
    """The mail command for ``entry``. A NUL character is taken out of the values: no argument of a command may hold
    one, and the gate's text could (a run that raised on it would stop all mail)."""
    values = {"{subject}": subject_of(entry).replace("\x00", ""), "{body}": body_of(entry).replace("\x00", "")}
    return [values.get(part, part) for part in argv]


def read_new(path, offset):
    """Complete lines after ``offset``, and the offset after the last one. A log that shrank starts over."""
    # Root reads a file the gate's account writes: never through a link, a pipe or a device, and never more
    # than MAX_READ at once (a huge file is read over several passes).
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as handle:
        st = os.fstat(handle.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.stat(os.path.dirname(path) or ".").st_uid:
            raise ValueError("the notices log is not a plain file of the gate's own")
        size = st.st_size
        if offset > size:
            offset = 0
        handle.seek(offset)
        data = handle.read(MAX_READ)
    lines, position = [], offset
    for raw in data.split(b"\n")[:-1]:  # the last piece has no newline yet: still being written
        position += len(raw) + 1
        lines.append((position, raw))
    if not lines and len(data) >= MAX_READ:
        lines.append((offset + len(data), b""))  # one line longer than any notice: skipped, not waited on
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
    if done.returncode != 0:
        # Not what it printed: a mail tool may echo its credentials. Run the command by hand to see it.
        print(f"mail command exited {done.returncode} ({len(done.stderr)} bytes on stderr, not shown)",
              file=sys.stderr)  # fmt: skip
    return done.returncode == 0


def from_host(entry, host):
    """With ``host`` set (several hosts mail one owner), the title starts with it; without, nothing changes."""
    return {**entry, "title": f"{host} · {entry.get('title', '')}"} if host else entry


def daily_days(lines):
    """The days of the daily reports among ``lines`` (``daily:YYYY-MM-DD`` keys), sent or not."""
    days = set()
    for _, raw in lines:
        try:
            entry = json.loads(raw)
        except ValueError:
            continue
        key = str(entry.get("key", "")) if isinstance(entry, dict) else ""
        if key.startswith("daily:"):
            days.add(key[len("daily:") :][:10])
    return days


def first_today(lines, state, now):
    """Keep in ``state`` when the log's first line of today (local) was written (its ``at``), from ``lines``."""
    today = time.strftime("%Y-%m-%d", time.localtime(now))
    kept = state.get("first_line")
    first = kept.get("at") if isinstance(kept, dict) and kept.get("day") == today else None
    for _, raw in lines:
        try:
            entry = json.loads(raw)
        except ValueError:
            continue
        at = entry.get("at") if isinstance(entry, dict) else None
        if isinstance(at, bool) or not isinstance(at, (int, float)) or at > now + 60:
            continue
        if time.strftime("%Y-%m-%d", time.localtime(at)) == today and (first is None or at < first):
            first = at
    state["first_line"] = {"day": today, "at": first} if first is not None else None


def deadman(cfg, sender, state, now):
    """One fixed mail a day when the day's report is not in the log by ``deadman_hour``. Returns whether a mail
    was due and could not be sent (it is tried again on the next pass, that day only). A gate that only just started
    is given time: the log must have a line of today older than ``DEADMAN_GRACE``, or none of today at all an hour
    later."""
    local = time.localtime(now)
    today = time.strftime("%Y-%m-%d", local)
    hour = cfg.get("deadman_hour", DEADMAN_HOUR)
    if local.tm_hour < hour or today in (state.get("daily_seen"), state.get("deadman_sent")):
        return False
    kept = state.get("first_line")
    first = kept.get("at") if isinstance(kept, dict) and kept.get("day") == today else None
    if first is None and local.tm_hour < hour + 1:
        return False  # nothing written today yet: the gate may be starting; an hour later it is down
    if first is not None and now - first < DEADMAN_GRACE:
        return False  # the gate writes again since a short while: its report may come yet
    host = cfg.get("host") or socket.gethostname()[:40]
    title = f"主机 {host}：今天还没有日报，网关可能已停止"
    body = (f"{title}。\n到本地时间 {hour} 点，通知日志里还没有今天的日报。请在这台主机上查看："
            "systemctl status autopilot-gate；journalctl -u autopilot-gate -n 50。\n"
            "这封提醒每天最多一封。")  # fmt: skip
    entry = {"key": f"deadman:{today}", "title": title, "body": body, "urgent": True}
    try:
        ok = sender(cfg["argv"], cfg["run_as"], entry)
    except (OSError, subprocess.SubprocessError, ValueError):
        ok = False
    if not ok:
        print(f"not sent yet: {label(entry)} (no daily report today)", file=sys.stderr)
        return True
    print(f"sent: {label(entry)} (no daily report today)")
    state["deadman_sent"] = today
    save_state(cfg["state"], state)
    return False


def systemctl_status(unit):
    """Return ``(active_state, result, exit_status)`` for ``unit``, or ``("", "", "")`` when unavailable."""
    try:
        done = subprocess.run(
            ["/usr/bin/systemctl", "show", "-p", "LoadState,ActiveState,Result,ExecMainStatus", "--value", unit],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ("", "", "")
    parts = [line.strip() for line in done.stdout.splitlines()]
    if done.returncode != 0 or len(parts) < 4 or parts[0] != "loaded":
        return ("", "", "")
    return (parts[1], parts[2], parts[3])


def service_alert(cfg, sender, state, unit, status_fn=systemctl_status):
    """Send one immediate urgent mail when ``unit`` enters systemd ``failed`` state; reset once ``active`` again."""
    if not unit:
        return False
    active, result, code = status_fn(unit)
    if active == "active":
        if state.pop("service_failed_alerted", None) is not None:
            save_state(cfg["state"], state)
        return False
    if active != "failed":
        return False
    episode = f"{unit}:{result}:{code}"
    if state.get("service_failed_alerted") == episode:
        return False
    host = cfg.get("host") or socket.gethostname()[:40]
    title = f"主机 {host}：{unit} 服务已停止 (failed)"
    body = (
        f"{title}（result={result or 'unknown'}, exit={code or '?'}）。\n"
        f"请在这台主机上查看：systemctl status {unit}；journalctl -u {unit} -n 50。\n"
        "服务恢复 active 前同一故障只提醒一次。"
    )
    entry = {"key": f"service_failed:{episode}", "title": title, "body": body, "urgent": True}
    try:
        ok = sender(cfg["argv"], cfg["run_as"], entry)
    except (OSError, subprocess.SubprocessError, ValueError):
        ok = False
    if not ok:
        print(f"not sent yet: {label(entry)} (service failed)", file=sys.stderr)
        return True
    print(f"sent: {label(entry)} (service failed)")
    state["service_failed_alerted"] = episode
    save_state(cfg["state"], state)
    return False


def run(cfg, sender=send, clock=time.time, unit="", status_fn=systemctl_status):
    """One pass: mail what is new, check service health, then the dead-man check."""
    now = clock()
    state = load_state(cfg["state"], os.stat(cfg["log"]).st_size)
    if "daily_seen" not in state and "deadman_sent" not in state:  # first run, or a state from before the check
        state["deadman_sent"] = time.strftime("%Y-%m-%d", time.localtime(now))
    lines, _ = read_new(cfg["log"], state["offset"])
    # Seen in the log is what counts, mailed or not: a report behind a notice the mail tool refuses is there too.
    state["daily_seen"] = max(daily_days(lines) | {str(state.get("daily_seen") or "")})
    first_today(lines, state, now)
    failed = mail_new(cfg, sender, state, lines)
    svc_failed = service_alert(cfg, sender, state, unit or str(cfg.get("watch_unit") or ""), status_fn)
    dm_failed = deadman(cfg, sender, state, now)
    return 1 if (svc_failed or dm_failed) else failed


def mail_new(cfg, sender, state, lines):
    """Mail the new ``lines`` in order; 1 when one could not be sent (the pass stops there), else 0."""
    for position, raw in lines:
        try:
            entry = json.loads(raw)
        except ValueError:
            entry = None
        if isinstance(entry, dict) and wanted(entry, cfg.get("kinds", KINDS)):
            try:
                ok = sender(cfg["argv"], cfg["run_as"], from_host(entry, cfg.get("host", "")))
            except (OSError, subprocess.SubprocessError, ValueError):  # ValueError: an argument the system refused
                ok = False
            if not ok:
                state["tries"] = int(state.get("tries", 0)) + 1
                # Something that waits for the owner is never given up: it is tried every pass until the mail
                # tool works again (the journal says so). Only a report may be dropped after MAX_TRIES.
                if state["tries"] < max_tries(entry):
                    save_state(cfg["state"], state)
                    print(f"not sent yet: {label(entry)} (try {state['tries']})", file=sys.stderr)
                    return 1
                print(f"given up after {state['tries']} tries: {label(entry)}", file=sys.stderr)
            else:
                print(f"sent: {label(entry)}")
        state.update(offset=position, tries=0)
        save_state(cfg["state"], state)
    if not lines:
        save_state(cfg["state"], state)
    return 0


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    unit = ""
    if len(args) == 2 and args[0] == "--check-unit" and args[1]:
        unit = args[1]
    elif args:
        print("usage: autopilot-notify-mail [--check-unit UNIT]", file=sys.stderr)
        return 2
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
    kinds = cfg.get("kinds", KINDS)
    if not isinstance(kinds, list | tuple) or not kinds or not set(kinds) <= set(KINDS):
        print(f"config: kinds, when given, is a non-empty list of {', '.join(KINDS)}", file=sys.stderr)
        return 2
    if not isinstance(cfg.get("host", ""), str) or len(cfg.get("host", "")) > 40:
        print("config: host, when given, is a short name", file=sys.stderr)
        return 2
    hour = cfg.get("deadman_hour", DEADMAN_HOUR)
    if isinstance(hour, bool) or not isinstance(hour, int) or not 0 <= hour <= 23:
        print("config: deadman_hour, when given, is a whole hour 0-23", file=sys.stderr)
        return 2
    return run(cfg, unit=unit)


if __name__ == "__main__":
    sys.exit(main())
