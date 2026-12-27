#!/usr/bin/python3 -I
"""Run the Antigravity CLI (agy) inside a run room: installed as /opt/ap2/bin/ap2-agy by agy.sh.

agy reads its login only from a keyring, never from a file. The room gets the owner's agy login the way
it gets every other login (the access token only, no refresh token, copied by the login sync to
``~/.ap2/agy-login.json``); this starts a private session bus and keyring for this run alone, puts that
one entry in it, removes the file, and runs agy. The keyring ends with agy; the bus with the run.

    ap2-agy [agy flags ...] < prompt

The prompt comes on stdin (as for every agent); agy takes it as the value of ``-p``.
"""

import json
import os
import re
import secrets
import subprocess
import sys
import time

AGY = "/opt/ap2/bin/agy"
LOGIN = os.path.expanduser("~/.ap2/agy-login.json")
ENTRY = ["service", "gemini", "username", "antigravity"]  # where agy looks for its login
LABEL = "Password for 'antigravity' on 'gemini'"
ARG_LIMIT = 100_000  # one argument may hold at most 128 KiB on Linux
TASK_FILE = ".ap2-task.md"


def outer():
    runtime = os.path.expanduser("~/.ap2/run")
    empty_share = os.path.join(runtime, "empty-share")
    os.makedirs(os.path.join(empty_share, "dbus-1", "services"), mode=0o700, exist_ok=True)
    env = dict(
        os.environ,
        AP2_AGY_INNER="1",
        XDG_RUNTIME_DIR=runtime,
        AP2_ORIG_XDG_DATA_DIRS=os.environ.get("XDG_DATA_DIRS", "/usr/local/share:/usr/share"),
        AP2_ORIG_XDG_DATA_HOME=os.environ.get("XDG_DATA_HOME", ""),
        XDG_DATA_DIRS=empty_share,
        XDG_DATA_HOME=empty_share,
    )
    script = os.path.abspath(__file__)
    os.execvpe("dbus-run-session", ["dbus-run-session", "--", sys.executable, "-I", script, *sys.argv[1:]], env)


def _secrets_on_bus() -> bool:
    done = subprocess.run(
        [
            "dbus-send", "--session", "--dest=org.freedesktop.DBus", "--type=method_call",
            "--print-reply", "/org/freedesktop/DBus", "org.freedesktop.DBus.NameHasOwner",
            "string:org.freedesktop.secrets",
        ],
        capture_output=True, text=True, timeout=5, check=False,
    )
    return done.returncode == 0 and "boolean true" in done.stdout


def inner():
    try:
        with open(LOGIN, encoding="utf-8") as handle:
            login = handle.read()
        json.loads(login)
    except (OSError, ValueError):
        print("not logged in: no agy login was handed to this run", file=sys.stderr)
        return 1
    # In the foreground, so it ends with this run (and the token with it), not whenever the room is reaped.
    daemon = subprocess.Popen(["gnome-keyring-daemon", "--foreground", "--unlock", "--components=secrets"],
                              stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert daemon.stdin is not None
        daemon.stdin.write(secrets.token_hex(16).encode())
        daemon.stdin.close()
        for _ in range(50):
            if daemon.poll() is not None or _secrets_on_bus():
                break
            time.sleep(0.1)
        stored = False
        for _ in range(20):  # until the daemon accepts the entry
            done = subprocess.run(["secret-tool", "store", "--label", LABEL, *ENTRY], input=login.encode(),
                                  capture_output=True, timeout=30, check=False)
            if done.returncode == 0:
                stored = True
                break
            time.sleep(0.25)
        os.remove(LOGIN)
        if not stored:
            print("not logged in: the run's keyring refused the agy login", file=sys.stderr)
            return 1
        return run_agy()
    finally:
        daemon.terminate()
        try:
            daemon.wait(timeout=10)
        except subprocess.TimeoutExpired:
            daemon.kill()


UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
PLAN_MAX = 200_000


def with_plan(raw, home=None):
    """agy's JSON answer, with the plan it wrote added to its response when the response is empty or only points
    at the plan. In plan mode agy often writes its answer to ``implementation_plan.md`` in its own data directory
    and replies "see the plan": the caller reads only the response, so that answer would be lost."""
    try:
        answer = json.loads(raw)
    except ValueError:
        return raw
    if not isinstance(answer, dict) or not UUID.fullmatch(str(answer.get("conversation_id", ""))):
        return raw
    response = answer.get("response") if isinstance(answer.get("response"), str) else ""
    if response.strip() and "implementation_plan" not in response:
        return raw
    plan = os.path.join(home or os.path.expanduser("~"), ".gemini", "antigravity-cli", "brain",
                        answer["conversation_id"], "implementation_plan.md")  # fmt: skip
    try:
        with open(plan, encoding="utf-8", errors="replace") as handle:
            text = handle.read(PLAN_MAX)
    except OSError:
        return raw
    answer["response"] = f"{response}\n\n{text}".strip()
    return json.dumps(answer, ensure_ascii=False).encode()


def run_agy():
    prompt = sys.stdin.read()
    task = None
    if len(prompt.encode()) > ARG_LIMIT:
        # In the working directory: agy in plan mode may not read files outside it. Removed after the run, so it
        # never becomes part of a change.
        task = os.path.join(os.getcwd(), TASK_FILE)
        with open(task, "w", encoding="utf-8") as handle:
            handle.write(prompt)
        prompt = (f"Your whole task is in the file {TASK_FILE} in your working directory. Read all of it first, "
                  "then do exactly what it says. Do not change or delete that file.")  # fmt: skip
    child_env = dict(os.environ)
    orig_dirs = child_env.pop("AP2_ORIG_XDG_DATA_DIRS", "")
    orig_home = child_env.pop("AP2_ORIG_XDG_DATA_HOME", "")
    if orig_dirs:
        child_env["XDG_DATA_DIRS"] = orig_dirs
    else:
        child_env.pop("XDG_DATA_DIRS", None)
    if orig_home:
        child_env["XDG_DATA_HOME"] = orig_home
    else:
        child_env.pop("XDG_DATA_HOME", None)
    try:
        done = subprocess.run([AGY, *sys.argv[1:], "-p=" + prompt], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, env=child_env, check=False)  # fmt: skip
    finally:
        if task is not None and os.path.lexists(task):
            os.remove(task)
    sys.stdout.buffer.write(with_plan(done.stdout))
    sys.stdout.flush()
    return done.returncode


if __name__ == "__main__":
    sys.exit(inner() if os.environ.get("AP2_AGY_INNER") == "1" else outer())
