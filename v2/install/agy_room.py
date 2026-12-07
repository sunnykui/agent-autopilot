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
import secrets
import subprocess
import sys
import time

AGY = "/opt/ap2/bin/agy"
LOGIN = os.path.expanduser("~/.ap2/agy-login.json")
ENTRY = ["service", "gemini", "username", "antigravity"]  # where agy looks for its login
LABEL = "Password for 'antigravity' on 'gemini'"
ARG_LIMIT = 100_000  # one argument may hold at most 128 KiB on Linux


def outer():
    runtime = os.path.expanduser("~/.ap2/run")
    os.makedirs(runtime, mode=0o700, exist_ok=True)
    env = dict(os.environ, AP2_AGY_INNER="1", XDG_RUNTIME_DIR=runtime)
    script = os.path.abspath(__file__)
    os.execvpe("dbus-run-session", ["dbus-run-session", "--", sys.executable, "-I", script, *sys.argv[1:]], env)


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
        daemon.stdin.write(secrets.token_hex(16).encode())
        daemon.stdin.close()
        stored = False
        for _ in range(20):  # until the daemon is on the bus
            done = subprocess.run(["secret-tool", "store", "--label", LABEL, *ENTRY], input=login.encode(),
                                  capture_output=True, timeout=30, check=False)
            if done.returncode == 0:
                stored = True
                break
            time.sleep(0.5)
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


def run_agy():
    prompt = sys.stdin.read()
    if len(prompt.encode()) > ARG_LIMIT:
        task = os.path.expanduser("~/.ap2/task.md")
        with open(task, "w", encoding="utf-8") as handle:
            handle.write(prompt)
        prompt = f"Your whole task is in the file {task}. Read all of it first, then do exactly what it says."
    return subprocess.run([AGY, *sys.argv[1:], "-p=" + prompt], stdin=subprocess.DEVNULL, check=False).returncode


if __name__ == "__main__":
    sys.exit(inner() if os.environ.get("AP2_AGY_INNER") == "1" else outer())
