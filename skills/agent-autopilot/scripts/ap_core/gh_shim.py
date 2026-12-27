#!/usr/bin/python3 -I
"""`gh` inside the delegated thin guard (see ap_core/delegated_guard.py).

There is no GitHub credential inside the guard. This stand-in ships the command line, the current branch and the contents of any file
arguments (`--body-file`, `-F key=@file`, `--input`) to the host broker named by $AP_GH_BROKER, which decides, runs the real `gh` with
the token and returns its output. `--jq`/`-q` never reach the host (a jq program evaluated next to the token could read the
environment): they are stripped here and the output is filtered with the local `jq -r -c`. Exit code 4 means the broker refused the
command; 5 means the broker could not be reached.
Standard library only: it runs under whatever python3 the guard sees.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

MAX_FILE = 8 * 1024 * 1024


def _command(argv: list[str]) -> str:
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-R", "--repo"):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a
    return ""


def _branch() -> str:
    try:
        r = subprocess.run(["git", "symbolic-ref", "--short", "-q", "HEAD"], capture_output=True, timeout=10, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return r.stdout.decode(errors="replace").strip() if r.returncode == 0 else ""


def main() -> int:
    argv = sys.argv[1:]
    url = os.environ.get("AP_GH_BROKER", "")
    if not url:
        print("gh (autopilot guard): no broker configured; GitHub is only reachable through the autopilot broker", file=sys.stderr)
        return 5
    cmd = _command(argv)
    files: dict[str, str] = {}

    def ship(path: str) -> str:
        key = f"@@APF{len(files)}@@"
        if path == "-":
            data = sys.stdin.buffer.read(MAX_FILE + 1)
        else:
            with open(path, "rb") as fh:
                data = fh.read(MAX_FILE + 1)
        if len(data) > MAX_FILE:
            raise SystemExit(f"gh (autopilot guard): {path} is larger than {MAX_FILE} bytes")
        files[key] = base64.b64encode(data).decode()
        return key

    out: list[str] = []
    jq_expr: str | None = None
    i = 0
    while i < len(argv):
        a = argv[i]
        name, eq, val = a.partition("=") if a.startswith("--") else (a, "", "")
        nxt = argv[i + 1] if i + 1 < len(argv) else None
        if name in ("--jq", "-q") and (eq or nxt is not None):
            jq_expr = val if eq else (nxt or "")
            i += 1 if eq else 2
            continue
        if cmd in ("pr", "issue") and name in ("-F", "--body-file") and (eq or nxt is not None):
            if eq:
                out.append(f"{name}={ship(val)}")
                i += 1
            else:
                out += [a, ship(nxt or "")]
                i += 2
            continue
        if cmd == "api" and name == "--input" and (eq or nxt is not None):
            if eq:
                out.append(f"{name}={ship(val)}")
                i += 1
            else:
                out += [a, ship(nxt or "")]
                i += 2
            continue
        if cmd in ("api", "workflow") and name in ("-F", "--field") and (eq or nxt is not None):
            v = val if eq else (nxt or "")
            k, sep, fv = v.partition("=")
            if sep and fv.startswith("@"):
                v = f"{k}=@{ship(fv[1:])}"
            if eq:
                out.append(f"{name}={v}")
                i += 1
            else:
                out += [a, v]
                i += 2
            continue
        out.append(a)
        i += 1
    payload: dict[str, object] = {"argv": out, "cwd_branch": _branch(), "files": files}
    if cmd == "workflow" and "--json" in out and not sys.stdin.isatty():
        payload["stdin"] = base64.b64encode(sys.stdin.buffer.read(MAX_FILE)).decode()
    req = urllib.request.Request(url.rstrip("/") + "/gh", data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    try:
        # No timeout: the broker bounds every command itself (up to an hour for --watch) and answers only when gh is done. If the
        # broker dies, the loopback connection closes.
        with urllib.request.urlopen(req) as resp:
            res = json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        print(f"gh (autopilot guard): broker refused the request ({exc.code}): {exc.read().decode(errors='replace').strip()}",
              file=sys.stderr)
        return 4
    except (OSError, ValueError) as exc:
        print(f"gh (autopilot guard): broker unreachable: {exc}", file=sys.stderr)
        return 5
    stdout = base64.b64decode(res.get("stdout") or "")
    rc = int(res.get("rc", 1))
    sys.stderr.buffer.write(base64.b64decode(res.get("stderr") or ""))
    sys.stderr.flush()
    if jq_expr is not None and rc == 0:
        try:
            jq = subprocess.run(["jq", "-r", "-c", jq_expr], input=stdout, capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"gh (autopilot guard): --jq needs jq inside the guard: {exc}", file=sys.stderr)
            return 1
        sys.stderr.buffer.write(jq.stderr)
        stdout, rc = jq.stdout, (rc if jq.returncode == 0 else 1)
    sys.stdout.buffer.write(stdout)
    sys.stdout.flush()
    return rc


if __name__ == "__main__":
    sys.exit(main())
