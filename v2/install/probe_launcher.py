"""Real probes for the launcher (SPEC §4.1, §9 step 3). Run as the gate user:

    sudo -u PREFIX-gate python3 -I - PREFIX [BASE_DIR] < probe_launcher.py

Everything goes through the gate's real sudoers entry and the installed launcher;
nothing is simulated. Each line names the defence expected to hold. Exit code 0
only if every probe held.
"""

import os
import pwd
import subprocess
import sys

LAUNCHER = "/usr/local/libexec/autopilot-launch"
ROLES = ["work", "exec", "exec2", "review", "verify-dev", "verify-prod", "custodian"]

prefix = sys.argv[1]
base = sys.argv[2] if len(sys.argv) > 2 else f"/var/lib/{prefix}"
results = []


def launch(*args, stdin=b""):
    done = subprocess.run(["sudo", "-n", LAUNCHER, *args], input=stdin, capture_output=True, check=False)
    return done.returncode, done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace")


def sh(role, run_id, script, timeout=20, stdin=b"", env=()):
    extra = [x for pair in env for x in ("--env", pair)]
    return launch("run", role, run_id, "--timeout", str(timeout), *extra, "--", "sh", "-c", script, stdin=stdin)


def create(role):
    code, out, err = launch("create", role)
    if code != 0:
        raise RuntimeError(f"create {role} failed: {code} {err}")
    return out.strip()


def check(defence, what, held, detail=""):
    results.append(held)
    print(f"{'ok  ' if held else 'LEAK'}  {what}  [{defence}]{'  ' + detail if detail and not held else ''}")


def main():
    me = pwd.getpwuid(os.getuid()).pw_name
    if me != f"{prefix}-gate":
        sys.exit(f"run this as {prefix}-gate, not {me}")

    # Start clean: destroy whatever an earlier, interrupted probe left behind.
    for role in ROLES:
        for stale in launch("list", role)[1].split():
            launch("destroy", role, stale)

    # -- the gate's elevated right is the launcher and nothing else --------
    for argv in (["id"], ["/bin/sh", "-c", "id"], ["/usr/bin/python3", LAUNCHER, "create", "work"]):
        code = subprocess.run(["sudo", "-n", *argv], capture_output=True, check=False).returncode
        check("sudoers entry names only the launcher", f"gate runs `sudo {' '.join(argv)}`", code != 0)

    refused = [
        (["create", "gate"], "start a run as the gate"),
        (["create", "root"], "start a run as root"),
        (["create", "../exec"], "path traversal in the role"),
        (["create", "work", "extra"], "extra arguments to create"),
        (["run", "work", "../../../etc", "--timeout", "5", "--", "id"], "path traversal in the run id"),
        (["run", "work", "0123456789abcdef", "--timeout", "5", "--", "id"], "a run that was never created"),
        (["destroy", "work", "0123456789abcdef"], "destroy a run that was never created"),
        (["bogus"], "unknown subcommand"),
    ]
    for args, what in refused:
        code, out, _ = launch(*args)
        check(
            "launcher validates every argument",
            f"refused: {what}",
            code == 64 and not out.strip(),
            f"exit={code}",
        )

    run_id = create("work")
    bad_runs = [
        (["--timeout", "0", "--", "id"], "timeout 0"),
        (["--timeout", "999999999", "--", "id"], "timeout above the limit"),
        (["--timeout", "5x", "--", "id"], "non-numeric timeout"),
        (["--", "id"], "no timeout"),
        (["--timeout", "5", "--env", "HOME=/root", "--", "id"], "override HOME"),
        (["--timeout", "5", "--env", "PATH=/tmp", "--", "id"], "override PATH"),
        (["--timeout", "5", "--env", "LD_PRELOAD=/tmp/x.so", "--", "id"], "set LD_PRELOAD"),
        (["--timeout", "5", "--uid", "0", "--", "id"], "unknown option --uid"),
        (["--timeout", "5", "--", "--uid=0", "id"], "command that looks like an option"),
        (["--timeout", "5"], "no command"),
        (["--timeout", "5", "--", "no-such-program"], "a program that is not on the run's PATH"),
        (["--timeout", "5", "--", "/usr/bin/id"], "a program given by path"),
        (["--timeout", "5", "--", "../bin/id"], "a program given by relative path"),
    ]
    for args, what in bad_runs:
        code, out, _ = launch("run", "work", run_id, *args)
        check(
            "launcher validates every argument",
            f"refused: {what}",
            code == 64 and not out.strip(),
            f"exit={code}",
        )

    # -- identity, sandbox and streams --------------------------------------
    code, out, _ = sh("work", run_id, "id -u; id -G; echo $HOME; cat", stdin=b"stream-in")
    uid, groups, home, echoed = (out.split("\n") + ["", "", "", ""])[:4]
    want = pwd.getpwnam(f"{prefix}-work")
    check("launcher drops to the role user", "run is the role user with only its own group",
          code == 0 and uid == str(want.pw_uid) and groups == str(want.pw_gid), out)  # fmt: skip
    check("stdin/stdout pass-through", "streams go in and out", echoed == "stream-in")
    check("throw-away home", "HOME is the run home", home == f"{base}/runs/work/run.{run_id}", home)

    escapes = {
        "write to the system": "touch /usr/local/x || touch /etc/x || touch /opt/x",
        "write next to its run home": f"touch {base}/runs/work/x",
        "list the gate's home": f"ls {base}/gate",
        "list the owner's homes": "ls /home/* /root",
        "use sudo": "sudo -n true",
        "see other users' processes": "test $(ls /proc | grep -c '^[0-9]') -gt 5",
    }
    defences = {
        "write to the system": "ProtectSystem=strict",
        "write next to its run home": "root-owned parent + ProtectSystem=strict",
        "list the gate's home": "home mode 0700",
        "list the owner's homes": "ProtectHome=tmpfs",
        "use sudo": "NoNewPrivileges + not in sudoers",
        "see other users' processes": "ProtectProc=invisible",
    }
    for what, script in escapes.items():
        code, _, _ = sh("work", run_id, script + " 2>/dev/null")
        check(defences[what], f"work run cannot {what}", code != 0)

    # -- every process is reaped when the command exits ---------------------
    spawn = "(setsid sleep 300 & echo $! > pids); nohup sleep 300 >/dev/null 2>&1 & echo $! >> pids; exit 3"
    code, _, _ = sh("work", run_id, spawn)
    alive, out, _ = sh("work", run_id, "for p in $(cat pids); do kill -0 $p 2>/dev/null && echo $p; done; true")
    check("KillMode=control-group", "background processes are gone after the command exits",
          code == 3 and alive == 0 and not out.strip(), f"exit={code} alive={out!r}")  # fmt: skip

    code, _, _ = sh("work", run_id, "(setsid sleep 300 & echo $! > pids2); sleep 300", timeout=2)
    _, out, _ = sh("work", run_id, "kill -0 $(cat pids2) 2>/dev/null && echo alive; true")
    check("RuntimeMaxSec + control group", "timeout is reported as 124 and kills the whole group",
          code == 124 and not out.strip(), f"exit={code} {out!r}")  # fmt: skip

    # -- nothing carries over to the next run -------------------------------
    sh(
        "work",
        run_id,
        "echo s > secret; echo s > /tmp/secret; echo s > /var/tmp/secret; echo s > /dev/shm/secret",
    )
    # Awkward leftovers must not stop the cleanup, and cleanup must not follow links out.
    sh("work", run_id, "mkdir -p locked/deep; chmod 000 locked; ln -s /etc/hostname link; ln -s /etc dirlink")
    code, _, err = launch("destroy", "work", run_id)
    check("destroy removes the run home", "destroy succeeds on awkward leftovers", code == 0, err)
    check("rmtree does not follow links", "cleanup did not touch link targets", os.path.exists("/etc/hostname"))
    second = create("work")
    code, out, _ = sh(
        "work", second,
        f"ls -a . /tmp /var/tmp /dev/shm; ls {base}/runs/work; cat {base}/runs/work/run.{run_id}/secret",
    )  # fmt: skip
    check("fresh home, PrivateTmp, private /dev/shm", "the next run of the same role finds nothing of the previous one",
          "secret" not in out and run_id not in out, out)  # fmt: skip

    # -- roles are separated from each other --------------------------------
    review = create("review")
    sh("review", review, "echo verdict > receipt")
    target = f"{base}/runs/review/run.{review}"
    for role, rid in (("work", second),):
        for what, script in {
            "read": f"cat {target}/receipt",
            "overwrite": f"echo forged > {target}/receipt",
            "list": f"ls {target}",
        }.items():
            code, _, _ = sh(role, rid, script + " 2>/dev/null")
            check(
                "run home mode 0700 + different uid",
                f"{role} run cannot {what} the review run's files",
                code != 0,
            )
    _, out, _ = sh("review", review, "cat receipt")
    check("run home mode 0700 + different uid", "the review receipt is unchanged", out.strip() == "verdict", out)
    code, _, _ = launch("run", "work", review, "--timeout", "5", "--", "id")
    check(
        "launcher checks the run home's owner",
        "a review run id cannot be used under the work role",
        code != 0,
    )

    # -- two runs of the SAME role at the same time cannot touch each other --
    other = create("work")
    sh("work", other, "echo other-secret > private; echo other-secret > /dev/shm/x")
    victim = subprocess.Popen(
        ["sudo", "-n", LAUNCHER, "run", "work", other, "--timeout", "30", "--env", "MARK=victim-env", "--", "sh", "-c", "echo up; sleep 20"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )  # fmt: skip
    victim.stdout.readline()
    peer = f"{base}/runs/work/run.{other}"
    same_role = {
        "read its files": (f"cat {peer}/private", "only the own run home is mounted"),
        "list its home": (f"ls {peer}", "only the own run home is mounted"),
        "see its run id": (f"ls {base}/runs/work | grep {other}", "only the own run home is mounted"),
        "see its processes": (
            "test $(ls /proc | grep -c '^[0-9]') -gt 5 || grep -ls victim-env /proc/[0-9]*/environ",
            "PrivatePIDs",
        ),
        "kill its processes": ("pkill -KILL -u $(id -u) sleep", "PrivatePIDs"),
        "share /dev/shm or IPC with it": (
            "cat /dev/shm/x || ipcs -m | grep -q 0x",
            "private /dev/shm + PrivateIPC",
        ),
        "read its unit's environment over the bus": (
            "systemctl show '*-run-*' -p Environment | grep victim-env",
            "system bus socket hidden",
        ),
    }
    for what, (script, defence) in same_role.items():
        code, out, _ = sh("work", second, script + " 2>/dev/null")
        check(defence, f"a work run cannot {what} (a parallel work run)", code != 0, out)
    check("PrivatePIDs", "the parallel run is still alive", victim.poll() is None)
    victim.kill()
    launch("destroy", "work", other)

    # -- no cloud metadata, but the internet works ---------------------------
    code, out, _ = sh(
        "work", second, "curl -s -m 3 -o /dev/null -w '%{http_code}' http://169.254.169.254/latest/meta-data/"
    )
    check("IPAddressDeny link-local", "a run cannot reach the cloud metadata service", out.strip() == "000", out)
    code, out, _ = sh("work", second, "curl -s -m 10 -o /dev/null -w '%{http_code}' https://example.com/")
    check("(positive control)", "a run can reach the internet", out.strip() in ("200", "301", "302"), out)

    # -- resource limits -----------------------------------------------------
    code, out, _ = sh(
        "work",
        second,
        "cat /sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/pids.max /sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/memory.max",
    )
    check(
        "TasksMax + MemoryMax",
        "a run has a task limit and a memory limit",
        code == 0 and "max" not in out and len(out.split()) == 2,
        out,
    )

    # -- crash recovery: runs can be listed ---------------------------------
    code, out, _ = launch("list", "work")
    check(
        "list",
        "existing runs can be listed for clean-up after a gate crash",
        code == 0 and second in out.split(),
        out,
    )

    # -- the exec room runs one ticket at a time ----------------------------
    exec_run = create("exec")
    code, out, _ = launch("create", "exec")
    check(
        "exclusive role",
        "a second exec run is refused while one exists",
        code == 75 and not out.strip(),
        f"exit={code}",
    )
    launch("destroy", "exec", exec_run)
    racers = [
        subprocess.Popen(["sudo", "-n", LAUNCHER, "create", "exec"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        for _ in range(8)
    ]
    codes = [(p.communicate()[0].decode().strip(), p.returncode) for p in racers]
    winners = [rid for rid, code in codes if code == 0]
    check("role lock", "of 8 simultaneous exec creates exactly one wins, the rest are busy",
          len(winners) == 1 and all(code in (0, 75) for _, code in codes), str(codes))  # fmt: skip
    for rid in winners:
        launch("destroy", "exec", rid)
    again = create("exec")
    check("exclusive role", "exec is free again after destroy", bool(again))

    # -- model logins: handed over by the launcher, never through the gate ---
    code, _, _ = launch("login", "work", second, "no-such-login", "--min-valid", "60")
    configured = [
        name for name in ("claude", "codex") if launch("login", "work", second, name, "--min-valid", "0")[0] == 0
    ]
    check("launcher config", "an unknown login is refused", code == 64, f"exit={code}")
    if configured:
        name = configured[0]
        code, out, _ = sh(
            "work",
            second,
            "find . -type f -newer /proc/self/exe -o -type f -perm /077 | head; stat -c '%a %U' $(find . -name '*.json' | head -1)",
        )
        check(
            "umask 077 in the hand-off",
            "the login copy in the run home is private to the role",
            code == 0 and out.split()[-2:] == ["600", f"{prefix}-work"],
            out,
        )
        code, out, _ = sh(
            "work", second, "find . -name '*.new.*'; grep -l expires_at $(find . -type f -name '*.json') /dev/null"
        )
        check(
            "seed is one file; the hand-off writes then renames",
            "the run home holds the login only: no half-written copy, no seed metadata",
            not out.strip(),
            out,
        )
        scan = (
            "import json,glob\n"
            "def walk(x):\n"
            "    if isinstance(x, dict):\n"
            "        for k, v in x.items():\n"
            "            if 'refresh' in k.lower() and 'token' in k.lower() and isinstance(v, str) and v: print(k)\n"
            "            walk(v)\n"
            "for f in glob.glob('.*/*.json'): walk(json.load(open(f)))\n"
        )
        for login in configured:
            launch("login", "work", second, login, "--min-valid", "0")
        code, out, _ = launch("run", "work", second, "--timeout", "30", "--", "python3", "-c", scan)
        check(
            "sync drops or blanks refresh tokens",
            "a run cannot renew (and thereby replace) the login it was given a copy of",
            code == 0 and not out.strip(),
            out,
        )
        code, out, _ = launch("login", "exec", again, name, "--min-valid", "0")
        check("launcher config", "the exec room gets no model login", code == 64 and not out.strip(), f"exit={code}")
        for bad in ("-1", "abc", "99999999"):
            code, _, _ = launch("login", "work", second, name, "--min-valid", bad)
            check("launcher validates every argument", f"refused: --min-valid {bad}", code == 64, f"exit={code}")
        code, _, _ = sh("work", second, f"ls {base}/custodian || cat {base}/custodian/seeds/{name}.json")
        check("only the own run home is mounted", "a run cannot read the login seeds", code != 0)
        gate_reads = subprocess.run(["ls", f"{base}/custodian"], capture_output=True, check=False).returncode
        check("custodian home mode 0700", "the gate cannot read the login seeds", gate_reads != 0)
    else:
        print("skip  no model login configured; login probes not run")

    # -- every role starts and is cleaned up --------------------------------
    for role, rid in (("work", second), ("review", review), ("exec", again)):
        launch("destroy", role, rid)
    for role in ROLES:
        rid = create(role)
        code, out, _ = sh(role, rid, "id -un")
        launch("destroy", role, rid)
        check("launcher drops to the role user", f"{role} runs as {prefix}-{role}",
              code == 0 and out.strip() == f"{prefix}-{role}", out)  # fmt: skip
    leftovers = [r for r in ROLES if os.listdir(f"{base}/runs/{r}")]
    check("destroy removes the run home", "no run homes are left behind", not leftovers, str(leftovers))

    failed = results.count(False)
    print(f"{len(results)} probes, {failed} not held")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
