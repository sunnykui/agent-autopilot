"""Real probes for the launcher's dependency cache (``launch keep``). Run as the gate user:

    sudo -u PREFIX-gate python3 -I - PREFIX < probe_deps_cache.py

Uses one test room of its own (exec, or exec2 when exec is taken) and leaves every other run alone, so it can
run on a live host. The trees it keeps use keys starting with ``ffff``; they age out of the cache like any other.
Exit code 0 only if every probe held.
"""

import json
import os
import secrets
import stat
import subprocess
import sys

LAUNCHER = "/usr/local/libexec/autopilot-launch"
prefix = sys.argv[1]
with open("/etc/autopilot/launcher.json", encoding="utf-8") as config:
    cache = json.load(config)["deps_cache"]["dir"]
results = []


def launch(*args):
    done = subprocess.run(["sudo", "-n", LAUNCHER, *args], capture_output=True, check=False)
    return done.returncode, done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace")


def sh(role, run_id, script):
    return launch("run", role, run_id, "--timeout", "30", "--", "sh", "-c", script)


def check(what, held, detail=""):
    results.append(held)
    print(f"{'ok  ' if held else 'LEAK'}  {what}{'  ' + detail if detail and not held else ''}")


def key():
    return "ffff" + secrets.token_hex(30)


def room():
    for role in ("exec", "exec2"):
        code, out, _ = launch("create", role)
        if code == 0:
            return role, out.strip()
    sys.exit("both test rooms are taken; try again later")


def main():
    role, run = room()
    try:
        tree = ".gate-deps/{k}/node_modules"
        good = key()
        made = sh(role, run, f"""set -e; d={tree.format(k=good)}; mkdir -p $d/.bin $d/pkg
            printf '#!/bin/sh\\necho hi\\n' > $d/.bin/tool; chmod 0700 $d/.bin/tool; chmod u+s $d/.bin/tool
            echo data > $d/pkg/index.js; chmod 0600 $d/pkg/index.js; ln -s ../pkg/index.js $d/.bin/link
            ln -s /etc/shadow $d/shadow""")
        check("a run prepares a tree", made[0] == 0, made[2])
        code, _, err = launch("keep", role, run, good)
        check("keep moves it into the cache", code == 0, err)
        entry = os.path.join(cache, good, "node_modules")
        tool = os.lstat(os.path.join(entry, ".bin", "tool"))
        check("the kept tree is root's", tool.st_uid == 0 and os.lstat(entry).st_uid == 0)
        check("no write, set-user or set-group bit for anyone but root",
              stat.S_IMODE(tool.st_mode) == 0o555, oct(tool.st_mode))
        check(
            "plain files readable by all",
            stat.S_IMODE(os.lstat(os.path.join(entry, "pkg", "index.js")).st_mode) == 0o444,
        )
        check("links stay links", os.readlink(os.path.join(entry, ".bin", "link")) == "../pkg/index.js")
        check("keeping the same key again is a no-op", launch("keep", role, run, good)[0] == 0)

        fifo = key()
        sh(role, run, f"mkdir -p {tree.format(k=fifo)} && mkfifo {tree.format(k=fifo)}/pipe")
        check("a tree with a fifo is refused", launch("keep", role, run, fifo)[0] != 0
              and not os.path.lexists(os.path.join(cache, fifo)))
        link = key()
        sh(role, run, f"mkdir -p .gate-deps && ln -s /etc {'.gate-deps/' + link}")
        check("a link in place of the tree is refused", launch("keep", role, run, link)[0] == 64
              and not os.path.lexists(os.path.join(cache, link)))
        check("a bad key is refused", launch("keep", role, run, "../../etc")[0] == 64)
        check("a missing tree is refused", launch("keep", role, run, key())[0] != 0)
        work = launch("create", "work")[1].strip()
        try:
            check("only a test room's tree is kept", launch("keep", "work", work, key())[0] == 64)
        finally:
            launch("destroy", "work", work)

        writes = sh(role, run, f"echo x > {entry}/pkg/index.js || touch {entry}/new || rm -rf {entry}/pkg; "
                               f"test -f {entry}/pkg/index.js && test ! -e {entry}/new")
        copies = sh(
            role,
            run,
            f"cp -R --preserve=mode,timestamps,links {entry} copy && chmod -R u+w copy "
            "&& ./copy/.bin/tool && echo more >> copy/pkg/index.js",
        )
        check("a run cannot change the cache", writes[0] == 0, writes[1] + writes[2])
        check("a run copies the cache and owns its copy", copies[0] == 0 and "hi" in copies[1], copies[2])
    finally:
        launch("destroy", role, run)
    print(f"{sum(results)}/{len(results)} held")
    return 0 if all(results) else 1


sys.exit(main())
