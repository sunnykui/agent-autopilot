#!/usr/bin/python3 -I
"""Copy model logins into the custodian's seed directory (run as root, by a timer).

First-version scope (SPEC, post-review changes): the system reuses logins that
already exist on the host and never renews them. This script copies only the
allow-listed part of each login file, plus its expiry time, to the custodian.
Runs get a copy from there through the launcher; they never see the source.

Configuration: /etc/autopilot/logins.json, root-owned:

    {"custodian_user": "...", "seeds_dir": "...",
     "logins": {"NAME": {"source": "/abs/path.json", "keep": ["topLevelKey", ...],
                         "expiry": {"path": ["a", "b"], "unit": "ms" | "s" | "jwt"}}}}

``keep`` lists the top-level keys to copy; everything else in the source (for
example tokens of unrelated services) is left behind. ``expiry`` says where the
access token's expiry is: a number in seconds or milliseconds, or a JWT whose
``exp`` claim is read. Nothing secret is ever printed.
"""

import base64
import json
import os
import pwd
import stat
import sys
import tempfile

CONFIG_PATH = "/etc/autopilot/logins.json"


def expiry_of(data, spec):
    value = data
    for key in spec["path"]:
        value = value[key]
    unit = spec["unit"]
    if unit == "jwt":
        payload = value.split(".")[1]
        value = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["exp"]
        unit = "s"
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("expiry is not a number")
    return value / 1000 if unit == "ms" else float(value)


def write_as(user, directory, name, text):
    """Write atomically with the custodian's identity, so nothing root-owned lands in its directory."""
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([])
            os.setgid(user.pw_gid)
            os.setuid(user.pw_uid)
            os.umask(0o077)
            os.makedirs(directory, mode=0o700, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".new.", dir=directory)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
            os.replace(tmp, os.path.join(directory, name))
            os._exit(0)
        except BaseException:
            os._exit(1)
    if os.waitpid(pid, 0)[1] != 0:
        raise RuntimeError(f"could not write {name}")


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
    user = pwd.getpwnam(cfg["custodian_user"])
    failed = 0
    for name, login in sorted(cfg["logins"].items()):
        try:
            with open(login["source"], encoding="utf-8") as handle:
                data = json.load(handle)
            kept = {key: data[key] for key in login["keep"] if key in data}
            if not kept:
                raise ValueError("none of the allow-listed keys is present")
            expires_at = expiry_of(data, login["expiry"])
            write_as(user, cfg["seeds_dir"], f"{name}.json", json.dumps(kept))
            write_as(user, cfg["seeds_dir"], f"{name}.meta.json", json.dumps({"expires_at": expires_at}))
            print(f"{name}: synced, access token expires at {int(expires_at)}")
        except Exception as error:  # noqa: BLE001 - one broken login must not stop the others
            failed += 1
            print(f"{name}: not synced ({type(error).__name__})", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
