"""What service.sh checks before it makes the gate a system service (run as root, standard library only).

    python3 -I service_check.py GATE_USER APP_DIR CONFIG INTERVAL

The service runs APP_DIR's code with CONFIG as GATE_USER, and CONFIG decides what the gate runs (its rooms
start through sudo). So every file of the code, the configuration, and every folder above them must be
root's alone; the user must be a real non-root user; the paths plain. Exit 1 with the reason otherwise.
"""

from __future__ import annotations

import os
import pwd
import re
import stat
import sys


class Refused(Exception):
    pass


def check(user: str, app: str, config: str, interval: str, *, owner: int = 0, top: str = "/") -> None:
    """``owner`` is the one user allowed to own and write what the service runs, checked up to ``top``
    (root and the whole file system; tests pass their own user and folder)."""
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user):
        raise Refused("GATE_USER: a plain user name")
    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        raise Refused(f"GATE_USER: no user {user!r}") from None
    if uid == 0 or uid == owner:
        raise Refused("GATE_USER: not root, and not the owner of the code")
    if not re.fullmatch(r"[0-9]{1,5}", interval) or not 5 <= int(interval) <= 3600:
        raise Refused("INTERVAL: whole seconds from 5 to 3600")
    for name, path in (("APP_DIR", app), ("CONFIG", config)):
        if not re.fullmatch(r"/[A-Za-z0-9._/-]+", path) or os.path.realpath(path) != path:
            raise Refused(f"{name}: a plain absolute path with no symbolic link in it")
    if not os.path.isfile(os.path.join(app, "autopilot", "__main__.py")):
        raise Refused("APP_DIR: no installed gate here (app.sh install)")
    if not os.path.isfile(config):
        raise Refused("CONFIG: no such file")

    def owned(path: str) -> None:
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode) or info.st_uid != owner or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise Refused(f"{path} must be owned by root, writable by root only, and not a symbolic link")

    for start in (app, config):
        path = os.path.dirname(start)
        while path not in ("/", top):
            owned(path)
            path = os.path.dirname(path)
    owned(config)
    for folder, dirs, files in os.walk(app):
        owned(folder)
        for name in files + [d for d in dirs if os.path.islink(os.path.join(folder, d))]:
            owned(os.path.join(folder, name))


if __name__ == "__main__":
    try:
        check(*sys.argv[1:5])
    except (Refused, TypeError) as error:
        sys.exit(str(error) if isinstance(error, Refused) else "usage: service_check.py USER APP_DIR CONFIG INTERVAL")
