#!/usr/bin/python3 -I
"""Copy model logins into the custodian's seed directory (run as root, by a timer).

First-version scope (SPEC, post-review changes): the system reuses logins that
already exist on the host and never renews them. This script copies only the
allow-listed part of each login file, plus its expiry time, to the custodian.
Runs get a copy from there through the launcher; they never see the source.

Configuration: /etc/autopilot/logins.json, root-owned:

    {"custodian_user": "...", "seeds_dir": "...",
     "logins": {"NAME": {"source": "/abs/path.json", "keep": ["topLevelKey", ...],
                         "drop": [["topLevelKey", "nestedKey"], ...],
                         "blank": [["topLevelKey", "nestedKey"], ...],
                         "expiry": {"path": ["a", "b"], "unit": "ms" | "s" | "jwt" | "iso"}}}}

A login kept in the owner's keyring instead of a file names ``"keyring": {"user": "...", "attributes":
{...}}`` in place of ``source``: the one entry with those attributes is read as that user, nothing else
in the keyring. ``"renew": {"argv": [...], "below_seconds": N}`` runs the program's own command as the
owner when the access token has less than N seconds left (the owner's login renews itself the way it
does when the owner uses it), then reads the login again. Set ``below_seconds`` above the largest
room ``min_valid_seconds`` (1200s for writers) plus the sync timer interval (300s) — e.g. 1800 — so
short-lived OAuth tokens renew proactively without ever falling into a room's expiry refusal window.

``"long_token": {"path": "/home/OWNER/.config/ap2/claude-token", "valid_days": 330, "into":
"claudeAiOauth", "scopes": ["user:inference"]}`` hands out a long-lived token the owner made once
instead, while that file exists (see :func:`read_long_token`); without it, the login above is used.

``keep`` lists the top-level keys to copy; everything else in the source (for
example tokens of unrelated services) is left behind. ``drop`` removes nested
entries from what was kept, ``blank`` replaces them with an empty string (for
programs that insist on the entry being there) — use one of them for refresh
tokens: a run then holds a
login that ends with the access token, and cannot renew (and thereby replace)
the login of the account it was copied from. ``expiry`` says where the
access token's expiry is: a number in seconds or milliseconds, or a JWT whose
``exp`` claim is read. Nothing secret is ever printed.
"""

import base64
import copy
import datetime
import json
import math
import os
import pwd
import re
import stat
import subprocess
import sys
import tempfile
import time

CONFIG_PATH = "/etc/autopilot/logins.json"
SOURCE_MAX_BYTES = 1 << 20


def expiry_of(data, spec):
    value = data
    for key in spec["path"]:
        value = value[key]
    unit = spec["unit"]
    if unit == "iso":
        if not isinstance(value, str):
            raise ValueError("expiry is not a date")
        when = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if when.tzinfo is None:  # no offset: UTC, never the host's own zone
            when = when.replace(tzinfo=datetime.UTC)
        return when.timestamp()
    if unit == "jwt":
        payload = value.split(".")[1]
        value = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["exp"]
        unit = "s"
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError("expiry is not a finite number")
    return value / 1000 if unit == "ms" else float(value)


def long_lived(node, handed=None, *, renewing_access_ok=False):
    """True if a refresh token is left in ``node``.

    Some services issue one token as both access and refresh token: whoever holds the access token can
    renew it. That is only accepted when the login spec says so explicitly
    (``"allow_renewing_access_token": true``); the room can then renew, and a renewal may replace the
    owner's own login.
    """
    if handed is None:
        handed = set(_strings(node, lambda key: not _is_refresh(key))) if renewing_access_ok else set()
    if isinstance(node, dict):
        return any(
            (_is_refresh(key) and isinstance(value, str) and value != "" and value not in handed)
            or long_lived(value, handed, renewing_access_ok=renewing_access_ok)
            for key, value in node.items()
        )
    if isinstance(node, list):
        return any(long_lived(item, handed, renewing_access_ok=renewing_access_ok) for item in node)
    return False


def prepare(data, login):
    """What is handed out: the allow-listed keys with drop and blank applied, on a copy of ``data``.

    Refused when any string that is handed out is also a refresh token in the original login: a
    token that renews itself stays renewable whatever field it is copied from. The spec may accept
    that explicitly with ``allow_renewing_access_token`` (only for tokens that are also the access
    token, never a separate refresh token).
    """
    kept = copy.deepcopy({key: data[key] for key in login["keep"] if key in data})
    if not kept:
        raise ValueError("none of the allow-listed keys is present")
    for action in ("drop", "blank"):
        for path in login.get(action, []):
            node = kept
            for key in path[:-1]:
                node = node.get(key) if isinstance(node, dict) else None
            if isinstance(node, dict) and path[-1] in node:
                if action == "drop":
                    del node[path[-1]]
                else:
                    node[path[-1]] = ""
    opted_in = login.get("allow_renewing_access_token") is True
    if long_lived(kept, renewing_access_ok=opted_in):
        raise ValueError("a refresh token would be handed out; list it under drop or blank")
    refresh_values = {v for v in _strings(data, _is_refresh) if v}
    if not opted_in and refresh_values & set(_strings(kept, lambda key: True)):
        raise ValueError("a handed-out value is also a refresh token, so it can renew itself")
    return kept


def _is_refresh(key):
    return "refresh" in key.lower() and "token" in key.lower()


def _strings(node, keep):
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(value, str) and keep(key):
                yield value
            else:
                yield from _strings(value, keep)
    elif isinstance(node, list):
        for item in node:
            yield from _strings(item, keep)


def read_source(path):
    """The login file as its owner left it: a plain file, never a link to something else."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, encoding="utf-8") as handle:
        st = os.fstat(handle.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > SOURCE_MAX_BYTES:
            raise ValueError("source is not a plain file of sensible size")
        return json.load(handle)


def _as_owner(name):
    """Run a child as ``name`` with the owner's own session bus (where the keyring lives)."""
    owner = pwd.getpwnam(name)
    env = {"HOME": owner.pw_dir, "USER": owner.pw_name, "LOGNAME": owner.pw_name, "PATH": "/usr/bin:/bin",
           "XDG_RUNTIME_DIR": f"/run/user/{owner.pw_uid}",
           "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{owner.pw_uid}/bus"}

    def drop():
        os.setgroups([])
        os.setgid(owner.pw_gid)
        os.setuid(owner.pw_uid)

    return owner, env, drop


def read_keyring(spec):
    """The one keyring entry with ``spec["attributes"]``, read as its owner; nothing else is looked at."""
    owner, env, drop = _as_owner(spec["user"])
    argv = ["/usr/bin/secret-tool", "lookup"]
    for key, value in sorted(spec["attributes"].items()):
        argv += [str(key), str(value)]
    done = subprocess.run(argv, env=env, cwd=owner.pw_dir, preexec_fn=drop, stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=30, check=False)
    if done.returncode != 0 or not done.stdout or len(done.stdout) > SOURCE_MAX_BYTES:
        raise ValueError("no such keyring entry")
    return json.loads(done.stdout)


LONG_TOKEN = re.compile(r"[A-Za-z0-9_-]{20,512}")


def read_long_token(spec):
    """A long-lived token the owner made once (for Claude: ``claude setup-token``), as a login; None if absent.

    The file holds the token alone, belongs to its owner and nobody else may read it. Such a token cannot be
    renewed, so it is handed out as it is; it is taken to be valid for ``valid_days`` from when the file was
    written (the issuer does not say, so the owner's number counts, set a little short of the real one).
    """
    try:
        fd = os.open(spec["path"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, encoding="utf-8") as handle:
        st = os.fstat(handle.fileno())
        parent = os.stat(os.path.dirname(spec["path"]))
        if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or st.st_size > 4096 or st.st_uid != parent.st_uid \
                or parent.st_mode & 0o022:
            raise ValueError("the token file must be a plain file only its owner can read, in their own directory")
        token = handle.read().strip()
    if not LONG_TOKEN.fullmatch(token):
        raise ValueError("the token file does not hold a single token")
    expires_ms = int((st.st_mtime + float(spec["valid_days"]) * 86400) * 1000)
    return {spec["into"]: {"accessToken": token, "expiresAt": expires_ms, "scopes": list(spec.get("scopes", []))}}


def read_login(login):
    """The login to hand out: a long-lived token when the owner made one, else the program's own login."""
    if "long_token" in login:
        data = read_long_token(login["long_token"])
        if data is not None:
            return data
    return read_keyring(login["keyring"]) if "keyring" in login else read_source(login["source"])


def renew(login, data):
    """Let the owner's own program renew a login that is about to run out; the renewed login, or ``data``."""
    rule = login.get("renew")
    if not rule or expiry_of(data, login["expiry"]) - time.time() >= rule["below_seconds"]:
        return data
    owner, env, drop = _as_owner(rule["user"])
    subprocess.run(rule["argv"], env=env, cwd=owner.pw_dir, preexec_fn=drop, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120, check=False)
    return read_login(login)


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
            stale = os.path.join(directory, name[: -len(".json")] + ".meta.json")  # layout of earlier versions
            if os.path.lexists(stale):
                os.unlink(stale)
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
            data = renew(login, read_login(login))
            kept = prepare(data, login)
            expires_at = expiry_of(data, login["expiry"])
            # One file, replaced atomically: the login and its expiry always belong together.
            write_as(user, cfg["seeds_dir"], f"{name}.json", json.dumps({"expires_at": expires_at, "login": kept}))
            print(f"{name}: synced, access token expires at {int(expires_at)}")
        except Exception as error:  # noqa: BLE001 - one broken login must not stop the others
            failed += 1
            print(f"{name}: not synced ({type(error).__name__})", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
