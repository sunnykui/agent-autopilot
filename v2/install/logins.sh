#!/usr/bin/env bash
# Set up the model-login hand-off (SPEC §4.1, first-version scope: existing logins, no renewal).
#
#   sudo ./logins.sh install PREFIX BASE_DIR SPEC.json
#   sudo ./logins.sh remove
#
# Run identities.sh and launcher.sh first. SPEC.json (see logins.example.json) names, per login:
# the source file, which top-level keys to copy, where the expiry is, where the copy goes inside
# a run home, and which roles may get it.
#
# What "install" does:
#   /etc/autopilot/logins.json                 what the sync copies (root-owned)
#   /etc/autopilot/launcher.json               gains "logins", "custodian", "seeds_dir"
#   /usr/local/libexec/autopilot-sync-logins   the sync (root; writes as the custodian)
#   autopilot-sync-logins.timer                runs the sync every 5 minutes
set -euo pipefail

CONFIG_DIR=/etc/autopilot
SYNC=/usr/local/libexec/autopilot-sync-logins
UNIT=autopilot-sync-logins
action="${1:-}"
here="$(cd "$(dirname "$0")" && pwd)"

if [[ "$(id -u)" -ne 0 ]]; then
    echo "must run as root (use sudo)" >&2
    exit 2
fi

install_all() {
    prefix="${2:?PREFIX}"
    base="${3:?BASE_DIR}"
    spec="${4:?SPEC.json}"
    [[ -f "$CONFIG_DIR/launcher.json" ]] || { echo "install the launcher first" >&2; exit 2; }
    id "$prefix-custodian" >/dev/null
    tmp="$(mktemp -d)"
    python3 -I - "$prefix" "$base" "$spec" "$CONFIG_DIR/launcher.json" "$tmp" <<'PY'
import json, os, re, sys
prefix, base, spec_path, launcher_path, out = sys.argv[1:]
spec = json.load(open(spec_path))["logins"]
launcher = json.load(open(launcher_path))
if launcher["prefix"] != prefix or launcher["runs_dir"] != f"{base}/runs":
    sys.exit("PREFIX / BASE_DIR do not match the installed launcher")
seeds = f"{base}/custodian/seeds"
sync, handoff = {}, {}
for name, login in spec.items():
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,31}", name):
        sys.exit(f"bad login name: {name!r}")
    dest = login["dest"]
    if os.path.isabs(dest) or os.path.normpath(dest) != dest or dest.startswith(".."):
        sys.exit(f"{name}: dest must be a relative path inside the run home")
    keyring = login.get("keyring")
    if keyring is not None:
        if "source" in login or not isinstance(keyring, dict) or set(keyring) != {"user", "attributes"} \
                or not isinstance(keyring["user"], str) or not isinstance(keyring["attributes"], dict) \
                or not keyring["attributes"] or not all(isinstance(v, str) for v in keyring["attributes"].values()):
            sys.exit(f"{name}: keyring is {{user, attributes}} and replaces source")
    elif not os.path.isabs(login.get("source", "")):
        sys.exit(f"{name}: bad source")
    if not login["keep"] or login["expiry"]["unit"] not in ("s", "ms", "jwt", "iso"):
        sys.exit(f"{name}: bad keep or expiry")
    if not set(login["roles"]) <= set(launcher["roles"]) - {"custodian"} - set(launcher.get("exclusive_roles", [])):
        sys.exit(f"{name}: unknown role, or a code-execution room (those hold no credentials)")
    sync[name] = {"keep": login["keep"], "expiry": login["expiry"]}
    sync[name].update({"keyring": keyring} if keyring is not None else {"source": login["source"]})
    renew = login.get("renew")
    if renew is not None:
        argv = renew.get("argv") if isinstance(renew, dict) else None
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv) \
                or not os.path.isabs(argv[0]) or not isinstance(renew.get("below_seconds"), int):
            sys.exit(f"{name}: renew is {{argv: [absolute program, ...], below_seconds}}")
        user = renew.get("user") or (keyring or {}).get("user")
        if not isinstance(user, str) or not user:
            sys.exit(f"{name}: renew needs the user whose login it renews")
        sync[name]["renew"] = {"argv": argv, "below_seconds": renew["below_seconds"], "user": user}
    for action in ("drop", "blank"):
        paths = login.get(action, [])
        if not all(isinstance(p, list) and p and all(isinstance(k, str) for k in p) for p in paths):
            sys.exit(f"{name}: {action} must be a list of key paths")
        sync[name][action] = paths
    long_token = login.get("long_token")
    if long_token is not None:
        if not isinstance(long_token, dict) or set(long_token) - {"path", "valid_days", "into", "scopes"} \
                or not os.path.isabs(str(long_token.get("path", ""))) \
                or not isinstance(long_token.get("valid_days"), int) or not 1 <= long_token["valid_days"] <= 366 \
                or long_token.get("into") not in login["keep"] \
                or not all(isinstance(s, str) for s in long_token.get("scopes", [])):
            sys.exit(f"{name}: long_token is {{path (absolute), valid_days (1-366), into (a kept key), scopes}}")
        sync[name]["long_token"] = long_token
    if "allow_renewing_access_token" in login:
        if not isinstance(login["allow_renewing_access_token"], bool):
            sys.exit(f"{name}: allow_renewing_access_token must be true or false")
        sync[name]["allow_renewing_access_token"] = login["allow_renewing_access_token"]
    handoff[name] = {"dest": dest, "roles": login["roles"]}
json.dump({"custodian_user": f"{prefix}-custodian", "seeds_dir": seeds, "logins": sync},
          open(f"{out}/logins.json", "w"), indent=2)
launcher.update({"custodian": "custodian", "seeds_dir": seeds, "logins": handoff})
json.dump(launcher, open(f"{out}/launcher.json", "w"), indent=2)
PY
    install -m 0600 -o root -g root "$tmp/logins.json" "$CONFIG_DIR/logins.json"
    install -m 0644 -o root -g root "$tmp/launcher.json" "$CONFIG_DIR/launcher.json"
    rm -rf "$tmp"
    install -m 0755 -o root -g root "$here/sync_logins.py" "$SYNC"
    cat >"/etc/systemd/system/$UNIT.service" <<EOF
[Unit]
Description=Copy allow-listed model logins to the autopilot custodian

[Service]
Type=oneshot
ExecStart=$SYNC
EOF
    cat >"/etc/systemd/system/$UNIT.timer" <<EOF
[Unit]
Description=Keep the autopilot custodian's model logins in step with the host's

[Timer]
OnBootSec=1min
OnUnitActiveSec=5min
AccuracySec=30s

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now "$UNIT.timer" >/dev/null
    "$SYNC"
}

remove_all() {
    systemctl disable --now "$UNIT.timer" 2>/dev/null || true
    rm -f "/etc/systemd/system/$UNIT.service" "/etc/systemd/system/$UNIT.timer" "$SYNC" "$CONFIG_DIR/logins.json"
    systemctl daemon-reload
    if [[ -f "$CONFIG_DIR/launcher.json" ]]; then
        python3 -I - "$CONFIG_DIR/launcher.json" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))
seeds = cfg.pop("seeds_dir", None)
for key in ("logins", "custodian"):
    cfg.pop(key, None)
json.dump(cfg, open(sys.argv[1], "w"), indent=2)
print(f"login hand-off removed; delete the seeds yourself if wanted: {seeds}")
PY
    fi
}

case "$action" in
    install) install_all "$@" ;;
    remove) remove_all ;;
    *)
        echo "usage: $0 install PREFIX BASE_DIR SPEC.json | remove" >&2
        exit 2
        ;;
esac
