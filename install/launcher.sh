#!/usr/bin/env bash
# Install (or remove) the root-side launcher and the gate's single sudoers entry (SPEC §4.1).
#
#   sudo ./launcher.sh install [PREFIX] [BASE_DIR] [EXTRA_PATH]
#   sudo ./launcher.sh remove  [PREFIX] [BASE_DIR]
#   EXEC_LANES=N (1-8, default 2): test lanes, as for identities.sh (run that first with the same N)
#
# Run identities.sh first. EXTRA_PATH is a root-owned directory with the model CLIs
# (prepended to PATH inside runs). One launcher per host.
#
# What "install" writes:
#   /usr/local/libexec/autopilot-launch      the launcher (root-owned)
#   /etc/autopilot/launcher.json             which role users it may start
#   BASE_DIR/runs/ROLE/                      root-owned parents of the throw-away run homes
#   /etc/sudoers.d/autopilot-PREFIX          PREFIX-gate may run the launcher, nothing else
set -euo pipefail

# Test lanes: one exclusive system user each (exec, exec2, ... execN). EXEC_LANES sets how many (1-8, default 2):
# a bigger machine takes more test runs at once by running this again with a larger number.
lanes() {
    local n="${EXEC_LANES:-2}" i
    if [[ ! "$n" =~ ^[1-8]$ ]]; then
        echo "EXEC_LANES must be 1 to 8" >&2
        exit 2
    fi
    echo exec
    for ((i = 2; i <= n; i++)); do echo "exec$i"; done
}
lanes >/dev/null  # a bad EXEC_LANES stops here, not in the subshell below
mapfile -t LANES < <(lanes)
LAUNCHABLE=(work "${LANES[@]}" review verify-dev verify-prod custodian)
LAUNCHER=/usr/local/libexec/autopilot-launch
CONFIG_DIR=/etc/autopilot

action="${1:-}"
prefix="${2:-autopilot}"
base="${3:-/var/lib/$prefix}"
extra_path="${4:-}"
sudoers="/etc/sudoers.d/autopilot-$prefix"
here="$(cd "$(dirname "$0")" && pwd)"

if [[ "$(id -u)" -ne 0 ]]; then
    echo "must run as root (use sudo)" >&2
    exit 2
fi
if [[ ! "$prefix" =~ ^[a-z][a-z0-9]{1,15}$ || "$base" != /* || "$base" == "/" ]]; then
    echo "bad PREFIX or BASE_DIR" >&2
    exit 2
fi

# Succeeds only if PATH_TO_CHECK and all its parents are root-owned directories others cannot write.
root_only_dir() {
    python3 -I - "$1" <<'PY'
import os, stat, sys
path = sys.argv[1]
if not os.path.isabs(path) or path.startswith("//") or os.path.normpath(path) != path:
    sys.exit(1)
while True:
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        sys.exit(1)
    parent = os.path.dirname(path)
    if parent == path:
        sys.exit(0)
    path = parent
PY
}

installed_prefix() {
    python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["prefix"])' "$CONFIG_DIR/launcher.json"
}

install_all() {
    id "$prefix-gate" >/dev/null
    # A sudoers entry left behind by another prefix would authorise that gate for this launcher.
    for other in /etc/sudoers.d/autopilot-*; do
        if [[ -e "$other" && "$other" != "$sudoers" ]]; then
            echo "$other exists; remove that installation first" >&2
            exit 2
        fi
    done
    # One launcher per host: a second prefix would hand the first gate the new role users.
    if [[ -f "$CONFIG_DIR/launcher.json" ]]; then
        current="$(installed_prefix)"
        if [[ "$current" != "$prefix" ]]; then
            echo "a launcher for prefix '$current' is installed; remove it first (launcher.sh remove $current)" >&2
            exit 2
        fi
    fi
    if ! root_only_dir "$base"; then
        echo "$base and its parents must be root-owned directories that others cannot write" >&2
        exit 2
    fi
    path="/usr/bin"
    if [[ -n "$extra_path" ]]; then
        if ! root_only_dir "$extra_path"; then
            echo "EXTRA_PATH and its parents must be root-owned directories that others cannot write" >&2
            exit 2
        fi
        path="$extra_path:$path"
    fi

    install -d -m 0755 -o root -g root "$(dirname "$LAUNCHER")" "$CONFIG_DIR" "$base/runs"
    install -d -m 0700 -o root -g root "$base/runs/.trash"
    # The dependency cache: root's, readable by every run (outside the hidden base), filled by `keep` only.
    install -d -m 0755 -o root -g root "/var/cache/$prefix-deps"
    install -m 0755 -o root -g root "$here/launch.py" "$LAUNCHER"
    for role in "${LAUNCHABLE[@]}"; do
        id "$prefix-$role" >/dev/null
        install -d -m 0755 -o root -g root "$base/runs/$role"
    done
    tmp="$(mktemp)"
    python3 -I - "$CONFIG_DIR/launcher.json" "$prefix" "$base" "$path" "${LAUNCHABLE[@]}" >"$tmp" <<'PY'
import json, os, sys
existing, prefix, base, path, *roles = sys.argv[1:]
memory_mb = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // (1024 * 1024)
# Keep what logins.sh added on an earlier install.
kept = {}
if os.path.exists(existing):
    old = json.load(open(existing))
    kept = {key: old[key] for key in ("logins", "custodian", "seeds_dir") if key in old}
print(json.dumps(kept | {
    "prefix": prefix,
    "gate_role": "gate",
    "runs_dir": f"{base}/runs",
    "hidden_dirs": [base],
    "roles": roles,
    "exclusive_roles": [r for r in roles if r == "exec" or (r.startswith("exec") and r[4:].isdigit())],
    "max_timeout_seconds": 7200,
    "max_tasks": 4096,
    "max_memory_mb": max(1024, memory_mb * 2 // 5),
    "path": path,
    "deps_cache": {"dir": f"/var/cache/{prefix}-deps", "max_entries": 8, "max_bytes": 6_000_000_000},
}, indent=2))
PY
    install -m 0644 -o root -g root "$tmp" "$CONFIG_DIR/launcher.json"

    # A broken sudoers file can lock everyone out: validate before it goes live.
    cat >"$tmp" <<EOF
Defaults:$prefix-gate env_reset, !setenv, secure_path="/usr/sbin:/usr/bin:/sbin:/bin"
$prefix-gate ALL=(root) NOPASSWD: $LAUNCHER
EOF
    visudo -cf "$tmp" >/dev/null
    install -m 0440 -o root -g root "$tmp" "$sudoers"
    rm -f "$tmp"
    visudo -c >/dev/null
    echo "installed $LAUNCHER, $CONFIG_DIR/launcher.json, $sudoers"
}

remove_all() {
    # Remove exactly what is registered, not what the arguments say.
    if [[ ! -f "$CONFIG_DIR/launcher.json" ]]; then
        echo "no launcher is installed ($CONFIG_DIR/launcher.json missing)" >&2
        exit 2
    fi
    current="$(installed_prefix)"
    if [[ "$current" != "$prefix" ]]; then
        echo "the installed launcher belongs to prefix '$current', not '$prefix'" >&2
        exit 2
    fi
    runs="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["runs_dir"])' "$CONFIG_DIR/launcher.json")"
    if [[ "$runs" != "$base/runs" ]] || ! root_only_dir "$runs"; then
        echo "registered runs directory is '$runs', not '$base/runs'" >&2
        exit 2
    fi
    rm -f "$sudoers"
    systemctl kill --signal=KILL "$prefix-run-*.service" 2>/dev/null || true
    systemctl stop "$prefix-run-*.service" 2>/dev/null || true
    systemctl reset-failed "$prefix-run-*.service" 2>/dev/null || true
    rm -f "$LAUNCHER" "$CONFIG_DIR/launcher.json"
    rmdir "$CONFIG_DIR" 2>/dev/null || true
    rm -rf --one-file-system "$runs"
    echo "removed the launcher, its config, $sudoers and $runs"
}

case "$action" in
    install) install_all ;;
    remove) remove_all ;;
    *)
        echo "usage: $0 install|remove [PREFIX] [BASE_DIR] [EXTRA_PATH]" >&2
        exit 2
        ;;
esac
