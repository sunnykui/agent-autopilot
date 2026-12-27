#!/usr/bin/env bash
# Install the gate's code where the gate user can read it and nobody but root can change it.
#
#   sudo ./app.sh install [APP_DIR]      (default /usr/local/lib/autopilot)
#
# SPEC §5.4 rule 20: install only from merged main; this script copies the tree it lives in,
# so run it from a checkout of the commit you mean to run.
set -euo pipefail
action="${1:-}"
dest="${2:-/usr/local/lib/autopilot}"
dest="$(realpath -m -- "$dest")"
here="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$(id -u)" -ne 0 || "$action" != install || "$dest" != /* ]]; then
    echo "usage: sudo $0 install [APP_DIR]" >&2
    exit 2
fi
# A copy someone edited in place on the host would lose that edit to this install. Every install records the
# hash of each file it puts down (.installed-manifest.json); the next one refuses when the live copy no longer
# matches its record (or has none and differs from the source), and prints the files. FORCE_DRIFT=1 installs anyway.
check_drift() {
    local status=0
    python3 -I "$here/install/app_drift.py" check "$dest" "$here" >&2 || status=$?
    if ((status == 0)); then
        return 0
    elif ((status == 4)) && [[ "${FORCE_DRIFT:-}" == 1 ]]; then
        echo "FORCE_DRIFT=1: installing over the differences above" >&2
    else
        echo "nothing installed: $dest differs from what was installed (FORCE_DRIFT=1 to install over it)" >&2
        exit 4
    fi
}
check_drift
# A restart stops whatever the gate is doing in its rooms (a writer, a review, a test run) or between them, and a
# worker started after the swap would load the new code under the old scheduler. So when the service runs this
# copy, wait until no room exists and no ticket worker runs, then swap and restart at once. FORCE=1 skips the wait; IDLE_WAIT
# (seconds, default 3600) bounds it.
launcher=/usr/local/libexec/autopilot-launch
runs_this_copy() {
    systemctl show -p ExecStart --value autopilot-gate.service 2>/dev/null | grep -qF " $dest run --config "
}
# Prints "ROLE LINE" for every room that exists. Returns 1 (and says so) when a role's list cannot be read:
# "could not tell" is never "idle", so the caller stops instead of swapping code under a live room.
busy_rooms() {
    local role roles listing
    roles="$(python3 -I -c 'import json; print(" ".join(r for r in json.load(open("/etc/autopilot/launcher.json"))["roles"] if r != "custodian"))')" || return 1
    for role in $roles; do
        listing="$("$launcher" list "$role")" || { echo "cannot list rooms of role $role" >&2; return 1; }
        if [[ -n "$listing" ]]; then
            printf '%s\n' "$listing" | sed "s/^/$role /"
        fi
    done
}
# Prints a line for every ticket worker (``autopilot work-ticket``) the service runs: a worker between two rooms
# (fetching, applying a patch, pushing, opening a pull request) holds no room, and a restart would cut it in
# the middle of a write to the code host. Returns 1 when the service's process list cannot be read.
busy_workers() {
    local group procs pid
    group="$(systemctl show -p ControlGroup --value autopilot-gate.service)" || return 1
    [[ -n "$group" ]] || return 0
    procs="${AP_CGROUP_ROOT:-/sys/fs/cgroup}$group/cgroup.procs"
    [[ -e "$procs" ]] || return 0
    while read -r pid; do
        if tr '\0' ' ' <"${AP_PROC_ROOT:-/proc}/$pid/cmdline" 2>/dev/null | grep -qw -- 'work-ticket'; then
            echo "worker $pid"
        fi
    done <"$procs"
    return 0
}
# Rooms and workers together; "could not tell" is again a failure, never "idle".
busy_now() {
    busy_rooms || return 1
    busy_workers || return 1
}
gate_runs=0
# While it waits, a mark next to the ledger tells the gate a new version is coming: rooms that run finish, no new
# one starts (gate/pressure.py), so the host becomes idle instead of staying busy as long as tickets keep coming.
# The mark goes when this script ends, however it ends; the gate ignores a mark older than two hours.
drain_mark=""
clear_drain() { [[ -n "$drain_mark" ]] && rm -f "$drain_mark"; return 0; }
trap clear_drain EXIT
gate_state_dir() {
    local cfg
    cfg="$(systemctl show -p ExecStart --value autopilot-gate.service 2>/dev/null | grep -o -- '--config [^ ;]*' | head -1 | cut -d' ' -f2)"
    [[ -n "$cfg" && -r "$cfg" ]] || return 1
    python3 -I -c 'import os, sys, tomllib; print(os.path.dirname(tomllib.load(open(sys.argv[1], "rb"))["gate"]["ledger"]))' "$cfg"
}
if [[ "${FORCE:-}" != 1 && -x "$launcher" ]] && runs_this_copy && systemctl is-active --quiet autopilot-gate.service; then
    gate_runs=1
    if state_dir="$(gate_state_dir)" && [[ -d "$state_dir" ]]; then
        drain_mark="$state_dir/installing"
        install -m 0644 /dev/null "$drain_mark"
        echo "draining: no new room starts until the install is done"
    fi
    deadline=$((SECONDS + ${IDLE_WAIT:-3600}))
    while :; do
        busy="$(busy_now)" || { echo "could not read the rooms; nothing installed (FORCE=1 to restart anyway)" >&2; exit 5; }
        [[ -z "$busy" ]] && break
        if ((SECONDS >= deadline)); then
            echo "rooms still busy after ${IDLE_WAIT:-3600}s; nothing installed (FORCE=1 to restart anyway):" >&2
            echo "$busy" >&2
            exit 3
        fi
        [[ -n "$drain_mark" ]] && touch "$drain_mark"  # a long wait keeps the mark fresh (pressure.DRAIN_SECONDS)
        sleep 10
    done
fi
check_drift  # again, right before the swap: the wait for idle rooms may have been long
tmp="$(mktemp -d "$(dirname "$dest")/.autopilot-new.XXXXXX")"
cp -R --no-preserve=ownership "$here/autopilot" "$tmp/autopilot"
find "$tmp" -name __pycache__ -prune -exec rm -rf {} +
python3 -I "$here/install/app_drift.py" write "$tmp"
chown -R root:root "$tmp"
chmod -R u=rwX,go=rX "$tmp"
rm -rf "$dest.old"
# A room may have started since the idle check (and the copy above took a while): look once more, then stop the
# service so no scheduler of the old code starts a worker while the tree is swapped. It is started again below.
if ((gate_runs)); then
    busy="$(busy_now)" || { echo "could not read the rooms; nothing installed" >&2; rm -rf "$tmp"; exit 5; }
    if [[ -n "$busy" ]]; then
        echo "a room started during the install; nothing installed (run again):" >&2
        echo "$busy" >&2
        rm -rf "$tmp"
        exit 3
    fi
    systemctl stop autopilot-gate.service
fi
clear_drain  # the gate that starts after the swap begins work at once
[[ -e "$dest" ]] && mv "$dest" "$dest.old"
mv "$tmp" "$dest"
rm -rf "$dest.old"
echo "installed $dest"
# A running gate keeps the code it started with: restart the service (service.sh) if it runs this copy,
# and fail loudly if the new code does not stay up.
if runs_this_copy; then
    if ((gate_runs)) || systemctl is-active --quiet autopilot-gate.service; then
        systemctl restart autopilot-gate.service
        /usr/local/libexec/autopilot-gate-started
        echo "restarted autopilot-gate"
    fi
fi
