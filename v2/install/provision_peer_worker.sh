#!/usr/bin/env bash
# Turn a fresh host into a second gate that shares the repositories with the first one (SPEC §4.5): the same code,
# its own users, rooms, ledger and logins, and claims on the code host so that no ticket is worked twice.
#
#   sudo ./provision_peer_worker.sh HOST_TOML AGENTS_TOML LOGINS_SPEC [INTERVAL]
#
# Run it on the new host, from a checkout of the commit both gates run, as the user whose model logins the rooms
# get (sudo keeps SUDO_USER). Safe to run again: every step is one of the install scripts, each idempotent.
#
#   HOST_TOML    its host file: [gate] host_id set (and different from every other host's), and for a repository
#                whose acceptance runs on another host, [repos."x".acceptance] handoff = true with the e2e_* keys
#                and no command. No [routines.*]: deployments and live end-to-end runs stay on one host.
#                install/host.worker.example.toml is a starting point.
#   AGENTS_TOML  the model CLIs (install/agents.example.toml; usually a copy of the first host's file)
#   LOGINS_SPEC  which logins the rooms get (install/logins.example.json)
#   INTERVAL     seconds between passes (default 15)
#
# Two secrets are never copied, read or printed by this script. Put them in place before (or after, then run this
# again) as the commands at the end say: the code host token (the file HOST_TOML's forge setting names, the gate
# user's, mode 600) and the owner's approval keys (/etc/autopilot/owner_signers). Only the gate itself reads the
# token: the service starts once the gate's own doctor reaches the code host with it (a check it passes there).
# A FAIL of the doctor is a repository's own state (its branch rules) and blocks merging there, not the start.
#
# What it does, in order: identities.sh (EXEC_LANES, default 1), node.sh, the model CLIs into /opt/ap2/bin
# (root-owned copies of the installing user's claude and codex), launcher.sh, the configuration into
# /etc/autopilot (an existing file is kept as FILE.bak-<time>), logins.sh, app.sh, config check, the launcher's
# dependency-cache probe, service.sh.
set -euo pipefail

PREFIX=ap2
BASE=/var/lib/$PREFIX
APP=/opt/$PREFIX/app
BIN=/opt/$PREFIX/bin
here="$(cd "$(dirname "$0")" && pwd)"

die() { echo "provision: $*" >&2; exit 1; }
step() { printf '\n== %s\n' "$*"; }

(($# >= 3)) || { sed -n '4,8p' "$0" >&2; exit 64; }
host_toml=$(readlink -f "$1") agents_toml=$(readlink -f "$2") logins_spec=$(readlink -f "$3") interval=${4:-15}
[[ $EUID -eq 0 ]] || die "run it with sudo"
user=${SUDO_USER:-}
[[ -n "$user" && "$user" != root ]] || die "run it with sudo from the user whose model logins the rooms use"
for f in "$host_toml" "$agents_toml" "$logins_spec"; do [[ -r "$f" ]] || die "cannot read $f"; done
[[ "$interval" =~ ^[0-9]+$ ]] && ((interval >= 5)) || die "INTERVAL: whole seconds, 5 or more"
python3 -I - "$host_toml" <<'EOF' || die "$host_toml: not a peer host file (see the header of this script)"
import sys, tomllib
raw = tomllib.load(open(sys.argv[1], "rb"))
gate = raw.get("gate", {})
assert gate.get("host_id"), "[gate] host_id is not set"
assert not raw.get("routines"), "[routines.*]: they run on one host only"
for name, block in raw.get("repos", {}).items():
    accept = block.get("acceptance")
    assert accept is None or accept.get("handoff") is True, f'repos."{name}".acceptance: handoff = true on a peer'
EOF

lanes=${EXEC_LANES:-1}
step "users and rooms (EXEC_LANES=$lanes)"
EXEC_LANES=$lanes "$here/identities.sh" create "$PREFIX" "$BASE"

step "Node.js toolchains"
"$here/node.sh" install

step "model CLIs into $BIN"
install -d -o root -g root -m 755 "$BIN"
for cli in claude codex; do
    found=$(sudo -u "$user" -i bash -c "command -v $cli" 2>/dev/null || true)
    [[ -n "$found" ]] || die "$user has no $cli on PATH: install and log in to it first"
    real=$(readlink -f "$found")
    install -o root -g root -m 755 "$real" "$BIN/$cli"
    for helper in "$(dirname "$real")"/"$cli"-*; do  # codex runs helpers of its own next to it
        [[ -f "$helper" && -x "$helper" ]] && install -o root -g root -m 755 "$helper" "$BIN/$(basename "$helper")"
    done
    echo "$cli: $("$BIN/$cli" --version 2>/dev/null | head -n 1)"
done

step "keep the rooms' model CLIs current (hourly)"
"$here/model_clis.sh" install-timer "$user"

step "launcher"
EXEC_LANES=$lanes "$here/launcher.sh" install "$PREFIX" "$BASE" "$BIN"

step "configuration in /etc/autopilot"
install -d -o root -g root -m 755 /etc/autopilot
stamp=$(date +%Y%m%d-%H%M%S)
for pair in "$host_toml:host.toml" "$agents_toml:agents.toml" "$logins_spec:logins-spec.json"; do
    src=${pair%%:*} dest=/etc/autopilot/${pair##*:}
    if [[ -e "$dest" ]] && ! cmp -s "$src" "$dest"; then
        cp -p "$dest" "$dest.bak-$stamp"
        echo "kept the old $dest as $dest.bak-$stamp"
    fi
    [[ "$src" -ef "$dest" ]] || install -o root -g root -m 644 "$src" "$dest"
done

step "model logins for the rooms"
"$here/logins.sh" install "$PREFIX" "$BASE" /etc/autopilot/logins-spec.json

step "gate code into $APP"
"$here/app.sh" install "$APP"

gate() {  # the gate's own command line, as its user
    sudo -u "$PREFIX-gate" python3 -I -c \
        'import sys; sys.path.insert(0, sys.argv.pop(1)); from autopilot.__main__ import main; sys.exit(main(sys.argv[1:]))' \
        "$APP" "$@"
}

step "configuration check"
gate config check --host /etc/autopilot/host.toml

step "launcher probe: the dependency cache"
sudo -u "$PREFIX-gate" python3 -I - "$PREFIX" < "$here/probe_deps_cache.py"

signers=/etc/autopilot/owner_signers
step "doctor: the code host, as the gate reaches it"
ready=1
[[ -s "$signers" ]] || { echo "missing $signers"; ready=0; }
if ((ready)); then
    said=$(gate doctor --config /etc/autopilot/host.toml 2>&1) || true
    printf '%s\n' "$said" | grep -E 'PASS|FAIL|WARN|rror' | head -n 40
    # A check of a repository passed: only the code host, reached with the token, can say that.
    grep -Eq 'PASS  [^ /]+/[^ :]+: ' <<<"$said" || { echo "the doctor did not reach the code host"; ready=0; }
fi
if ((!ready)); then
    step "not started"
    cat <<EOF
Copy the two secrets from the first host (piped, never printed), then run this script again. TOKEN is the file
the forge setting of $host_toml names (the same path on both hosts):
  ssh FIRST_HOST "sudo cat TOKEN" | sudo install -o $PREFIX-gate -g $PREFIX-gate -m 600 /dev/stdin TOKEN
  ssh FIRST_HOST 'sudo cat $signers' | sudo install -o root -g root -m 644 /dev/stdin $signers
EOF
    exit 3
fi

step "service (a pass every ${interval}s)"
"$here/service.sh" install "$PREFIX-gate" "$APP" /etc/autopilot/host.toml "$interval"
systemctl --no-pager --lines=0 status autopilot-gate | head -n 3
echo
echo "done: journalctl -u autopilot-gate -f shows its passes; the claims it holds are refs/autopilot/claims/* on each repository"
