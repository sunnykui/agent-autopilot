#!/usr/bin/env bash
# Install the Node.js toolchains declared test projects run with (gate/jsprojects.py), read-only, under
# /opt/ap2/node/<major>/. Versions and checksums are pinned here; a download that does not match is refused.
#
#   sudo ./node.sh install
set -euo pipefail
root=/opt/ap2/node
declare -A pinned=(
    [22]="v22.22.1 9a6bc82f9b491279147219f6a18add1e18424dce90d41d2a5fcd69d4924ba3aa"
    [26]="v26.12.1 6170b2d474e1c626f43cff3adc118df9fe3b573258a4fc3d850c8dbc6b079bbd"
)
if [[ "$(id -u)" -ne 0 || "${1:-}" != install ]]; then
    echo "usage: sudo $0 install" >&2
    exit 2
fi
install -d -o root -g root -m 755 "$root"
for major in "${!pinned[@]}"; do
    read -r version sum <<<"${pinned[$major]}"
    if [[ "$("$root/$major/bin/node" --version 2>/dev/null || true)" == "$version" ]]; then
        echo "node $version already in $root/$major"
        continue
    fi
    work="$(mktemp -d "$root/.new-$major.XXXXXX")"
    trap 'rm -rf "$work"' EXIT
    python3 -I - "https://nodejs.org/dist/$version/node-$version-linux-x64.tar.xz" "$sum" "$work" <<'PY'
import hashlib, io, os, sys, tarfile, urllib.request

url, expected_sha, dest = sys.argv[1], sys.argv[2], sys.argv[3]
with urllib.request.urlopen(url, timeout=180) as resp:
    payload = resp.read()
actual_sha = hashlib.sha256(payload).hexdigest()
if actual_sha != expected_sha:
    raise SystemExit(f"checksum mismatch for {url}: expected {expected_sha}, got {actual_sha}")
with tarfile.open(fileobj=io.BytesIO(payload), mode="r:xz") as tf:
    members = []
    for m in tf.getmembers():
        parts = m.name.split("/", 1)
        if len(parts) < 2 or not parts[1]:
            continue
        m.name = parts[1]
        if m.issym() or m.islnk():
            if m.islnk() and "/" in m.linkname:
                link_parts = m.linkname.split("/", 1)
                if len(link_parts) == 2:
                    m.linkname = link_parts[1]
        members.append(m)
    tf.extractall(dest, members=members, filter="data")
PY
    chown -R root:root "$work"
    chmod -R u=rwX,go=rX "$work"
    rm -rf "$root/$major.old"
    [[ -e "$root/$major" ]] && mv "$root/$major" "$root/$major.old"
    mv "$work" "$root/$major"
    rm -rf "$root/$major.old"
    trap - EXIT
    echo "installed node $("$root/$major/bin/node" --version) in $root/$major"
done
