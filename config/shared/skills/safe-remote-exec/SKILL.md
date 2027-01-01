---
name: safe-remote-exec
description: >-
  Execute reliable, timeout-bounded, quote-safe SSH and remote Windows/Linux commands without
  hanging, leaking secrets, or hitting quoting failures. Trigger for SSH/SCP tasks, remote
  PowerShell/CMD commands, multi-host checks, or long-running remote probes.
---

# safe-remote-exec (Quote-Safe, Bounded, Symmetric Remote Ops)

Eliminate shell-quoting crashes (`exit 255`), silent hangs, secret leaks, and vague relative-path commands on remote hosts.

## Rules

1. **Use file-backed or heredoc scripts for anything beyond 1 simple command**
   - Linux/macOS remote Python: `ssh -o ConnectTimeout=6 <host> 'python3 -' <<'PY' ... PY`
   - Linux/macOS remote bash: `ssh -o ConnectTimeout=6 <host> 'bash -s' <<'SH' ... SH`
   - Windows PowerShell (avoid CMD quote/pipe mangling and `-EncodedCommand` length limits): write a local `.ps1`, `scp` to a temp path, execute with `powershell -NoProfile -ExecutionPolicy Bypass -File <path>`, and remove the temp `.ps1` afterward.

2. **Always bound latency & prevent silent hangs**
   - Pass `-o ConnectTimeout=6` on SSH and `--max-time <sec>` on `curl` (plus `--noproxy '*'` for private subnet IPs so local proxies do not hijack them).
   - Wrap remote wait/poll loops into **one** bounded script (max iterations + explicit timeout), never repeated conversational polling.
   - Report progress after every major phase; if a step stalls with no output past its timeout, stop and diagnose logs instead of waiting indefinitely.

3. **Explicit absolute paths & clean exit codes**
   - Avoid `cd <dir> && <relative_cmd>`; use absolute paths or `git -C <abs_dir>`.
   - Never mask failures with bare `| tail`; use `set -euo pipefail` or capture `RC=$?`.

4. **Security & hygiene**
   - Never print raw tokens, private keys, API keys, cookies, or full `.env`/process arguments — redact before echoing.
   - For destructive or cleanup ops (stopping live services, deleting files/data), run a read-only dry-run listing affected paths/processes first and confirm before executing.
   - Never attempt to bypass permission prompts or safety classifiers.
   - When managing paired hosts, verify state symmetrically on both hosts before claiming completion.

5. **Linux & Kubernetes runtime traps (non-obvious failure modes)**
   - **Check `Ready`, not just `kubectl` Pod `phase`**: `status.phase == Running` only means the container was scheduled and started; `CrashLoopBackOff`, unready probes, or failing init containers still confuse naive polling. Wait on `condition=Ready` or inspect `containerStatuses[].ready` / `state.terminated` with an explicit `--timeout`.
   - **Handle `/tmp` `EDQUOT` without retrying on `/tmp`**: On shared/quota-limited Linux hosts, when `/tmp` fails with `EDQUOT` or inode/disk exhaustion, point `TMPDIR` at a host-local writable cache directory (e.g., `$HOME/.cache/tmp`) instead of retrying on `/tmp` or deleting other users' files.
   - **Probe cgroup control files with `test -f`**: When checking Linux cgroup v2 / sandbox limits (e.g., `memory.max`, `pids.max`, `cgroup.procs`), gate reads with `test -f <path>` rather than assuming existence from the directory or piping failing `cat` errors.
