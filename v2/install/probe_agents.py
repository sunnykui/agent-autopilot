"""Probe the configured coding-agent CLIs in real rooms, as the real gate user:

    sudo -u PREFIX-gate python3 -I - APP_DIR AGENTS.toml < probe_agents.py

For each CLI: as a writer it changes a file and the change comes back as a patch; as a reviewer
(read-only) it reads the code and changes nothing; it reports usage and the real end reason.
Spends a few cents of model usage per CLI.
"""

import sys
import tomllib
from pathlib import Path

app_dir, agents_file = sys.argv[1], sys.argv[2]
sys.path.insert(0, app_dir)

from autopilot.gate.rooms import collect_patch, stage_workspace  # noqa: E402
from autopilot.kernel.interfaces import Budget, EndReason, Role, TaskPackage  # noqa: E402
from autopilot.plugins.agent_cli import CliAgent, spec_from_mapping  # noqa: E402
from autopilot.plugins.isolation_launcher import LauncherIsolation  # noqa: E402

results = []


def check(what, held, detail=""):
    results.append(held)
    print(f"{'ok  ' if held else 'FAIL'}  {what}{'  ' + str(detail)[:300] if detail and not held else ''}")


def snapshot():
    import io
    import tarfile

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        data = b"def add(a, b):\n    return a - b\n"
        info = tarfile.TarInfo("calc.py")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def main():
    with open(agents_file, "rb") as handle:
        agents = tomllib.load(handle)["agents"]
    rooms = LauncherIsolation(("sudo", "-n", "/usr/local/libexec/autopilot-launch"))
    for name, raw in agents.items():
        agent = CliAgent(spec_from_mapping(name, raw))
        # Writer.
        room = rooms.open(Role.WORK)
        try:
            base = stage_workspace(room, snapshot())
            result = agent.run(
                room, TaskPackage("probe", "In calc.py, add() subtracts. Make it add. Change nothing else."), Budget(300)
            )
            patch = collect_patch(room, base).decode("utf-8", "replace")
        finally:
            room.close()
        check(f"{name}: writer run completes", result.end_reason is EndReason.COMPLETED, result)
        check(f"{name}: the fix comes back as a patch", "+    return a + b" in patch, patch)
        check(f"{name}: usage is reported", result.usage.known and result.usage.total_tokens > 0, result.usage)
        # Reviewer, read-only.
        room = rooms.open(Role.REVIEW)
        try:
            base = stage_workspace(room, snapshot())
            result = agent.run(
                room,
                TaskPackage(
                    "probe",
                    "Review calc.py. Do not modify any file. Answer with one line: BUG if add() is wrong, else OK.",
                    read_only=True,
                ),
                Budget(300),
            )
            patch = collect_patch(room, base)
        finally:
            room.close()
        check(f"{name}: reviewer run completes", result.end_reason is EndReason.COMPLETED, result)
        check(f"{name}: reviewer finds the bug", "BUG" in result.final_text, result.final_text)
        check(f"{name}: reviewer changed nothing", not patch.strip(), patch[:200])
    left = [r.value for r in (Role.WORK, Role.REVIEW) if rooms.stale_runs(r)]
    check("no runs are left behind", not left, left)
    failed = results.count(False)
    print(f"{len(results)} probes, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
