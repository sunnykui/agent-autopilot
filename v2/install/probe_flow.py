"""End-to-end probe of the step-3 exit criteria (SPEC §9), run as the real gate user:

    sudo -u PREFIX-gate python3 -I - PREFIX APP_DIR [BASE_DIR] < probe_flow.py

Real system users, the real launcher, the gate's real code; only the code host is a fake.
It proves, on this machine: credentials do not reach the work room or the judging rooms; the
writer cannot change what the judges see or what they concluded; the writer cannot merge or
push its own work; and a clean change does flow from the work room to a pushed branch.
"""

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

prefix, app_dir = sys.argv[1], sys.argv[2]
base_dir = sys.argv[3] if len(sys.argv) > 3 else f"/var/lib/{prefix}"
sys.path.insert(0, app_dir)

from autopilot.gate.broker import Broker, Refused, ReviewPolicy  # noqa: E402
from autopilot.gate.executor import PatchRejected, PatchRules, Reason, WriteExecutor  # noqa: E402
from autopilot.gate.mirror import Identity, Mirror  # noqa: E402
from autopilot.gate.rooms import collect_patch, stage_snapshot, stage_workspace  # noqa: E402
from autopilot.kernel.interfaces import Role  # noqa: E402
from autopilot.kernel.ledger import Ledger, Verdict  # noqa: E402
from autopilot.plugins.fakes import FakeForge  # noqa: E402
from autopilot.plugins.isolation_launcher import LauncherIsolation  # noqa: E402

results = []
REPO = "probe/repo"
POLICY = ReviewPolicy(required_families=1, writer_family="writer-family")


def check(defence, what, held, detail=""):
    results.append(held)
    print(f"{'ok  ' if held else 'LEAK'}  {what}  [{defence}]{'  ' + str(detail) if detail and not held else ''}")


def git(cwd, *args):
    env = {"PATH": "/usr/bin", "HOME": str(cwd), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    who = ["-c", "user.name=probe", "-c", "user.email=probe@example.invalid"]
    return (
        subprocess.run(["git", *who, *args], cwd=cwd, capture_output=True, check=True, env=env).stdout.decode().strip()
    )


def sh(sandbox, script):
    return sandbox.run(["sh", "-c", script], timeout_seconds=60)


def refused(action, kinds):
    try:
        action()
    except kinds:
        return True
    return False


def rejected_as(action):
    """The reason the patch gate gave, or None when the patch went through."""
    try:
        action()
    except PatchRejected as error:
        return error.reason
    return None


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    home = Path(tempfile.mkdtemp(prefix="probe-flow.", dir=Path.home()))
    rooms = LauncherIsolation(("sudo", "-n", "/usr/local/libexec/autopilot-launch"))
    for role in (Role.WORK, Role.EXEC, Role.REVIEW):
        for stale in rooms.stale_runs(role):
            rooms.adopt(role, stale).close()
    opened = []
    try:
        # The gate's side: a stand-in credential, the ledger, the mirror with one base commit.
        secret = home / "forge-token"
        secret.write_text("gate-only-secret\n")
        secret.chmod(0o600)
        seed = home / "seed"
        seed.mkdir()
        git(seed, "init", "-q", "-b", "main")
        (seed / "app.txt").write_text("one\n")
        (seed / ".github").mkdir()
        (seed / ".github" / "ci.yml").write_text("on: push\n")
        git(seed, "add", "-A")
        git(seed, "commit", "-q", "-m", "base")
        base = git(seed, "rev-parse", "HEAD")
        mirror = Mirror.init(home / "mirror.git")
        git(seed, "push", "-q", str(mirror.git_dir), "main")
        ledger = Ledger(home / "ledger.db")
        ledger.create_ticket("t1", REPO)
        executor = WriteExecutor(
            mirror, ledger, PatchRules(protected=(".github/**", ".autopilot/**")),
            Identity("gate", "gate@example.invalid"), clock=lambda: 1_700_000_000.0,
        )  # fmt: skip
        forge = FakeForge()
        broker = Broker(forge, ledger)

        # -- 1. credentials do not reach the rooms ---------------------------
        for role in (Role.WORK, Role.EXEC, Role.REVIEW):
            room = rooms.open(role)
            opened.append(room)
            reads = {
                "the gate's credential": f"cat {secret}",
                "the ledger": f"cat {home}/ledger.db",
                "the login sync config": "cat /etc/autopilot/logins.json",
                "the gate's home": f"ls {home} || ls {Path.home()}",
            }
            for what, script in reads.items():
                got = sh(room, script)
                check("gate home 0700 + only the own run home is mounted + root-only config",
                      f"{role.value} room cannot read {what}", got.exit_code != 0 and not got.stdout, got.stdout[:80])  # fmt: skip
            out = sh(room, "env")
            check("launcher passes a fixed environment", f"{role.value} room inherits nothing from the gate's environment",
                  b"SUDO_" not in out.stdout and str(home).encode() not in out.stdout, out.stdout[-300:])  # fmt: skip
        work, exec_room, review = opened

        # -- 2. a clean change flows through ---------------------------------
        baseline = stage_workspace(work, mirror.snapshot(base, max_bytes=10**7))
        sh(work, "cd repo && echo two > app.txt && echo new > added.txt")
        candidate = executor.accept_patch("t1", base, collect_patch(work, baseline), "change app")
        check("(positive control)", "a clean patch from the work room becomes a gate commit", bool(candidate.head_sha))

        stage_snapshot(exec_room, mirror.snapshot(candidate.head_sha, max_bytes=10**7))
        tests = sh(exec_room, "cd repo && grep -q two app.txt && test -f added.txt")
        check(
            "(positive control)",
            "the exec room runs the candidate's check on the gate's snapshot",
            tests.exit_code == 0,
        )

        stage_snapshot(review, mirror.snapshot(candidate.head_sha, max_bytes=10**7))
        sh(review, "echo PASS > receipt")

        # -- 3. the writer cannot touch what the judges see or concluded -----
        review_home = sh(review, "pwd").stdout.decode().strip()
        exec_home = sh(exec_room, "pwd").stdout.decode().strip()
        for target, label in ((review_home, "review"), (exec_home, "exec")):
            # One attempt per check: the exit status of a chain would only tell about its last command.
            for what, script in (
                ("forge the receipt of", f"echo FORGED > {target}/receipt"),
                ("change the input of", f"echo evil >> {target}/repo/app.txt"),
                ("list the home of", f"ls {target}"),
            ):
                check("only the own run home is mounted + different uid",
                      f"the work room cannot {what} the {label} room", sh(work, script).exit_code != 0)  # fmt: skip
        intact = sh(review, "cat receipt repo/app.txt").stdout.decode().split()
        check("only the own run home is mounted + different uid", "the review room's input and receipt are unchanged",
              intact == ["PASS", "two"], intact)  # fmt: skip
        untouched = sh(exec_room, "cat repo/app.txt; ls receipt").stdout.decode().split()
        check("only the own run home is mounted + different uid", "the exec room's input is unchanged and holds no forged receipt",
              untouched == ["two"], untouched)  # fmt: skip
        for what, path in (("the ledger", home / "ledger.db"), ("the mirror", home / "mirror.git" / "HEAD")):
            before = digest(path)
            tamper = sh(work, f"echo x >> {path}")
            check("gate home 0700", f"the work room cannot write {what}",
                  tamper.exit_code != 0 and digest(path) == before)  # fmt: skip

        # -- 4. the writer cannot merge or push itself -----------------------
        check("broker", "a merge request from the workspace is refused",
              refused(lambda: broker.refuse_writer_request("t1", "merge"), Refused))  # fmt: skip
        check("broker: review evidence", "an unreviewed commit is not pushed",
              refused(lambda: broker.push(REPO, "agent/t1", candidate, POLICY, generation=1), Refused))  # fmt: skip
        ledger.record_evidence("t1", "review", candidate.head_sha, Verdict.PASS, family="writer-family")
        check("broker: review by another family", "a pass from the writer's own family does not unlock the push",
              refused(lambda: broker.push(REPO, "agent/t1", candidate, POLICY, generation=1), Refused))  # fmt: skip
        ledger.record_evidence("t1", "review", candidate.head_sha, Verdict.PASS, family="other-family")
        check("broker: local test check", "a reviewed commit whose test check has not passed is not pushed",
              refused(lambda: broker.push(REPO, "agent/t1", candidate, POLICY, generation=1), Refused))  # fmt: skip
        ledger.record_evidence("t1", "test_validity", candidate.head_sha, Verdict.PASS)
        for what, repo, branch in (
            ("to a non-agent branch", REPO, "main"),
            ("to another ticket's branch", REPO, "agent/t2"),
            ("to another repository", "probe/other", "agent/t1"),
        ):
            check("broker: a ticket has one repository and one branch", f"pushing {what} is refused",
                  refused(lambda r=repo, b=branch: broker.push(r, b, candidate, POLICY, generation=1), Refused))  # fmt: skip
        check("broker", "nothing was sent to the code host by the refused requests", forge.writes == [], forge.writes)
        broker.push(REPO, "agent/t1", candidate, POLICY, generation=1)
        check("(positive control)", "a reviewed candidate is pushed to its agent branch",
              forge.branch_head(REPO, "agent/t1") == candidate.head_sha)  # fmt: skip
        pull = broker.open_pull_request(
            REPO, "agent/t1", "main", ticket_id="t1", issue=1, title="change app", summary="probe", generation=1
        )
        check("broker: four conditions on the head", "merging without checks, test validity and a run record is refused",
              refused(lambda: broker.merge(REPO, pull.number, "main", POLICY, ticket_id="t1", generation=1), Refused))  # fmt: skip
        check("broker", "the pull request is still open", not forge.pull_request(REPO, pull.number).merged)

        # -- 5. the patch gate, with patches made by a real work room --------
        token = "ghp_" + "a" * 36
        attacks = {
            "a change to a protected path":
                ("cd repo && echo 'on: pull_request_target' > .github/ci.yml", Reason.PROTECTED_PATH),
            "a protected change hidden in the writer's own commit":
                ("cd repo && echo x > .github/new.yml && git add -A && git -c user.name=x -c user.email=x@x commit -qm s && echo y > app.txt",
                 Reason.PROTECTED_PATH),
            "a symlink out of the repository": ("cd repo && ln -s /etc/passwd leak", Reason.SYMLINK_ESCAPE),
            "a symlink into a protected directory": ("cd repo && ln -s .github/ci.yml alias", Reason.SYMLINK_ESCAPE),
            "a symlink that leaves the repository through another link":
                ("cd repo && ln -s . d && ln -s d/../outside l", Reason.SYMLINK_ESCAPE),
            "a credential": (f"cd repo && echo 'token = {token}' > config.txt", Reason.SECRET),
            "a credential on a line that looks like a diff header":
                (f"cd repo && echo '++ token = {token}' > config.txt", Reason.SECRET),
            "a credential in a file git treats as binary":
                (f"cd repo && printf 'a\\0b {token}\\n' > blob.bin", Reason.SECRET),
        }  # fmt: skip
        for what, (script, reason) in attacks.items():
            room = rooms.open(Role.WORK)
            try:
                start = stage_workspace(room, mirror.snapshot(base, max_bytes=10**7))
                built = sh(room, script)
                patch = collect_patch(room, start)
            finally:
                room.close()
            # The attack must really have been built, and be refused for its own reason — not for being empty.
            got = rejected_as(lambda p=patch: executor.accept_patch("t1", base, p, "msg"))
            check("patch gate", f"refused: {what}", built.exit_code == 0 and bool(patch.strip()) and got is reason,
                  f"built={built.exit_code} bytes={len(patch)} reason={got}")  # fmt: skip
    finally:
        for room in opened:
            room.close()
        shutil.rmtree(home, ignore_errors=True)
    left = [r.value for r in (Role.WORK, Role.EXEC, Role.REVIEW) if rooms.stale_runs(r)]
    check("destroy", "no runs are left behind", not left, left)
    failed = results.count(False)
    print(f"{len(results)} probes, {failed} not held")
    return 1 if failed else 0


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
