"""Probe the GitHub plugin against the real test repository, as the real gate user:

    sudo -u PREFIX-gate python3 -I - APP_DIR TOKEN_FILE OWNER/REPO < probe_forge.py

Pushes a throw-away branch, opens a pull request, comments, waits for the required check, and
checks that every conditional write refuses a stale precondition. Merges once, into the test
repository's main branch, only after the required check passed.
"""

import shutil
import sys
import tempfile
import time
import uuid
from pathlib import Path

app_dir, token_file, repo = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
sys.path.insert(0, app_dir)

from autopilot.gate.mirror import Identity, Mirror  # noqa: E402
from autopilot.gate.text import marker_of, with_marker  # noqa: E402
from autopilot.kernel.interfaces import CheckState, ForgeRejected  # noqa: E402
from autopilot.plugins.forge_github import GitHubForge  # noqa: E402

results = []


def check(what, held, detail=""):
    results.append(held)
    print(f"{'ok  ' if held else 'FAIL'}  {what}{'  ' + str(detail)[:300] if detail and not held else ''}")


def refused(action):
    try:
        action()
    except ForgeRejected:
        return True
    return False


def main():
    home = Path(tempfile.mkdtemp(prefix="probe-forge.", dir=Path.home()))
    try:
        mirror = Mirror.init(home / "mirror.git")
        forge = GitHubForge(token_file, lambda _: mirror.git_dir)
        base = forge.fetch(repo, "main", mirror.git_dir)
        check("fetch main into the gate's mirror", mirror.resolve(base) == base)
        branch = f"agent/probe-{uuid.uuid4().hex[:8]}"
        name = f"probes/{branch.split('/')[-1]}.txt".encode()
        tree = mirror.apply_patch(
            base,
            b"diff --git a/%s b/%s\nnew file mode 100644\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1 @@\n+probe\n"
            % (name, name, name),
        )
        who = Identity("autopilot", "autopilot@users.noreply.github.com")
        first = mirror.commit(tree, base, "probe: add a file", who, when=int(time.time()))
        second = mirror.commit(tree, first, "probe: second commit", who, when=int(time.time()))

        check("a branch that does not exist reads as absent", forge.branch_head(repo, branch) is None)
        forge.push(repo, branch, first, expected_head=None)
        check("push creates the branch at the commit", forge.branch_head(repo, branch) == first)
        check("push with a stale lease is refused",
              refused(lambda: forge.push(repo, branch, second, expected_head=None)))  # fmt: skip
        check("the refused push changed nothing", forge.branch_head(repo, branch) == first)
        check("a prefix of the branch name is not the branch", forge.branch_head(repo, branch[:-1]) is None)

        pull = forge.open_pull_request(repo, branch, "main", "probe (throw-away)", "Probe of the code-host plugin.\n\nRefs #0")
        check("open a pull request", pull.head_sha == first and pull.base_branch == "main", pull)
        check("a second pull request for the same branch is refused",
              refused(lambda: forge.open_pull_request(repo, branch, "main", "dup", "dup")))  # fmt: skip
        found = forge.find_pull_request(repo, branch)
        check("find it by branch", found is not None and found.number == pull.number, found)

        op = uuid.uuid4().hex
        forge.comment(repo, pull.number, with_marker("probe comment", op))
        check("the comment can be found by its operation id",
              any(marker_of(body) == op for body in forge.comments(repo, pull.number)))  # fmt: skip

        forge.push(repo, branch, second, expected_head=first)
        deadline = time.time() + 600
        state = forge.check_state(repo, second, "main")
        while state is CheckState.PENDING and time.time() < deadline:
            time.sleep(15)
            state = forge.check_state(repo, second, "main")
        check("the required check passes on the new head", state is CheckState.PASSED, state)
        check("an old head's checks do not stand in for the new head",
              forge.check_state(repo, "0" * 40, "main") is CheckState.PENDING)  # fmt: skip

        check("merge with a stale head is refused",
              refused(lambda: forge.merge(repo, pull.number, expected_head=first, expected_base="main")))  # fmt: skip
        check("merge into another target is refused",
              refused(lambda: forge.merge(repo, pull.number, expected_head=second, expected_base="release")))  # fmt: skip
        merged = forge.merge(repo, pull.number, expected_head=second, expected_base="main")
        after = forge.pull_request(repo, pull.number)
        check("merge on the checked head", after is not None and after.merged and len(merged) == 40, after)
        check("history lists the merged pull request",
              any(p.number == pull.number and p.merged for p in forge.pull_requests(repo, branch)))  # fmt: skip
        check("no open pull request is left for the branch", forge.find_pull_request(repo, branch) is None)
        check("merging again is refused",
              refused(lambda: forge.merge(repo, pull.number, expected_head=second, expected_base="main")))  # fmt: skip
    finally:
        shutil.rmtree(home, ignore_errors=True)
    failed = results.count(False)
    print(f"{len(results)} probes, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
