"""In-memory test doubles for AgentAdapter, IsolationBackend, Notifier, and Forge."""

from __future__ import annotations

import dataclasses
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from autopilot.kernel.interfaces import (
    AgentCapabilities,
    AgentResult,
    Budget,
    CheckState,
    ClaimRef,
    Comment,
    Download,
    EndReason,
    FailedCheck,
    ForgeNotMergeable,
    ForgeRejected,
    ForgeTemporaryError,
    Issue,
    IssueView,
    Notice,
    PullRequest,
    ReviewNote,
    Role,
    RunOutcome,
    Sandbox,
    TaskPackage,
    Usage,
)


@dataclass
class FakeAgent:
    name: str = "fake-agent"
    family: str = "fake-family"
    login: str = ""
    script: str = "true"
    final_text: str = "done"
    detail: str = ""
    end_reason: EndReason = EndReason.COMPLETED
    started: list[TaskPackage] = field(default_factory=list)
    config: str = ""

    def capabilities(self) -> AgentCapabilities:
        return AgentCapabilities(family=self.family, reports_usage=True, read_only_mode=True, config=self.config)

    def run(self, sandbox: Sandbox, task: TaskPackage, budget: Budget) -> AgentResult:
        self.started.append(task)
        if self.login:
            sandbox.login(self.login, min_valid_seconds=int(budget.max_seconds))
        outcome = sandbox.run(
            ["sh", "-c", f'cd "$1" && {self.script}', "sh", task.workdir], timeout_seconds=int(budget.max_seconds)
        )
        usage = Usage(known=True, input_tokens=1, output_tokens=1, cost_usd=0.0, source="fake")
        reason = self.end_reason if outcome.exit_code == 0 else EndReason.CRASHED
        return AgentResult(reason, usage, self.final_text, self.detail)


@dataclass
class FakeSandbox:
    role: Role
    exit_code: int
    commands: list[tuple[str, ...]] = field(default_factory=list)
    closed: bool = False

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout_seconds: int,
        env: Mapping[str, str] | None = None,
        stdin: bytes = b"",
    ) -> RunOutcome:
        if self.closed:
            raise RuntimeError("sandbox is closed")
        self.commands.append(tuple(argv))
        return RunOutcome(self.exit_code, timed_out=False, stdout=stdin, stderr=b"")

    def login(self, name: str, *, min_valid_seconds: int) -> None:
        self.commands.append(("login", name, str(min_valid_seconds)))

    def close(self) -> None:
        self.closed = True


@dataclass
class FakeIsolation:
    name: str = "fake-isolation"
    exit_code: int = 0
    opened: list[FakeSandbox] = field(default_factory=list)

    def open(self, role: Role) -> FakeSandbox:
        sandbox = FakeSandbox(role, self.exit_code)
        self.opened.append(sandbox)
        return sandbox


@dataclass
class FakeNotifier:
    name: str = "fake-notifier"
    sent: list[Notice] = field(default_factory=list)

    def notify(self, notice: Notice) -> None:
        if all(n.dedupe_key != notice.dedupe_key for n in self.sent):
            self.sent.append(notice)


@dataclass
class FakeForge:
    name: str = "fake-forge"
    branches: dict[tuple[str, str], str] = field(default_factory=dict)
    pulls: dict[tuple[str, int], PullRequest] = field(default_factory=dict)
    bodies: dict[tuple[str, int], str] = field(default_factory=dict)
    notes: dict[tuple[str, int], list[str]] = field(default_factory=dict)
    open_issues: dict[str, list[Issue]] = field(default_factory=dict)
    label_error: Exception | None = None
    labelled_by: dict[int, str] = field(default_factory=dict)
    readers: set[str] = field(default_factory=set)
    checks: dict[tuple[str, str], CheckState] = field(default_factory=dict)
    failures: dict[tuple[str, str], list[FailedCheck]] = field(default_factory=dict)
    unstarted: dict[tuple[str, str], tuple[str, ...]] = field(default_factory=dict)
    sources: dict[str, Path] = field(default_factory=dict)
    closed_issues: set[tuple[str, int]] = field(default_factory=set)
    new_issues: list[tuple[str, str, str, str]] = field(default_factory=list)  # (repo, title, body, assignee)
    new_labels: list[tuple[str, ...]] = field(default_factory=list)  # the labels of each of new_issues
    no_issues: bool = False  # the repository takes no issues
    talk: dict[tuple[str, int], list[Comment]] = field(default_factory=dict)
    reviews: dict[tuple[str, int], list[ReviewNote]] = field(default_factory=dict)
    threads: dict[tuple[str, int], IssueView] = field(default_factory=dict)
    files: dict[tuple[str, str, str], str] = field(default_factory=dict)
    blobs: dict[tuple[str, str, str], Download] = field(default_factory=dict)
    uploads: dict[str, Download] = field(default_factory=dict)
    read_error: Exception | None = None
    behind: set[tuple[str, int]] = field(default_factory=set)
    writes: list[str] = field(default_factory=list)
    claims: dict[tuple[str, int], ClaimRef] = field(default_factory=dict)
    claim_error: Exception | None = None
    lesson_refs_store: dict[tuple[str, str], ClaimRef] = field(default_factory=dict)
    memory_refs_store: dict[str, ClaimRef] = field(default_factory=dict)
    blocking_reviews: dict[tuple[str, int, str], list[ReviewNote]] = field(default_factory=dict)
    unresolved_threads: dict[tuple[str, int], list[dict[str, object]]] = field(default_factory=dict)
    resolved_thread_ids: list[str] = field(default_factory=list)
    reruns: list[tuple[str, str]] = field(default_factory=list)
    rerun_count: int = 0
    _claim_seq: int = 0
    _fail: tuple[bool, bool] = (False, False)

    def fail_next(self, *, after_effect: bool) -> None:
        self._fail = (True, after_effect)

    def _write(self, label: str, effect: Callable[[], None]) -> None:
        failing, after_effect = self._fail
        self._fail = (False, False)
        if failing and not after_effect:
            raise ForgeTemporaryError(label)
        effect()
        self.writes.append(label)
        if failing:
            raise ForgeTemporaryError(label)

    def branch_head(self, repo: str, branch: str) -> str | None:
        return self.branches.get((repo, branch))

    def fetch(self, repo: str, branch: str, git_dir: Path) -> str:
        source = self.sources[repo]
        subprocess.run(
            ["git", "--git-dir", str(git_dir), "fetch", "-q", str(source), f"+refs/heads/{branch}:refs/heads/{branch}"],
            check=True,
            capture_output=True,
        )
        head = subprocess.run(
            ["git", "--git-dir", str(git_dir), "rev-parse", f"refs/heads/{branch}"], check=True, capture_output=True
        )
        return head.stdout.decode().strip()

    def issues(self, repo: str, *, assignee: str) -> Sequence[Issue]:
        if self.label_error is not None:
            raise self.label_error
        return tuple(i for i in self.open_issues.get(repo, []) if assignee in i.assignees)

    def held(self, repo: str, number: int, label: str) -> bool:
        if self.label_error is not None:
            raise self.label_error
        issue = next((i for i in self.open_issues.get(repo, []) if i.number == number), None)
        present = {name.casefold() for name in issue.labels} if issue is not None else set()
        return (
            issue is not None and label.casefold() in present and self.labelled_by.get(number, "") not in self.readers
        )

    def check_state(self, repo: str, sha: str, base_branch: str, *, settle: bool = True) -> CheckState:
        return self.checks.get((repo, sha), CheckState.PENDING)

    def failed_checks(self, repo: str, sha: str, base_branch: str) -> Sequence[FailedCheck]:
        return tuple(self.failures.get((repo, sha), ()))

    def unstarted_pr_checks(self, repo: str, sha: str, base_branch: str) -> Sequence[str]:
        return self.unstarted.get((repo, sha), ())

    def push(self, repo: str, branch: str, sha: str, *, expected_head: str | None) -> None:
        if self.branches.get((repo, branch)) != expected_head:
            raise ForgeRejected(f"{branch} is not at {expected_head}")

        def effect() -> None:
            self.branches[(repo, branch)] = sha
            for key, pull in list(self.pulls.items()):
                if key[0] == repo and pull.head_branch == branch and not pull.merged:
                    self.pulls[key] = PullRequest(pull.number, branch, sha, False, pull.base_branch)
                    self.behind.discard(key)

        self._write(f"push {repo} {branch} {sha}", effect)

    def find_pull_request(self, repo: str, head_branch: str) -> PullRequest | None:
        for (owner, _), pull in self.pulls.items():
            if owner == repo and pull.head_branch == head_branch and not pull.merged:
                return dataclasses.replace(pull, body=self.bodies.get((repo, pull.number)))
        return None

    def pull_request(self, repo: str, number: int) -> PullRequest | None:
        return self.pulls.get((repo, number))

    def pull_requests(self, repo: str, head_branch: str) -> Sequence[PullRequest]:
        return tuple(p for (owner, _), p in self.pulls.items() if owner == repo and p.head_branch == head_branch)

    def open_pull_request(self, repo: str, head_branch: str, base_branch: str, title: str, body: str) -> PullRequest:
        head = self.branches.get((repo, head_branch))
        if head is None or self.find_pull_request(repo, head_branch) is not None:
            raise ForgeRejected("no such branch, or a pull request already exists")
        number = len(self.pulls) + 1

        def effect() -> None:
            self.pulls[(repo, number)] = PullRequest(number, head_branch, head, False, base_branch)
            self.bodies[(repo, number)] = body

        self._write(f"open {repo} {head_branch}", effect)
        return self.pulls[(repo, number)]

    def update_pull_request(self, repo: str, number: int, body: str) -> None:
        self._write(f"edit {repo} #{number}", lambda: self.bodies.__setitem__((repo, number), body))

    def rerun_failed_checks(self, repo: str, sha: str) -> int:
        self.reruns.append((repo, sha))
        return self.rerun_count

    def comments(self, repo: str, number: int) -> Sequence[str]:
        return tuple(self.notes.get((repo, number), ()))

    def issue_comments(self, repo: str, number: int) -> Sequence[Comment]:
        if self.read_error is not None:
            raise self.read_error
        own = [Comment("owner", body) for body in self.notes.get((repo, number), ())]
        return (*self.talk.get((repo, number), ()), *own)

    def review_notes(self, repo: str, number: int) -> Sequence[ReviewNote]:
        if self.read_error is not None:
            raise self.read_error
        return tuple(n for n in self.reviews.get((repo, number), ()) if n.author not in self.readers)

    def changes_requested(self, repo: str, number: int, head_sha: str) -> list[ReviewNote]:
        if self.read_error is not None:
            raise self.read_error
        return list(self.blocking_reviews.get((repo, number, head_sha), ()))

    def unresolved_review_threads(self, repo: str, number: int) -> list[dict[str, object]]:
        if self.read_error is not None:
            raise self.read_error
        return [
            t for t in self.unresolved_threads.get((repo, number), ()) if t.get("id") not in self.resolved_thread_ids
        ]

    def resolve_review_threads(self, repo: str, thread_ids: Sequence[str]) -> None:
        del repo
        for tid in thread_ids:
            if tid and tid not in self.resolved_thread_ids:
                self.resolved_thread_ids.append(str(tid))

    def may_write(self, repo: str, actor: str) -> bool:
        if self.read_error is not None:
            raise self.read_error
        return actor not in self.readers

    def issue_view(self, repo: str, number: int) -> IssueView | None:
        if self.read_error is not None:
            raise self.read_error
        if (repo, number) in self.threads:
            return self.threads[(repo, number)]
        issue = next((i for i in self.open_issues.get(repo, []) if i.number == number), None)
        if issue is None:
            return None
        state = "closed" if (repo, number) in self.closed_issues else "open"
        return IssueView(number, issue.title, issue.body, state, False, issue.labels, issue.assignees, issue.author)

    def file_text(self, repo: str, path: str, ref: str, *, max_bytes: int) -> str | None:
        if self.read_error is not None:
            raise self.read_error
        text = self.files.get((repo, path, ref))
        return text if text is not None and len(text.encode()) <= max_bytes else None

    def file_bytes(self, repo: str, path: str, ref: str, *, max_bytes: int) -> Download | None:
        if self.read_error is not None:
            raise self.read_error
        found = self.blobs.get((repo, path, ref))
        return found if found is not None and len(found.data) <= max_bytes else None

    def download(self, url: str, *, max_bytes: int) -> Download | None:
        if self.read_error is not None:
            raise self.read_error
        found = self.uploads.get(url)
        if found is None:
            return None
        return Download(found.content_type, found.data[:max_bytes], len(found.data) > max_bytes)

    def comment(self, repo: str, number: int, body: str) -> None:
        self._write(f"comment {repo} #{number}", lambda: self.notes.setdefault((repo, number), []).append(body))

    def merge(self, repo: str, number: int, *, expected_head: str, expected_base: str) -> str:
        pull = self.pulls.get((repo, number))
        if pull is None or pull.merged or pull.head_sha != expected_head or pull.base_branch != expected_base:
            raise ForgeRejected("pull request is not at the expected head or target")
        if (repo, number) in self.behind:
            raise ForgeNotMergeable(f"PUT merge: 405 Pull Request is not mergeable (#{number})")
        merge_sha = f"merge-of-{expected_head}"
        merged = PullRequest(number, pull.head_branch, pull.head_sha, True, pull.base_branch, merge_sha)
        self._write(f"merge {repo} #{number}", lambda: self.pulls.__setitem__((repo, number), merged))
        return merge_sha

    def close_issue(self, repo: str, number: int) -> None:
        self._write(f"close {repo} #{number}", lambda: self.closed_issues.add((repo, number)))

    def open_issue(self, repo: str, title: str, body: str, assignee: str, labels: Sequence[str] = ()) -> int:
        if self.no_issues:
            raise ForgeRejected("POST issues: 410 Issues are disabled for this repo")
        self._write(f"open issue {repo}", lambda: self.new_issues.append((repo, title, body, assignee)))
        self.new_labels.append(tuple(labels))
        return 9000 + len(self.new_issues)

    def issue_titled(self, repo: str, title: str) -> int | None:
        found = [n for n, issue in enumerate(self.new_issues, 9001) if issue[:2] == (repo, title)]
        return found[-1] if found else None

    def reopen_issue(self, repo: str, number: int) -> None:
        def effect() -> None:
            self.closed_issues.discard((repo, number))
            view = self.threads.get((repo, number))
            if view is not None:
                self.threads[(repo, number)] = dataclasses.replace(view, state="open")

        self._write(f"reopen {repo} #{number}", effect)

    def issue_closed(self, repo: str, number: int) -> bool:
        return (repo, number) in self.closed_issues

    def claim_refs(self, repo: str) -> Mapping[int, ClaimRef]:
        if self.claim_error is not None:
            raise self.claim_error
        return {n: ref for (r, n), ref in self.claims.items() if r == repo}

    def lesson_refs(self, repo: str) -> Mapping[str, ClaimRef]:
        if self.claim_error is not None:
            raise self.claim_error
        return {h: ref for (r, h), ref in self.lesson_refs_store.items() if r == repo}

    def put_lesson_ref(self, repo: str, host: str, text: str, *, expected: str | None) -> str:
        cur = self.lesson_refs_store.get((repo, host))
        if (cur.oid if cur else None) != expected:
            raise ForgeRejected(f"lessons {repo} {host}: lease mismatch")
        self._claim_seq += 1
        oid = f"{self._claim_seq:040x}"
        self._write(
            f"lessons {repo} {host}",
            lambda: self.lesson_refs_store.__setitem__((repo, host), ClaimRef(oid, text)),
        )
        return oid

    def memory_ref(self, repo: str) -> ClaimRef | None:
        if self.claim_error is not None:
            raise self.claim_error
        return self.memory_refs_store.get(repo)

    def put_memory_ref(self, repo: str, text: str, *, expected: str | None) -> str:
        cur = self.memory_refs_store.get(repo)
        if (cur.oid if cur else None) != expected:
            raise ForgeRejected(f"memory {repo}: lease mismatch")
        self._claim_seq += 1
        oid = f"{self._claim_seq:040x}"
        self._write(
            f"memory {repo}",
            lambda: self.memory_refs_store.__setitem__(repo, ClaimRef(oid, text)),
        )
        return oid

    def put_claim(self, repo: str, issue: int, text: str, *, expected: str | None) -> str:
        current = self.claims.get((repo, issue))
        if (current.oid if current is not None else None) != expected:
            raise ForgeRejected(f"refs/autopilot/claims/{issue} is not at {expected}")
        self._claim_seq += 1
        oid = f"{self._claim_seq:040x}"
        self._write(f"claim {repo} #{issue}", lambda: self.claims.__setitem__((repo, issue), ClaimRef(oid, text)))
        return oid

    def drop_claim(self, repo: str, issue: int, *, expected: str) -> None:
        current = self.claims.get((repo, issue))
        if current is None or current.oid != expected:
            raise ForgeRejected(f"refs/autopilot/claims/{issue} is not at {expected}")
        self._write(f"unclaim {repo} #{issue}", lambda: self.claims.__delitem__((repo, issue)))

    def add_label(self, repo: str, number: int, label: str) -> None:
        def effect() -> None:
            issues = self.open_issues.get(repo, [])
            for i, issue in enumerate(issues):
                if issue.number == number:
                    issues[i] = dataclasses.replace(issue, labels=issue.labels | {label})
                    self.labelled_by[number] = "gate"

        self._write(f"label {repo} #{number} {label}", effect)
