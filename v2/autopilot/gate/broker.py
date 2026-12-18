"""The broker: every write to the code host goes through here (SPEC §4.1, §4.3, §5.1).

* Only a ticket's own ``agent/`` branch in the ticket's own repository is
  pushed, and only commits that passed the patch gate, the local test check
  and the required independent reviews.
* Merging is decided by the gate from evidence bound to the head commit; a
  merge request coming from the workspace is refused and logged.
* Every write is an intent first, handed to the sender exactly once, and a
  result afterwards. If the outcome is unknown, nothing is sent again until
  reconciliation against the code host has settled it. "Not there" is only
  believed once the code host had time to show the write (its reads can lag
  behind its writes).
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from autopilot.gate import checklist
from autopilot.gate.approvals import RULES
from autopilot.gate.executor import APPROVAL, PATCH_GATE, Candidate
from autopilot.gate.text import closing_keyword, marker_of, with_marker
from autopilot.kernel import locks
from autopilot.kernel.interfaces import Forge, ForgeNotMergeable, ForgeRejected, ForgeTemporaryError, PullRequest
from autopilot.kernel.ledger import EventKind, Intent, IntentStatus, Ledger, Verdict
from autopilot.kernel.redact import redact

BRANCH = re.compile(r"agent/[A-Za-z0-9][A-Za-z0-9_-]{0,80}")
REVIEW, CHECKS, TEST_VALIDITY, RUN_RECORD = "review", "checks", "test_validity", "run_record"
PURE_REVERT = "pure_revert"  # the gate checked mechanically that a commit only takes a merged change back out
ABSENT = "absent"
# The intent kinds this broker writes and reconciles; other kinds belong to other writers (delivery).
KINDS = frozenset({"push", "open_pr", "comment", "command", "merge", "close_issue", "reopen_issue", "add_label"})
_SLUG_LENGTH = 60


def branch_of(ticket_id: str) -> str:
    """The one branch a ticket's work is pushed to. Derived, never chosen by a caller."""
    slug = re.sub(r"[^A-Za-z0-9]+", "-", ticket_id).strip("-")
    if slug == ticket_id and len(slug) <= _SLUG_LENGTH:
        return f"agent/{slug}"
    # The readable part lost something (characters or length): a digest of the whole id keeps
    # two different tickets from ever sharing a branch.
    digest = hashlib.sha256(ticket_id.encode("utf-8", "surrogatepass")).hexdigest()[:10]
    return f"agent/{slug[:_SLUG_LENGTH].rstrip('-') or 't'}-{digest}"


def revert_branch_of(ticket_id: str) -> str:
    """The one branch that takes a ticket's merged change back out (SPEC §6.3)."""
    return branch_of(f"revert:{ticket_id}")


class Refused(Exception):
    """The broker will not do this. Nothing was sent."""


class NotMergeable(Refused):
    """The code host would not merge: the branch is out of date or conflicts with its base. The gate brings
    the branch up to date itself (flow ``_sync_base``); this is not a reason to call the owner."""


class MergeHeld(Exception):
    """Merging is stopped in this repository for now (the quality brake, a blocking doctor finding). Nothing was
    sent and nothing is wrong with the change: the caller waits and tries again."""


class OutcomeUnknown(Exception):
    """The write was sent and the result is not known. Reconcile before anything else."""

    def __init__(self, op_id: str) -> None:
        super().__init__(f"outcome of {op_id} is unknown")
        self.op_id = op_id


@dataclass(frozen=True)
class ReviewPolicy:
    """How many model families must have passed an independent review of the head."""

    required_families: int
    writer_family: str
    questions: frozenset[str]  # owner-approved checklist questions every counted review answered (may be empty)
    # Other families whose edits are part of the head (a backup writer took over, a rework by another family):
    # the independent review must come from a family that wrote none of it.
    also_wrote: frozenset[str] = frozenset()
    allow_same_family: bool = False

    def satisfied_by(self, passed: frozenset[str]) -> bool:
        """The one rule for enough reviews: ``required_families`` families passed, one that wrote none of the head
        (or ``required_families`` fresh review(s) when same-family fallback is active for a 1-family ticket)."""
        if self.allow_same_family:
            return len(passed) >= self.required_families
        return len(passed) >= self.required_families and bool(passed - {self.writer_family} - self.also_wrote)


def _one_writer[**P, T](method: Callable[P, T]) -> Callable[P, T]:
    """Hold the broker lock from the remote read before a write until its intent is settled.

    The scheduler and its ticket workers each have a broker; reconciliation (which takes the same lock,
    without waiting) then never settles an intent that a live process is still sending.
    """

    @functools.wraps(method)
    def locked(*args: P.args, **kwargs: P.kwargs) -> T:
        broker = args[0]
        assert isinstance(broker, Broker)
        with broker._writing():
            return method(*args, **kwargs)

    return locked


class Broker:
    def __init__(
        self, forge: Forge, ledger: Ledger, *, max_reconcile_tries: int = 5, settle_seconds: float = 60.0,
        merge_stop: Callable[[str], str] = lambda repo: "",
    ) -> None:  # fmt: skip
        self._forge, self._ledger, self._max_tries = forge, ledger, max_reconcile_tries
        # Why merging in a repository is stopped ("" = free); read again right before each merge is sent.
        self.merge_stop = merge_stop
        self._settle = settle_seconds
        self._depth = 0  # writes nested in this broker already hold the lock

    @contextlib.contextmanager
    def _writing(self, *, wait: float | None = None) -> Iterator[None]:
        if self._depth:
            self._depth += 1
            try:
                yield
            finally:
                self._depth -= 1
            return
        with locks.held(self._ledger.lock_path("broker"), wait=wait):
            self._depth = 1
            try:
                yield
            finally:
                self._depth = 0

    # -- requests from the workspace --------------------------------------

    def refuse_writer_request(self, ticket_id: str, kind: str) -> None:
        """Writers do not merge, push or approve; such requests only leave a trace."""
        self._ledger.record(
            EventKind.GATE_DECISION, ticket_id, {"gate": "broker", "decision": "rejected", "request": kind}
        )
        raise Refused(f"the workspace may not request: {kind}")

    # -- evidence ---------------------------------------------------------

    def _require_reviews(self, ticket_id: str, head_sha: str, policy: ReviewPolicy) -> None:
        evidence = self._ledger.latest_evidence(ticket_id, head_sha)
        if evidence.get((PATCH_GATE, None)) is not Verdict.PASS:
            raise Refused("this commit did not come through the patch gate")
        failed = checklist.families_failed(self._ledger, ticket_id, head_sha)
        if failed:
            raise Refused(f"unresolved blocking review on {head_sha[:12]} from: {', '.join(sorted(failed))}")
        passed = checklist.families_passed(self._ledger, ticket_id, head_sha, policy.questions)
        if not policy.satisfied_by(passed):
            raise Refused(
                f"needs {policy.required_families} passed review(s), one from a family other than the writer's;"
                f" has: {sorted(passed) or 'none'}"
            )

    def _require_approved(
        self, ticket_id: str, head_sha: str, categories: tuple[str, ...] | None = None, *, into: str | None = None
    ) -> None:
        """A head marked as needing the owner's approval (of ``categories``; ``None``: any) goes nowhere until
        the owner's signed approval of exactly that head is recorded (SPEC §3); merging ``into`` a branch also
        needs the approval to have named that branch."""
        latest: dict[str, dict[str, object]] = {}
        for event in self._ledger.events(kind=EventKind.EVIDENCE, ticket_id=ticket_id):
            payload = event.payload
            if payload.get("kind") == APPROVAL and payload.get("head_sha") == head_sha:
                latest[str(payload.get("family"))] = payload
        blocked = []
        for family, payload in sorted(latest.items()):
            if categories is not None and family not in categories:
                continue
            if payload.get("verdict") != Verdict.PASS.value:
                blocked.append(family)
            elif into is not None and payload.get("target") != into:
                blocked.append(f"{family}, approved for {payload.get('target')!r}")
        if blocked:
            raise Refused(f"{head_sha} needs the owner's signed approval ({'; '.join(blocked)})")

    def _require_repo(self, ticket_id: str, repo: str) -> None:
        if self._ledger.ticket_repo(ticket_id) != repo:
            raise Refused(f"ticket {ticket_id} does not belong to {repo}")

    def _require_target(self, ticket_id: str, repo: str, branch: str, *, revert: bool = False) -> None:
        """Evidence belongs to a ticket; a ticket has exactly one repository, one work branch and one
        revert branch."""
        own = revert_branch_of(ticket_id) if revert else branch_of(ticket_id)
        if not BRANCH.fullmatch(branch) or branch != own:
            raise Refused(f"ticket {ticket_id} is only written to {own}, not {branch!r}")
        self._require_repo(ticket_id, repo)

    def _require_passed(self, ticket_id: str, head_sha: str, kinds: tuple[str, ...]) -> None:
        evidence = self._ledger.latest_evidence(ticket_id, head_sha)
        missing = [kind for kind in kinds if evidence.get((kind, None)) is not Verdict.PASS]
        if missing:
            raise Refused(f"evidence missing or not passed on {head_sha}: {', '.join(missing)}")

    # -- writes -----------------------------------------------------------

    @_one_writer
    def push(self, repo: str, branch: str, candidate: Candidate, policy: ReviewPolicy, *, generation: int) -> None:
        """Push a candidate that passed the patch gate, the local test check and the reviews (SPEC §4.1)."""
        self._require_target(candidate.ticket_id, repo, branch)
        self._require_reviews(candidate.ticket_id, candidate.head_sha, policy)
        self._require_passed(candidate.ticket_id, candidate.head_sha, (TEST_VALIDITY,))
        # A rule change is not even pushed unapproved: CI on the branch would already run changed workflows.
        self._require_approved(candidate.ticket_id, candidate.head_sha, (RULES,))
        target = f"{repo}:{branch}"
        current = self._forge.branch_head(repo, branch)
        if current == candidate.head_sha:
            return
        ours = self._ledger.last_pushed(candidate.ticket_id, target)
        adopted_head = str(self._ledger.facts(candidate.ticket_id).get("adopted_branch_head") or "")
        if current is not None and current != adopted_head:
            if ours is not None and current != ours:
                raise Refused(
                    f"branch {branch} moved outside the gate ({current[:12]} != {ours[:12]}); refusing to overwrite"
                )
            if ours is None:
                existing_pr = self._forge.find_pull_request(repo, branch)
                if existing_pr is not None:
                    raise Refused(
                        f"branch {branch} already has open pull request #{existing_pr.number} at {current[:12]}"
                    )
        expected = None if current is None else (ours if ours == current else current)
        op_id = self._ledger.prepare_intent(
            "push",
            target,
            generation=generation,
            precondition=expected or ABSENT,
            ticket_id=candidate.ticket_id,
            detail={"repo": repo, "branch": branch, "sha": candidate.head_sha},
        )
        self._send(op_id, lambda: self._forge.push(repo, branch, candidate.head_sha, expected_head=expected))
        self._ledger.complete_intent(op_id, {"head": candidate.head_sha})

    @_one_writer
    def push_revert(self, repo: str, ticket_id: str, sha: str, *, generation: int) -> None:
        """Push a commit the gate checked to be a pure revert of the ticket's merge (SPEC §6.3: light gate)."""
        branch = revert_branch_of(ticket_id)
        self._require_repo(ticket_id, repo)
        self._require_passed(ticket_id, sha, (PURE_REVERT,))
        current = self._forge.branch_head(repo, branch)
        if current == sha:
            return
        op_id = self._ledger.prepare_intent(
            "push", f"{repo}:{branch}", generation=generation, precondition=current or ABSENT, ticket_id=ticket_id,
            detail={"repo": repo, "branch": branch, "sha": sha},
        )  # fmt: skip
        self._send(op_id, lambda: self._forge.push(repo, branch, sha, expected_head=current))
        self._ledger.complete_intent(op_id, {"head": sha})

    @_one_writer
    def merge_revert(self, repo: str, number: int, base_branch: str, *, ticket_id: str, generation: int) -> str:
        """Merge a revert: required checks green and the pure-revert check, both on the head shown now."""
        pull = self._forge.pull_request(repo, number)
        if pull is None or pull.merged:
            raise Refused(f"{repo}#{number} is not an open pull request")
        self._require_target(ticket_id, repo, pull.head_branch, revert=True)
        if pull.base_branch != base_branch:
            raise Refused(f"{repo}#{number} goes into {pull.base_branch!r}, not {base_branch!r}")
        head = pull.head_sha
        self._require_passed(ticket_id, head, (PURE_REVERT, CHECKS))
        op_id = self._ledger.prepare_intent(
            "merge", f"{repo}#{number}", generation=generation, precondition=head, ticket_id=ticket_id,
            detail={"repo": repo, "number": number, "branch": pull.head_branch},
        )  # fmt: skip
        merge_sha = self._send(
            op_id, lambda: self._forge.merge(repo, number, expected_head=head, expected_base=base_branch)
        )
        self._ledger.complete_intent(op_id, {"merge_sha": merge_sha})
        return merge_sha

    @_one_writer
    def open_pull_request(
        self, repo: str, branch: str, base_branch: str, *, ticket_id: str, issue: int, title: str, summary: str,
        generation: int, revert: bool = False, refresh_body: bool = False,
    ) -> PullRequest:  # fmt: skip
        title, body = redact(title), f"{redact(summary).rstrip()}\n\nRefs #{issue}"
        if closing_keyword(title) or closing_keyword(body):
            raise Refused("pull request text must not contain an issue-closing keyword")
        self._require_target(ticket_id, repo, branch, revert=revert)
        existing = self._forge.find_pull_request(repo, branch)
        if existing is not None:
            if existing.base_branch != base_branch:
                raise Refused(f"{branch} already has a pull request into {existing.base_branch!r}")
            # The open request keeps the text of an earlier candidate: an idempotent overwrite. An edit starts another
            # round of the repository's workflows on the same head, which cancels the round of the push and can
            # leave a failed summary check behind, so the text the request already has is not written again (only
            # the body is ever rewritten; the title stays the one it was opened with).
            if refresh_body and existing.body != body:
                try:
                    self._forge.update_pull_request(repo, existing.number, body)
                except ForgeRejected as rejected:
                    raise Refused(f"the code host refused: {rejected}") from rejected
            return existing
        op_id = self._ledger.prepare_intent(
            "open_pr",
            f"{repo}:{branch}",
            generation=generation,
            ticket_id=ticket_id,
            # Pull requests this branch already had: reconciliation looks for one that is not among them.
            detail={
                "repo": repo,
                "branch": branch,
                "base": base_branch,
                "known": [pull.number for pull in self._forge.pull_requests(repo, branch)],
            },
        )
        pull = self._send(op_id, lambda: self._forge.open_pull_request(repo, branch, base_branch, title, body))
        self._ledger.complete_intent(op_id, {"number": pull.number})
        return pull

    @_one_writer
    def comment(self, repo: str, number: int, body: str, *, ticket_id: str, generation: int) -> None:
        body = redact(body)
        if closing_keyword(body):
            raise Refused("comment text must not contain an issue-closing keyword")
        self._require_repo(ticket_id, repo)
        op_id = self._ledger.prepare_intent(
            "comment",
            f"{repo}#{number}",
            generation=generation,
            ticket_id=ticket_id,
            detail={"repo": repo, "number": number},
        )
        self._send(op_id, lambda: self._forge.comment(repo, number, with_marker(body, op_id)))
        self._ledger.complete_intent(op_id, {})

    @_one_writer
    def command(self, repo: str, number: int, text: str, *, ticket_id: str, generation: int) -> None:
        """A comment the code host reads as a command (a workflow that matches its whole text, such as a release
        word): sent exactly as given, without the gate's marker. Reconciliation counts the comments with exactly
        this text: more than before the send means it was sent."""
        text = text.strip()
        if not text or redact(text) != text or closing_keyword(text):
            raise Refused("a command comment is plain text with no secret and no issue-closing keyword")
        self._require_repo(ticket_id, repo)
        before = sum(1 for body in self._forge.comments(repo, number) if body.strip() == text)
        op_id = self._ledger.prepare_intent(
            "command",
            f"{repo}#{number}",
            generation=generation,
            ticket_id=ticket_id,
            detail={"repo": repo, "number": number, "text": text, "before": before},
        )
        self._send(op_id, lambda: self._forge.comment(repo, number, text))
        self._ledger.complete_intent(op_id, {})

    @_one_writer
    def merge(
        self, repo: str, number: int, base_branch: str, policy: ReviewPolicy, *, ticket_id: str, generation: int
    ) -> str:
        """Merge when all four conditions hold on exactly the head the code host shows (SPEC §5.1).

        The pull request is looked up by number; what a caller believes about
        its head or branches is not used.
        """
        pull = self._forge.pull_request(repo, number)
        if pull is None or pull.merged:
            raise Refused(f"{repo}#{number} is not an open pull request")
        self._require_target(ticket_id, repo, pull.head_branch)
        if pull.base_branch != base_branch:
            raise Refused(f"{repo}#{number} goes into {pull.base_branch!r}, not {base_branch!r}")
        head = pull.head_sha
        self._require_reviews(ticket_id, head, policy)
        self._require_passed(ticket_id, head, (CHECKS, TEST_VALIDITY, RUN_RECORD))
        self._require_approved(ticket_id, head, into=base_branch)
        stopped = self.merge_stop(repo)  # last look before sending, so a brake that closed meanwhile is honoured
        if stopped:
            raise MergeHeld(stopped)
        op_id = self._ledger.prepare_intent(
            "merge",
            f"{repo}#{number}",
            generation=generation,
            precondition=head,
            ticket_id=ticket_id,
            detail={"repo": repo, "number": number, "branch": pull.head_branch},
        )
        merge_sha = self._send(
            op_id, lambda: self._forge.merge(repo, number, expected_head=head, expected_base=base_branch)
        )
        self._ledger.complete_intent(op_id, {"merge_sha": merge_sha})
        return merge_sha

    def _send[T](self, op_id: str, action: Callable[[], T]) -> T:
        self._ledger.begin_send(op_id)
        try:
            return action()
        except ForgeRejected as rejected:
            self._ledger.fail_intent(op_id, {"rejected": str(rejected)})
            if isinstance(rejected, ForgeNotMergeable):
                raise NotMergeable(f"the code host will not merge: {rejected}") from rejected
            raise Refused(f"the code host refused: {rejected}") from rejected
        except ForgeTemporaryError as error:
            raise OutcomeUnknown(op_id) from error

    # -- reconciliation ---------------------------------------------------

    def reconcile(self) -> dict[str, IntentStatus]:
        """Settle every open intent against the code host. Call first after a restart.

        An intent that was never handed to the sender is closed as not executed.
        For the others the code host is asked; if it cannot answer, the intent
        stays open and, after too many attempts, goes to the owner. An answer
        of "not there" shortly after sending is not believed yet: the intent is
        left as it is, without using up an attempt.
        """
        try:
            with self._writing(wait=0):  # a write in flight elsewhere: settle on a later pass
                return self._reconcile()
        except locks.Busy:
            return {}

    def _reconcile(self) -> dict[str, IntentStatus]:
        settled: dict[str, IntentStatus] = {}
        for intent in self._ledger.open_intents():
            if intent.kind not in KINDS:
                continue  # reconciled by whoever wrote it
            if intent.status is IntentStatus.PREPARED:
                self._ledger.fail_intent(intent.op_id, {"reason": "never sent"})
                settled[intent.op_id] = IntentStatus.FAILED
                continue
            found_extra: dict[str, object] = {}
            try:
                happened = self._happened(intent)
                if happened:
                    found_extra = self._found(intent)
            except Exception:  # noqa: BLE001 - one intent that cannot be checked must not block the others
                happened = None
            if happened is None:
                settled[intent.op_id] = self._ledger.reconcile_undecided(intent.op_id, max_tries=self._max_tries)
            elif happened:
                self._ledger.complete_intent(intent.op_id, {"found_on_remote": True, **found_extra})
                settled[intent.op_id] = IntentStatus.DONE
            elif (self._ledger.seconds_since_send(intent.op_id) or 0.0) < self._settle:
                settled[intent.op_id] = intent.status
            else:
                self._ledger.fail_intent(intent.op_id, {"reason": "not found on remote"})
                settled[intent.op_id] = IntentStatus.FAILED
        return settled

    def _found(self, intent: Intent) -> dict[str, object]:
        """What the remote shows about a write found there, as the sender would have recorded it."""
        if intent.kind != "merge":
            return {}
        detail = self._ledger.intent_detail(intent.op_id)
        number = detail["number"]
        assert isinstance(number, int)
        pull = self._forge.pull_request(str(detail["repo"]), number)
        return {"merge_sha": pull.merge_sha} if pull is not None and pull.merge_sha else {}

    @_one_writer
    def close_issue(self, repo: str, number: int, *, ticket_id: str, generation: int) -> None:
        """Close the ticket's issue. Only the gate closes issues, after production verification (SPEC §4.2)."""
        self._require_repo(ticket_id, repo)
        op_id = self._ledger.prepare_intent(
            "close_issue", f"{repo}#{number}", generation=generation, ticket_id=ticket_id,
            detail={"repo": repo, "number": number},
        )  # fmt: skip
        self._send(op_id, lambda: self._forge.close_issue(repo, number))
        self._ledger.complete_intent(op_id, {})

    @_one_writer
    def reopen_issue(self, repo: str, number: int, *, ticket_id: str, generation: int) -> None:
        """Open the ticket's issue again: its merged change failed the live acceptance after the issue was closed, and
        a closed issue reads as accepted to anyone outside the gate (gate/acceptance.py). Only ever toward more
        visibility: it starts no work by itself (the ticket waits for the owner)."""
        self._require_repo(ticket_id, repo)
        op_id = self._ledger.prepare_intent(
            "reopen_issue", f"{repo}#{number}", generation=generation, ticket_id=ticket_id,
            detail={"repo": repo, "number": number},
        )  # fmt: skip
        self._send(op_id, lambda: self._forge.reopen_issue(repo, number))
        self._ledger.complete_intent(op_id, {})

    @_one_writer
    def add_label(self, repo: str, number: int, label: str, *, ticket_id: str, generation: int) -> None:
        """Put a hold label on the ticket's issue: a label only ever tightens (SPEC §3), and this one keeps the
        intake from claiming the issue again (option autonomy.release_outside_repo)."""
        self._require_repo(ticket_id, repo)
        op_id = self._ledger.prepare_intent(
            "add_label", f"{repo}#{number}", generation=generation, ticket_id=ticket_id,
            detail={"repo": repo, "number": number, "label": label},
        )  # fmt: skip
        self._send(op_id, lambda: self._forge.add_label(repo, number, label))
        self._ledger.complete_intent(op_id, {})

    def _happened(self, intent: Intent) -> bool | None:
        detail = self._ledger.intent_detail(intent.op_id)
        repo = str(detail["repo"])
        if intent.kind == "push":
            head = self._forge.branch_head(repo, str(detail["branch"]))
            if head == detail["sha"]:
                return True
            before = None if intent.precondition == ABSENT else intent.precondition
            # Still at the state seen before the write: it did not happen. Anything else: cannot tell.
            return False if head == before else None
        if intent.kind == "open_pr":
            known = detail["known"]
            assert isinstance(known, list)
            # Any state counts: it may have been merged or closed since.
            fresh = [p for p in self._forge.pull_requests(repo, str(detail["branch"])) if p.number not in known]
            if not fresh:
                return False
            return True if all(p.base_branch == detail["base"] for p in fresh) else None
        if intent.kind == "comment":
            number = detail["number"]
            assert isinstance(number, int)
            return any(marker_of(body) == intent.op_id for body in self._forge.comments(repo, number))
        if intent.kind == "command":
            number, earlier = detail["number"], detail["before"]
            assert isinstance(number, int) and isinstance(earlier, int)
            said = str(detail["text"])
            return sum(1 for body in self._forge.comments(repo, number) if body.strip() == said) > earlier
        if intent.kind == "merge":
            number = detail["number"]
            assert isinstance(number, int)
            pull = self._forge.pull_request(repo, number)
            if pull is None or pull.head_sha != intent.precondition:
                return None  # the head moved, or the pull request is gone: someone has to look
            return pull.merged
        if intent.kind == "close_issue":
            number = detail["number"]
            assert isinstance(number, int)
            return self._forge.issue_closed(repo, number)
        if intent.kind == "reopen_issue":
            number = detail["number"]
            assert isinstance(number, int)
            return not self._forge.issue_closed(repo, number)
        if intent.kind == "add_label":
            number = detail["number"]
            assert isinstance(number, int)
            view = self._forge.issue_view(repo, number)
            if view is None:
                return None
            return str(detail["label"]).casefold() in {name.casefold() for name in view.labels}
        return None
