"""The broker: every write to the code host goes through here (SPEC §4.1, §4.3, §5.1).

* Only ``agent/`` branches are pushed, and only commits that passed the patch
  gate and the required independent reviews.
* Merging is decided by the gate from evidence bound to the head commit; a
  merge request coming from the workspace is refused and logged.
* Every write is an intent first, handed to the sender exactly once, and a
  result afterwards. If the outcome is unknown, nothing is sent again until
  reconciliation against the code host has settled it.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from autopilot.gate.executor import PATCH_GATE, Candidate
from autopilot.gate.text import closing_keyword, marker_of, with_marker
from autopilot.kernel.interfaces import Forge, ForgeRejected, ForgeTemporaryError, PullRequest
from autopilot.kernel.ledger import EventKind, Intent, IntentStatus, Ledger, Verdict

BRANCH = re.compile(r"^agent/[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
REVIEW, CHECKS, TEST_VALIDITY, RUN_RECORD = "review", "checks", "test_validity", "run_record"
ABSENT = "absent"


class Refused(Exception):
    """The broker will not do this. Nothing was sent."""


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


class Broker:
    def __init__(self, forge: Forge, ledger: Ledger, *, max_reconcile_tries: int = 5) -> None:
        self._forge, self._ledger, self._max_tries = forge, ledger, max_reconcile_tries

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
        passed = self._ledger.review_families_passed(ticket_id, head_sha)
        if len(passed) < policy.required_families or not passed - {policy.writer_family}:
            raise Refused(
                f"needs {policy.required_families} passed review(s), one from a family other than the writer's;"
                f" has: {sorted(passed) or 'none'}"
            )

    # -- writes -----------------------------------------------------------

    def push(self, repo: str, branch: str, candidate: Candidate, policy: ReviewPolicy, *, generation: int) -> None:
        if not BRANCH.match(branch):
            raise Refused(f"only agent/ branches are pushed, not {branch!r}")
        self._require_reviews(candidate.ticket_id, candidate.head_sha, policy)
        current = self._forge.branch_head(repo, branch)
        if current == candidate.head_sha:
            return
        op_id = self._ledger.prepare_intent(
            "push",
            f"{repo}:{branch}",
            generation=generation,
            precondition=current or ABSENT,
            ticket_id=candidate.ticket_id,
            detail={"repo": repo, "branch": branch, "sha": candidate.head_sha},
        )
        self._send(op_id, lambda: self._forge.push(repo, branch, candidate.head_sha, expected_head=current))
        self._ledger.complete_intent(op_id, {"head": candidate.head_sha})

    def open_pull_request(
        self, repo: str, branch: str, base_branch: str, *, ticket_id: str, issue: int, title: str, summary: str,
        generation: int,
    ) -> PullRequest:  # fmt: skip
        body = f"{summary.rstrip()}\n\nRefs #{issue}"
        if closing_keyword(title) or closing_keyword(body):
            raise Refused("pull request text must not contain an issue-closing keyword")
        if not BRANCH.match(branch):
            raise Refused(f"only agent/ branches get pull requests, not {branch!r}")
        existing = self._forge.find_pull_request(repo, branch)
        if existing is not None:
            return existing
        op_id = self._ledger.prepare_intent(
            "open_pr",
            f"{repo}:{branch}",
            generation=generation,
            ticket_id=ticket_id,
            detail={"repo": repo, "branch": branch},
        )
        pull = self._send(op_id, lambda: self._forge.open_pull_request(repo, branch, base_branch, title, body))
        self._ledger.complete_intent(op_id, {"number": pull.number})
        return pull

    def comment(self, repo: str, number: int, body: str, *, ticket_id: str, generation: int) -> None:
        if closing_keyword(body):
            raise Refused("comment text must not contain an issue-closing keyword")
        op_id = self._ledger.prepare_intent(
            "comment",
            f"{repo}#{number}",
            generation=generation,
            ticket_id=ticket_id,
            detail={"repo": repo, "number": number},
        )
        self._send(op_id, lambda: self._forge.comment(repo, number, with_marker(body, op_id)))
        self._ledger.complete_intent(op_id, {})

    def merge(self, repo: str, pull: PullRequest, policy: ReviewPolicy, *, ticket_id: str, generation: int) -> str:
        """Merge when all four conditions hold on exactly this head (SPEC §5.1)."""
        head = pull.head_sha
        self._require_reviews(ticket_id, head, policy)
        evidence = self._ledger.latest_evidence(ticket_id, head)
        missing = [
            kind for kind in (CHECKS, TEST_VALIDITY, RUN_RECORD) if evidence.get((kind, None)) is not Verdict.PASS
        ]
        if missing:
            raise Refused(f"evidence missing or not passed on {head}: {', '.join(missing)}")
        op_id = self._ledger.prepare_intent(
            "merge",
            f"{repo}#{pull.number}",
            generation=generation,
            precondition=head,
            ticket_id=ticket_id,
            detail={"repo": repo, "number": pull.number, "branch": pull.head_branch},
        )
        merge_sha = self._send(op_id, lambda: self._forge.merge(repo, pull.number, expected_head=head))
        self._ledger.complete_intent(op_id, {"merge_sha": merge_sha})
        return merge_sha

    def _send[T](self, op_id: str, action: Callable[[], T]) -> T:
        self._ledger.begin_send(op_id)
        try:
            return action()
        except ForgeRejected as rejected:
            self._ledger.fail_intent(op_id, {"rejected": str(rejected)})
            raise Refused(f"the code host refused: {rejected}") from rejected
        except ForgeTemporaryError as error:
            raise OutcomeUnknown(op_id) from error

    # -- reconciliation ---------------------------------------------------

    def reconcile(self) -> dict[str, IntentStatus]:
        """Settle every open intent against the code host. Call first after a restart.

        An intent that was never handed to the sender is closed as not executed.
        For the others the code host is asked; if it cannot answer, the intent
        stays open and, after too many attempts, goes to the owner.
        """
        settled: dict[str, IntentStatus] = {}
        for intent in self._ledger.open_intents():
            if intent.status is IntentStatus.PREPARED:
                self._ledger.fail_intent(intent.op_id, {"reason": "never sent"})
                settled[intent.op_id] = IntentStatus.FAILED
                continue
            try:
                happened = self._happened(intent)
            except ForgeTemporaryError:
                happened = None
            if happened is None:
                settled[intent.op_id] = self._ledger.reconcile_undecided(intent.op_id, max_tries=self._max_tries)
            elif happened:
                self._ledger.complete_intent(intent.op_id, {"found_on_remote": True})
                settled[intent.op_id] = IntentStatus.DONE
            else:
                self._ledger.fail_intent(intent.op_id, {"reason": "not found on remote"})
                settled[intent.op_id] = IntentStatus.FAILED
        return settled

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
            return self._forge.find_pull_request(repo, str(detail["branch"])) is not None
        if intent.kind == "comment":
            number = detail["number"]
            assert isinstance(number, int)
            return any(marker_of(body) == intent.op_id for body in self._forge.comments(repo, number))
        if intent.kind == "merge":
            pull = self._forge.find_pull_request(repo, str(detail["branch"]))
            if pull is None:
                return None
            if pull.merged:
                return True
            return False if pull.head_sha == intent.precondition else None
        return None
