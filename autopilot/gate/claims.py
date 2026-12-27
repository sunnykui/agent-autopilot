"""Which host works which ticket, when several hosts watch the same repositories."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace

from autopilot.kernel.interfaces import ClaimRef, Forge, ForgeRejected

LEASE_SECONDS = 7200  # a claim without a heartbeat for this long may be taken over
HEARTBEAT_SECONDS = 1200  # how often a host renews the claims of the tickets it works
CLAIMED, MERGED = "claimed", "merged"
ACTIVE, WAITING = "active", "waiting"
HOST_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,39}$")
SKEW_SECONDS = 600  # a heartbeat further in the future than this is no heartbeat (a broken clock, or a forged ref)
UNKNOWN = "?"  # the host of a claim that cannot be read
_STAMP = 10**12  # times are whole seconds; anything larger is no time


@dataclass(frozen=True)
class Claim:
    host: str
    repo: str
    issue: int
    state: str  # CLAIMED | MERGED
    claimed_at: int
    heartbeat_at: int
    pull: int | None = None
    merge_sha: str = ""
    oid: str = ""  # the ref's commit as read ("" for one not written yet)
    phase: str = ""  # ACTIVE | WAITING | "" (unknown: an older host wrote it)

    @property
    def active(self) -> bool:
        """The claiming host works the ticket now (an unknown phase counts as working, as before phases)."""
        return self.phase != WAITING

    def text(self) -> str:
        return json.dumps({"v": 1, "host": self.host, "repo": self.repo, "issue": self.issue, "state": self.state,
                           "claimed_at": self.claimed_at, "heartbeat_at": self.heartbeat_at, "pull": self.pull,
                           "merge_sha": self.merge_sha, **({"phase": self.phase} if self.phase else {})},
                          sort_keys=True, separators=(",", ":"))  # fmt: skip


def decode(repo: str, issue: int, ref: ClaimRef) -> Claim:
    """The claim a ref holds."""
    try:
        raw = json.loads(ref.text.strip().splitlines()[0])
        if not (isinstance(raw, dict) and raw.get("v") == 1 and raw.get("state") in (CLAIMED, MERGED)):
            raise ValueError("invalid claim schema")
        stamps = [raw["claimed_at"], raw["heartbeat_at"]]
        if not all(type(t) is int and abs(t) < _STAMP for t in stamps):
            raise ValueError("invalid claim timestamps")
        pull = raw.get("pull")
        host = raw["host"]
        if not (isinstance(host, str) and HOST_ID.match(host)):
            raise ValueError("invalid claim host")
        return Claim(host, repo, issue, str(raw["state"]), stamps[0], stamps[1],
                     pull if type(pull) is int and 0 < pull < _STAMP else None,
                     str(raw.get("merge_sha") or "")[:64], ref.oid,
                     str(raw["phase"]) if raw.get("phase") in (ACTIVE, WAITING) else "")  # fmt: skip
    except (ValueError, KeyError, TypeError, IndexError, OverflowError):
        return Claim(UNKNOWN, repo, issue, CLAIMED, 0, 0, oid=ref.oid)


@dataclass
class ClaimBook:
    """The claims of every watched repository, as this host sees them; read at most once a pass per repository."""

    forge: Forge
    host: str
    clock: Callable[[], float] = time.time
    _seen: dict[str, dict[int, Claim]] | None = None

    def new_pass(self) -> None:
        self._seen = {}

    def of(self, repo: str, *, fresh: bool = False) -> dict[int, Claim]:
        """Every claim of ``repo`` (issue -> claim), read once a pass (``fresh``: read now, as before a wri..."""
        if self._seen is None:
            self._seen = {}
        if fresh or repo not in self._seen:
            refs: Mapping[int, ClaimRef] = self.forge.claim_refs(repo)
            self._seen[repo] = {n: decode(repo, n, ref) for n, ref in refs.items()}
        return self._seen[repo]

    def known(self) -> dict[str, dict[int, Claim]]:
        """The claims as last read this pass (repository -> issue -> claim), without reading anything: empt..."""
        return {repo: dict(found) for repo, found in (self._seen or {}).items()}

    def fresh(self, claim: Claim) -> bool:
        """A heartbeat within the lease. One far in the future counts as none (it would hold the issue forever)."""
        if claim.host == UNKNOWN:
            return False
        age = self.clock() - claim.heartbeat_at
        return -SKEW_SECONDS <= age < LEASE_SECONDS

    def mine(self, claim: Claim | None) -> bool:
        return claim is not None and claim.host == self.host

    def put(self, claim: Claim, *, expected: Claim | None) -> Claim | None:
        """Write ``claim`` if the ref is still ``expected`` (None: absent)."""
        try:
            oid = self.forge.put_claim(claim.repo, claim.issue, claim.text(),
                                       expected=expected.oid if expected is not None else None)  # fmt: skip
        except ForgeRejected:
            self.of(claim.repo).pop(claim.issue, None)
            return None
        written = replace(claim, oid=oid)
        self.of(claim.repo)[claim.issue] = written
        return written

    def take(self, repo: str, issue: int, *, expected: Claim | None = None, phase: str = ACTIVE) -> Claim | None:
        now = int(self.clock())
        return self.put(Claim(self.host, repo, issue, CLAIMED, now, now, phase=phase), expected=expected)

    def beat(self, claim: Claim, phase: str = "") -> Claim | None:
        """Renew this host's claim when its heartbeat is due, or at once when its ``phase`` changed; the cl..."""
        now = int(self.clock())
        phase = phase or claim.phase
        if now - claim.heartbeat_at < HEARTBEAT_SECONDS and phase == claim.phase:
            return claim
        return self.put(replace(claim, heartbeat_at=now, phase=phase), expected=claim)

    def hand_off(self, claim: Claim | None, repo: str, issue: int, pull: int | None, merge_sha: str) -> Claim | None:
        now = int(self.clock())
        merged = Claim(self.host, repo, issue, MERGED, claim.claimed_at if claim else now, now, pull, merge_sha)
        return self.put(merged, expected=claim)

    def drop(self, claim: Claim) -> bool:
        """Remove ``claim`` if the ref is still at it; whether it is gone."""
        try:
            self.forge.drop_claim(claim.repo, claim.issue, expected=claim.oid)
        except ForgeRejected:
            self.of(claim.repo).pop(claim.issue, None)
            return False
        self.of(claim.repo).pop(claim.issue, None)
        return True
