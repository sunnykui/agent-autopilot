"""Which host works which ticket, when several hosts watch the same repositories (SPEC §4.5).

A claim is a ref on the code host, ``refs/autopilot/claims/<issue>``, pointing at a commit without parents over the
empty tree whose message is one line of JSON (``Claim``). Outside ``refs/heads`` and ``refs/tags`` it starts no CI
run and shows nowhere in the code host's pages. Every change is a compare-and-swap on the ref (a push with
``--force-with-lease``), so two hosts that claim one issue at the same moment cannot both win.

- ``claimed``: the host named works the ticket; its heartbeat is renewed every ``HEARTBEAT_SECONDS`` while the
  ticket is not finished there (waiting for the owner included). After ``LEASE_SECONDS`` without one, another host
  may take it over (compare-and-swap on the stale claim), unless a pull request of the ticket is open.
- ``merged``: the host named merged the change and does not run the acceptance; the host that does adopts the
  ticket as merged, accepts it, closes the issue (or fixes it forward), and removes the claim at the end.

A host without ``host_id`` (``[gate]``) reads and writes no claims at all: one host, as before.
"""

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
# What the claiming host is doing with a claimed ticket: working it, or waiting (for the owner or a resource) or out of
# budget. "" in a claim written before hosts said so: read as active.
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
    """The claim a ref holds. One that cannot be read counts as an old claim of an unknown host: never this
    host's, and stale (so it can be taken over by compare-and-swap, never silently overwritten)."""
    try:
        raw = json.loads(ref.text.strip().splitlines()[0])
        assert isinstance(raw, dict) and raw.get("v") == 1 and raw.get("state") in (CLAIMED, MERGED)
        stamps = [raw["claimed_at"], raw["heartbeat_at"]]
        assert all(type(t) is int and abs(t) < _STAMP for t in stamps)
        pull = raw.get("pull")
        host = raw["host"]
        assert isinstance(host, str) and HOST_ID.match(host)
        return Claim(host, repo, issue, str(raw["state"]), stamps[0], stamps[1],
                     pull if type(pull) is int and 0 < pull < _STAMP else None,
                     str(raw.get("merge_sha") or "")[:64], ref.oid,
                     str(raw["phase"]) if raw.get("phase") in (ACTIVE, WAITING) else "")  # fmt: skip
    except (ValueError, KeyError, TypeError, AssertionError, IndexError, OverflowError):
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
        """Every claim of ``repo`` (issue -> claim), read once a pass (``fresh``: read now, as before a write of a
        ticket worker, which lives outside the passes). Raises ``ForgeTemporaryError`` when it cannot be read."""
        if self._seen is None:
            self._seen = {}
        if fresh or repo not in self._seen:
            refs: Mapping[int, ClaimRef] = self.forge.claim_refs(repo)
            self._seen[repo] = {n: decode(repo, n, ref) for n, ref in refs.items()}
        return self._seen[repo]

    def known(self) -> dict[str, dict[int, Claim]]:
        """The claims as last read this pass (repository -> issue -> claim), without reading anything: empty in a
        process that has run no pass (the report then cannot say which claims went stale)."""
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
        """Write ``claim`` if the ref is still ``expected`` (None: absent). The claim written, or None when another
        host changed the ref first (the snapshot then holds nothing for it: read again next pass)."""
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
        """Renew this host's claim when its heartbeat is due, or at once when its ``phase`` changed; the claim as
        it stands after."""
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
