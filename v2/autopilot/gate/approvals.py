"""The owner's approval entry on the host (SPEC §3): the only way past the three kinds of stop.

The owner asks the gate for a request (``autopilot approve ask``). It is a short text naming the
category, the repository, the target, exactly what is approved (a commit, a digest, a ticket in a given
state), a random nonce and an expiry. The owner signs that text on another device with their own SSH key
(``ssh-keygen -Y sign -n autopilot-approval``) and hands the signature back (``autopilot approve give``).
The host keeps only public keys, in an OpenSSH ``allowed_signers`` file. A request is good for one use,
before it expires, and only for the subject it names; whoever acts on it checks that the subject still
holds. GitHub comments and labels can never approve anything.
"""

from __future__ import annotations

import os
import secrets
import stat
import subprocess
import tempfile
import time
import unicodedata
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from autopilot.kernel.ledger import EventKind, Ledger

NAMESPACE = "autopilot-approval"
PRINCIPAL = "owner"
LIFETIME_SECONDS = 3600
MAX_SIGNATURE_BYTES = 8192
SSH_KEYGEN = "/usr/bin/ssh-keygen"

IRREVERSIBLE, RULES, UNCONVERGED = "irreversible", "rules", "unconverged"
CATEGORIES = (IRREVERSIBLE, RULES, UNCONVERGED)
# What each action may approve: merging is for the first two kinds, the rest for work that did not converge.
ACTIONS = {
    # Only rule changes: in the first version the owner merges a migration by hand (SPEC §6.4).
    "merge": (RULES,),
    "resume": (UNCONVERGED,),
    "resume-fresh": (UNCONVERGED,),
    "release": (UNCONVERGED,),
    "adopt": (UNCONVERGED,),
    # The month's checklist batch (SPEC §7): checks that start or stop blocking change the rules.
    "checklist": (RULES,),
    # The quality brake (SPEC §6.5): hold merging stopped, let it go whatever the signals say, or hand it back.
    "brake-stop": (RULES,),
    "brake-go": (RULES,),
    "brake-auto": (RULES,),
}
# A checklist batch is shown in full: at most one entry per category, each with its question and examples.
WHAT_CHARS = {"checklist": 6000}
_KEY = "approval:"


SIGN_COMMAND = "ssh-keygen -Y sign -n autopilot-approval"
GIVE_COMMAND = "autopilot approve give --config <host file> ID < signature"


def approve_command(action: str, *args: str) -> str:
    """The one place the approval request command is spelled; a contract test checks the command exists."""
    words = " ".join(f"'{a}'" if "#" in a or " " in a else a for a in args)
    return f"autopilot approve ask --config <host file> {action} {words}"


def approve_hint(action: str, *args: str) -> str:
    """The request command with how to sign and give it."""
    return (
        f"To approve: {approve_command(action, *args)}, sign the text it prints on your own device ({SIGN_COMMAND}),"
        f" then: {GIVE_COMMAND}"
    )


class ApprovalError(Exception):
    """The approval is not accepted. Nothing was approved."""


@dataclass(frozen=True)
class Request:
    id: str
    category: str
    action: str
    repo: str
    target: str  # the branch merged into, the deployment target, or "-"
    subject: str  # a commit, a digest, or a ticket's state: what must still hold when the approval is used
    ticket: str  # "-" when none
    what: str  # one line for the owner to read
    nonce: str
    expires: int

    def text(self) -> str:
        """Exactly the bytes the owner signs."""
        when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.expires))
        lines = [
            "autopilot approval",
            f"id: {self.id}",
            f"category: {self.category}",
            f"action: {self.action}",
            f"repo: {self.repo}",
            f"target: {self.target}",
            f"subject: {self.subject}",
            f"ticket: {self.ticket}",
            f"what: {self.what}",
            f"nonce: {self.nonce}",
            f"expires: {self.expires} ({when})",
        ]
        return "\n".join(lines) + "\n"


Verifier = Callable[[Path, str, bytes], bool]


def ssh_verify(signers: Path, text: str, signature: bytes) -> bool:
    """``ssh-keygen -Y verify``: the signature is the owner's, over exactly ``text``, for this purpose."""
    with tempfile.TemporaryDirectory(prefix="approval-") as folder:
        sig = Path(folder) / "signature"
        sig.write_bytes(signature)
        try:
            done = subprocess.run(
                [SSH_KEYGEN, "-Y", "verify", "-f", str(signers), "-I", PRINCIPAL, "-n", NAMESPACE, "-s", str(sig)],
                input=text.encode(), capture_output=True, timeout=30, check=False,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            )  # fmt: skip
        except (OSError, subprocess.TimeoutExpired):
            return False
    return done.returncode == 0


def _what(action: str, what: str) -> str:
    """A summary is cut to fit; a checklist batch is the thing signed, so it is never cut (too long: refused)."""
    text = " ".join(what.split())
    return text if action in WHAT_CHARS else text[:300]


def _unshown(c: str) -> bool:
    # Not "Cn" (unassigned): which code points are assigned depends on the Unicode version, and the owner's device
    # (tools/approve_remote.sh) must refuse exactly what this refuses.
    return unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp")


def _clean(value: str, field: str, limit: int = 300) -> str:
    """Refused, never cut: the owner signs exactly what they read. No control or format character (C0, C1, DEL,
    bidi overrides, zero-width marks) and no line or paragraph separator: none can make the text read otherwise."""
    if not value or any(_unshown(c) for c in value) or len(value) > limit:
        raise ApprovalError(f"{field} cannot go into an approval ({len(value)} characters): {value[:60]!r}")
    return value


@dataclass
class Approvals:
    ledger: Ledger
    signers: Path | None  # the owner's public keys (allowed_signers); None: nothing can be approved
    clock: Callable[[], float] = time.time
    verify: Verifier = ssh_verify
    new_nonce: Callable[[], str] = lambda: secrets.token_hex(16)

    def ask(
        self, category: str, action: str, repo: str, target: str, subject: str, *, ticket: str = "-", what: str
    ) -> Request:
        """A new request; nothing changes until it comes back signed."""
        if category not in ACTIONS.get(action, ()):
            raise ApprovalError(f"{action} is not approved as {category}")
        nonce = self.new_nonce()
        request = Request(
            id=nonce[:12], category=category, action=action, repo=_clean(repo, "repo"),
            target=_clean(target, "target"), subject=_clean(subject, "subject"), ticket=_clean(ticket, "ticket"),
            what=_clean(_what(action, what), "what", WHAT_CHARS.get(action, 300)), nonce=nonce,
            expires=int(self.clock()) + LIFETIME_SECONDS,
        )  # fmt: skip
        self.ledger.record(EventKind.FACT, _KEY + request.id, {"request": asdict(request)})
        return request

    def request(self, request_id: str) -> Request:
        stored = self.ledger.facts(_KEY + request_id).get("request")
        if not isinstance(stored, dict):
            raise ApprovalError(f"no approval request {request_id!r}")
        return Request(**{k: stored[k] for k in Request.__dataclass_fields__})

    def check(self, request_id: str, signature: bytes) -> Request:
        """The request, if ``signature`` is the owner's over it and it is unused and not expired."""
        request = self.request(request_id)
        if self.ledger.facts(_KEY + request_id).get("used"):
            raise ApprovalError(f"approval {request_id} was used already")
        if self.clock() > request.expires:
            raise ApprovalError(f"approval {request_id} expired; ask for a new one")
        if len(signature) > MAX_SIGNATURE_BYTES or b"BEGIN SSH SIGNATURE" not in signature:
            raise ApprovalError("that is not an SSH signature (ssh-keygen -Y sign)")
        if self.signers is None:
            raise ApprovalError("no owner key is configured on this host (gate.approvals.signers)")
        _trusted(self.signers)
        if not self.verify(self.signers, request.text(), signature):
            raise ApprovalError("the signature does not match this request and the owner's key")
        return request

    def spend(self, request: Request, *, automated: bool = False) -> None:
        """Use the approval up (once, whatever runs at the same time); ``automated`` marks proxy/script approvals."""
        payload: dict[str, object] = {"action": "approval", "approval": asdict(request)}
        if automated:
            payload["automated"] = True
        ticket = request.ticket if request.ticket != "-" else None
        if not self.ledger.spend_once(_KEY + request.id, ticket, payload):
            raise ApprovalError(f"approval {request.id} was used already")
        used: dict[str, object] = {"used": self.clock()}
        if automated:
            used["automated"] = True
        self.ledger.record(EventKind.FACT, _KEY + request.id, used)

    def is_automated(self, request_id: str) -> bool:
        return bool(self.ledger.facts(_KEY + request_id).get("automated"))

    def unapplied(self) -> list[Request]:
        """Approvals the owner gave (used up) whose effect is not recorded as done yet, oldest first."""
        out = []
        for event in self.ledger.events(kind=EventKind.HUMAN_ACTION):
            stored = event.payload.get("approval")
            if event.payload.get("action") != "approval" or not isinstance(stored, dict):
                continue
            request = Request(**{k: stored[k] for k in Request.__dataclass_fields__})
            if not self.ledger.facts(_KEY + request.id).get("applied"):
                out.append(request)
        return out

    def mark_applied(self, request: Request, note: str) -> None:
        self.ledger.record(EventKind.FACT, _KEY + request.id, {"applied": self.clock(), "note": note[:500]})

    def open_requests(self) -> list[Request]:
        """Requests not used and not expired, oldest first."""
        out = []
        seen: set[str] = set()
        for event in self.ledger.events(kind=EventKind.FACT):
            key = event.ticket_id or ""
            if not key.startswith(_KEY) or key in seen:
                continue
            seen.add(key)
            request_id = key[len(_KEY) :]
            try:
                request = self.request(request_id)
            except (ApprovalError, KeyError, TypeError):
                continue
            if not self.ledger.facts(key).get("used") and self.clock() <= request.expires:
                out.append(request)
        return out


def _trusted(signers: Path) -> None:
    """The owner's keys decide everything: nobody but root or the gate itself may be able to change them."""
    try:
        info = os.stat(signers)
    except OSError as error:
        raise ApprovalError(f"the owner key file cannot be read: {error}") from error
    if not stat.S_ISREG(info.st_mode):
        raise ApprovalError("the owner key file is not a regular file")
    if info.st_mode & 0o022 or info.st_uid not in (0, os.geteuid()):
        raise ApprovalError("the owner key file may be changed by others; refusing it")
    folder = os.stat(signers.parent)
    if folder.st_mode & 0o022 or folder.st_uid not in (0, os.geteuid()):
        raise ApprovalError("the folder of the owner key file may be changed by others; refusing it")
