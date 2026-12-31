"""Small JSON request protocol across the offline coordinator boundary.

The parent supplies just an authenticated envelope or a transport receipt.
The child has neither network access nor a CLI profile. It can request
anonymous reads inside the predefined scope and a bounded proposal.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from autopilot.coordinator.isolation import Json, LaunchDenied, package_command
from autopilot.coordinator.routing import route
from autopilot.coordinator.service import Active, Engine, RunPolicy
from autopilot.coordinator.sources import Source
from autopilot.coordinator.store import Address, Envelope, Outgoing, Store
from autopilot.kernel.interfaces import Usage

type Talk = Callable[[str, Any], Any]


def handle(db: Store, policy: RunPolicy, req: Json, ask: Talk) -> Json:
    op = req["op"]
    if op == "queue-urls":
        urls = [
            u for source, changes in db.waiting_inputs() for u in route(source, changes, policy.gateway.projects).urls
        ]
        return {"urls": list(dict.fromkeys(urls))}
    if op == "page":
        try:
            return db.page(req.get("task", ""), req.get("rev", 0), describe=policy.preview)
        except ValueError:
            return {"error": "conflict"}
        except PermissionError:
            return {"error": "forbidden"}
    if op == "web-submit":
        from autopilot.coordinator.private import accept_web

        try:
            return accept_web(db, req["payload"], policy.gateway.approved, req["public"])
        except ValueError:
            return {"error": "conflict"}
        except PermissionError:
            return {"error": "forbidden"}
    if op == "start":
        db.startup(policy.fingerprint())
        return {"cursor": db.cursor(), "frozen": db.frozen()}
    if op == "intake":
        if db.address.app == "private-page":
            raise LaunchDenied("cannot mix ingress channels")
        matched = db.reconcile(req["echoes"]) if req["echoes"] else 0
        saved = rejected = 0
        cursor = db.cursor()
        changes = []
        for raw in req["events"]:
            event = Envelope(**(raw | {"address": Address(**raw["address"])}))
            if event.text not in policy.gateway.approved:
                raise PermissionError("not a bound test input")
            try:
                rec = db.accept(event, describe=policy.preview)
            except ValueError as exc:
                # An unknown ID cannot block a valid later stop in the same batch.
                if str(exc) not in (
                    "unknown task",
                    "unknown reply target",
                    "no recent tasks",
                    "specify a task",
                    "at most six links",
                    "one control per message",
                    "instruction limit reached",
                ):
                    raise
                rejected += int(db.reject(event.mid))
                cursor = max(cursor, event.sent_ms // 1000)
                continue
            if not rec.duplicate:
                saved += 1
                changes.append(asdict(rec))
            cursor = max(cursor, event.sent_ms // 1000)
        if saved or rejected:
            db.advance(cursor)
        return {"saved": saved, "rejected": rejected, "matched": matched, "cursor": cursor, "changes": changes}
    if op == "work":

        def fetch(query: Json, active: Active) -> list[Source]:
            if not active():
                raise LaunchDenied("revised")
            return [Source(**s) for s in ask("read", query)]

        def generate(payload: str, active: Active) -> tuple[Json, Usage]:
            if not active():
                raise LaunchDenied("revised")
            response = ask("model", payload)
            return response["proposal"], Usage(**response["usage"])

        return {"worked": Engine(db, policy, fetch, generate).run_once()}
    if op == "next":
        out = db.release()
        return {"send": asdict(out) if out else None}
    if op == "ack":
        db.ack(req["key"], req["remote"])
        return {}
    if op == "lost":
        db.failed(req["key"])
        return {}
    if op == "freeze":
        db.freeze()
        return {"frozen": True}
    if op == "stats":
        return db.stats() | {"frozen": db.frozen()}
    raise LaunchDenied("unsupported command")


def _receive(stream: Any) -> Json:
    line = stream.readline(8_000_001)
    if not line or len(line) > 8_000_000:
        raise LaunchDenied("short or oversized message")
    value = json.loads(line)
    if not isinstance(value, dict):
        raise LaunchDenied("invalid frame")
    return value


def worker() -> None:
    def ask(name: str, value: Any) -> Any:
        print(json.dumps({"request": name, "value": value}, ensure_ascii=False), flush=True)
        raw = _receive(sys.stdin)
        if "response" not in raw:
            raise LaunchDenied("gateway unavailable")
        return raw["response"]

    first = _receive(sys.stdin)
    settings = Controller.from_settings(Path("/state"), first["settings"])
    result = handle(Store(settings.home, settings.address), settings.policy, first["operation"], ask)
    print(json.dumps({"done": result}, ensure_ascii=False), flush=True)


@dataclass(frozen=True)
class Controller:
    home: Path
    address: Address
    policy: RunPolicy

    @classmethod
    def from_settings(cls, path: Path, settings: Json) -> Controller:
        if set(settings) != {"policy", "address"}:
            raise LaunchDenied("invalid authorities")
        try:
            address = Address(**settings["address"])
            address.fingerprint()
            return cls(path, address, RunPolicy.load(settings["policy"]))
        except (KeyError, ValueError, TypeError):
            raise LaunchDenied("invalid policy") from None

    def outgoing(self, raw: Json) -> Outgoing:
        fields: Json = raw.copy()
        fields["address"] = Address(**raw["address"])
        out = Outgoing(**fields)
        if out.address != self.address:
            raise LaunchDenied("destination changed")
        return out

    def reply(self, operation: str, payload: Any, active: Active) -> Any:
        if operation == "read" and isinstance(payload, dict):
            return [asdict(s) for s in self.policy.gateway.fetch(payload, active)]
        if operation == "model" and self.policy.model and isinstance(payload, str):
            if "INPUT_JSON\n" not in payload or any(
                v in payload for v in asdict(self.address).values() if len(v) >= 12
            ):
                raise LaunchDenied("invalid or identifying material")
            proposal, usage = self.policy.model.generate(payload, active)
            return {"proposal": proposal, "usage": asdict(usage)}
        raise LaunchDenied("unsupported gateway request")

    def call(self, op: str, *, active: Active = lambda: True, **kwargs: Any) -> Json:
        settings = {"address": asdict(self.address), "policy": asdict(self.policy)}
        cmd = package_command("core", network=False, state=self.home)
        with subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={}, text=True
        ) as proc:
            if not proc.stdin or not proc.stdout:
                raise LaunchDenied("worker streams unavailable")
            try:
                frame: Json = {"settings": settings, "operation": {"op": op, **kwargs}}
                for _ in range(4):
                    print(json.dumps(frame, ensure_ascii=False), file=proc.stdin, flush=True)
                    raw = _receive(proc.stdout)
                    if "done" in raw and isinstance(raw["done"], dict):
                        if proc.wait(timeout=5):
                            raise LaunchDenied("worker failed")
                        return raw["done"]
                    if op != "work":
                        raise LaunchDenied("network unavailable for this action")
                    try:
                        frame = {"response": self.reply(raw["request"], raw["value"], active)}
                    except LaunchDenied:
                        frame = {"denied": True}
                raise LaunchDenied("worker request limit")
            finally:
                if proc.poll() is None:
                    proc.kill()
