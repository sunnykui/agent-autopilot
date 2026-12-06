"""Running feature verification in the verification rooms (SPEC §5.2, §6.1).

* Dev: the feature's end-to-end script, taken from the commit being delivered (merged and reviewed),
  runs in the Dev verification room against the Dev entry point. Exit 0 pass, 75 cannot tell, else fail.
* Production: only owner-signed templates run (SPEC §5.2): their code ships with the gate, the feature
  map only fills in parameters, and each parameter is checked against the template's declared scope.
  A template reports which version answered; a pass without that is "cannot tell".

The gate reads only the exit status and a bounded tail of the output.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Protocol

from autopilot.gate.features import Feature
from autopilot.gate.mirror import Mirror
from autopilot.gate.rooms import stage_snapshot
from autopilot.kernel.interfaces import IsolationBackend, IsolationError, Outcome, Role, VerifyResult

INCONCLUSIVE_EXIT = 75
TAIL = 1500
REPO_DIR = "repo"

# The owner-signed production template: one GET, no redirects, expected status and text, and the
# version header of the instance that answered. Runs in the production verification room.
HTTP_EXPECT = r"""
import json, sys, urllib.error, urllib.request
base, path, status, contains, header = sys.argv[1:6]
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None
opener = urllib.request.build_opener(NoRedirect)
def report(outcome, served, detail):
    print(json.dumps({"outcome": outcome, "served": served, "detail": detail[:500]}))
    sys.exit({"pass": 0, "fail": 1}.get(outcome, 75))
try:
    reply = opener.open(urllib.request.Request(base + path, method="GET"), timeout=15)
    code, body, headers = reply.status, reply.read(200000), reply.headers
except urllib.error.HTTPError as error:
    code, body, headers = error.code, error.read(200000), error.headers
except Exception as error:
    report("inconclusive", None, f"cannot reach {base}: {error}")
served = headers.get(header) if header else None
text = body.decode("utf-8", "replace")
if 300 <= code < 400:
    report("fail", served, f"redirected ({code}); redirects are not followed")
if code != int(status) or contains not in text:
    report("fail", served, f"GET {path} answered {code}: {text[:300]}")
report("pass", served, f"GET {path} answered {code}")
"""

_TEMPLATE_PARAMS = {"http_expect": frozenset({"path", "status", "contains"})}
# No percent-encoding: an encoded "." or "/" would pass the prefix check here and be decoded by the server
# into a path outside the template's scope.
_SAFE_PATH = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@/?-]{0,500}")


class TemplateRefused(ValueError):
    """The feature asks for something the template's scope does not allow."""


@dataclass(frozen=True)
class Environment:
    name: str
    kind: str  # "dev" or "prod"
    url: str  # the entry point verification talks to
    path_prefixes: tuple[str, ...] = ("/",)  # production templates may only reach these paths
    version_header: str = ""  # response header naming the version that answered (production templates)
    timeout_seconds: int = 300
    env: Mapping[str, str] = field(default_factory=dict)


def check_template(feature: Feature, environment: Environment) -> tuple[str, ...]:
    """The template's arguments, if the feature's parameters stay inside its scope."""
    params = dict(feature.prod_params)
    allowed = _TEMPLATE_PARAMS.get(feature.prod_template)
    if allowed is None:
        raise TemplateRefused(f"{feature.name}: no signed template named {feature.prod_template!r}")
    if set(params) != allowed:
        raise TemplateRefused(f"{feature.name}: {feature.prod_template} takes exactly {sorted(allowed)}")
    path = params["path"]
    parts = urllib.parse.urlsplit(path)
    route = parts.path
    # The checks and the request use the same string: no authority, no doubled slashes, no dot segments.
    if (
        not _SAFE_PATH.fullmatch(path)
        or parts.scheme
        or parts.netloc
        or "//" in path
        or any(part in (".", "..") for part in route.split("/"))
    ):
        raise TemplateRefused(f"{feature.name}: path {path!r} is not a plain path")
    if not any(route.startswith(prefix) for prefix in environment.path_prefixes):
        raise TemplateRefused(f"{feature.name}: path {path!r} is outside {list(environment.path_prefixes)}")
    if not params["status"].isdigit() or not 100 <= int(params["status"]) <= 599:
        raise TemplateRefused(f"{feature.name}: status must be an HTTP status code")
    return (environment.url.rstrip("/"), path, params["status"], params["contains"], environment.version_header)


class FeatureVerifier(Protocol):
    def dev(self, features: Sequence[Feature], sha: str, environment: Environment) -> dict[str, VerifyResult]: ...

    def prod(self, features: Sequence[Feature], environment: Environment) -> dict[str, VerifyResult]: ...


@dataclass
class RoomVerifier:
    mirror: Mirror
    rooms: IsolationBackend
    snapshot_bytes: int = 200_000_000

    def dev(self, features: Sequence[Feature], sha: str, environment: Environment) -> dict[str, VerifyResult]:
        """Every feature's Dev script, in one room holding the delivered commit."""
        results: dict[str, VerifyResult] = {}
        room = self.rooms.open(Role.VERIFY_DEV)
        try:
            stage_snapshot(room, self.mirror.snapshot(self.mirror.tree_of(sha), max_bytes=self.snapshot_bytes))
            for feature in features:
                script = f"{REPO_DIR}/{feature.dev}"
                outcome = room.run(
                    [
                        "sh",
                        "-c",
                        'cd "$(dirname "$1")" && exec python3 -s -E "$(basename "$1")" "$2"',
                        "sh",
                        script,
                        environment.url,
                    ],
                    timeout_seconds=environment.timeout_seconds,
                )
                tail = (outcome.stdout + outcome.stderr).decode("utf-8", "replace")[-TAIL:]
                if outcome.timed_out or outcome.exit_code == INCONCLUSIVE_EXIT:
                    results[feature.name] = VerifyResult(Outcome.INCONCLUSIVE, None, tail)
                else:
                    results[feature.name] = VerifyResult(
                        Outcome.PASS if outcome.exit_code == 0 else Outcome.FAIL, None, tail
                    )
        finally:
            room.close()
        return results

    def prod(self, features: Sequence[Feature], environment: Environment) -> dict[str, VerifyResult]:
        """Each feature's signed template. Features without production evidence are not run."""
        results: dict[str, VerifyResult] = {}
        runnable = [f for f in features if f.prod_template]
        if not runnable:
            return results
        room = self.rooms.open(Role.VERIFY_PROD)
        try:
            for feature in runnable:
                try:
                    args = check_template(feature, environment)
                except TemplateRefused as refused:
                    results[feature.name] = VerifyResult(Outcome.FAIL, None, str(refused))
                    continue
                outcome = room.run(
                    ["python3", "-I", "-c", HTTP_EXPECT, *args], timeout_seconds=environment.timeout_seconds
                )
                results[feature.name] = _template_result(outcome.stdout, outcome.timed_out)
        except IsolationError:
            raise
        finally:
            room.close()
        return results


def _template_result(stdout: bytes, timed_out: bool) -> VerifyResult:
    if timed_out:
        return VerifyResult(Outcome.INCONCLUSIVE, None, "timed out")
    try:
        lines = stdout.decode("utf-8", "replace").strip().splitlines()
        answer = json.loads(lines[-1]) if lines else {}
    except json.JSONDecodeError:
        answer = {}
    if not isinstance(answer, dict):
        answer = {}
    outcome = {"pass": Outcome.PASS, "fail": Outcome.FAIL}.get(str(answer.get("outcome")), Outcome.INCONCLUSIVE)
    served = answer.get("served")
    return VerifyResult(outcome, served if isinstance(served, str) else None, str(answer.get("detail", ""))[:TAIL])
