"""One generation per lease, with independent receipt and stop processing."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime

from autopilot.coordinator.isolation import Gateway, Json, LaunchDenied, ModelSettings
from autopilot.coordinator.routing import Project, Repository, Route, route
from autopilot.coordinator.sources import Source
from autopilot.coordinator.store import Store, Work
from autopilot.coordinator.verify import Invalid, build, check_sources, prompt, readable
from autopilot.kernel.interfaces import Budget, Usage

type Active = Callable[[], bool]
type Fetch = Callable[[Json, Active], list[Source]]
type Generate = Callable[[str, Active], tuple[Json, Usage]]


@dataclass(frozen=True)
class Engineering:
    repository: str
    issue: int
    state: str
    observed: str
    reference: str

    def __post_init__(self) -> None:
        if self.issue < 1 or self.state not in ("claimed", "finished", "released"):
            raise ValueError("invalid imported status")
        if datetime.fromisoformat(self.observed).tzinfo is None or not re.fullmatch(
            "[a-zA-Z0-9_.-]{1,80}", self.reference
        ):
            raise ValueError("require an observer timestamp and sanitized reference")


@dataclass(frozen=True)
class RunPolicy:
    gateway: Gateway
    model: ModelSettings | None
    engineering: tuple[Engineering, ...] = ()

    @staticmethod
    def scope(t: Route) -> str:
        if t.question:
            return "范围待核，尚未外读"
        p = t.project
        snapshot = f"{p.name} {p.version}" if p else "通用"
        if t.kind == "issue" and p and p.repo:
            return f"{snapshot} · 工单静态分析 · {p.repo.sha[:12]}"
        return f"{snapshot} · 公开材料初读"

    def preview(self, source: str, instruction: str) -> str:
        t = route(source, instruction, self.gateway.projects)
        if t.question:
            return self.scope(t)
        count = len(t.urls) + int(bool(t.paste))
        return f"{self.scope(t)} · {count} 份输入待核"

    def status(self, t: Route) -> str:
        if t.kind == "issue" and t.project and t.project.repo:
            repo = t.project.repo
            matches = [
                e for e in self.engineering if e.repository == repo.name and e.issue == repo.issue_number(t.urls[0])
            ]
            if matches:
                record = max(matches, key=lambda e: datetime.fromisoformat(e.observed))
                labels = {"claimed": "工程侧已认领", "finished": "工程侧已结束", "released": "工程侧已释放"}
                return f"{labels[record.state]}（{record.reference} 于 {record.observed} 记录，当前状态待核）"
        return "未知"

    def fingerprint(self) -> str:
        # Approved message text is held in the binding. Never hash the entire
        # test inbox into a policy version: adding a query must not stop a run.
        fields = asdict(self)
        fields["gateway"].pop("approved")
        if not self.engineering:
            fields.pop("engineering")
        return hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()

    @classmethod
    def load(cls, value: Json) -> RunPolicy:
        try:
            gateway = value["gateway"]
            projects = []
            for p in gateway["projects"]:
                repo = p.get("repo")
                if repo is not None:
                    repo = Repository(**(repo | {"files": tuple(repo["files"])}))
                projects.append(Project(**(p | {"aliases": tuple(p["aliases"]), "repo": repo})))
            hosts = tuple(gateway["hosts"])
            if (
                len(hosts) > 25
                or type(gateway["fx"]) is not bool
                or any(not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", h) for h in hosts)
            ):
                raise ValueError("expected literal public host names")
            model = ModelSettings(**value["model"]) if value["model"] is not None else None
            statuses = tuple(Engineering(**e) for e in value.get("engineering", []))
            obj = cls(Gateway(tuple(gateway["approved"]), tuple(projects), hosts, gateway["fx"]), model, statuses)
            value = {"engineering": [], **value}
            if json.loads(json.dumps(asdict(obj))) != value:
                raise ValueError("unsupported fields or incomplete configuration")
            return obj
        except (KeyError, TypeError, AttributeError):
            raise ValueError("invalid policy") from None


class Engine:
    def __init__(self, store: Store, policy: RunPolicy, fetch: Fetch, generate: Generate):
        self.db, self.policy, self.fetch, self.generate = store, policy, fetch, generate

    def run_once(self) -> bool:
        job = self.db.claim(lease_seconds=1500, profile=self.policy.fingerprint())
        if job is None:
            return False
        t = route(job.source, job.instruction, self.policy.gateway.projects)
        budget = Budget(1500 if t.kind == "issue" else 900)
        if not self.db.begin(job, t.kind, t.project.name if t.project else "", int(budget.max_seconds)):
            return True
        if t.question:
            self.db.wait(job, t.question)
            return True
        try:
            self._run(job, t)
        except LaunchDenied:
            self.db.wait(job, "读取或模型暂不可用。检查资源后用编号继续。", "resource")
        except (ValueError, TypeError, KeyError, AttributeError):
            self.db.wait(job, "返回内容未通过格式或权限检查，未交付。", "failed")
        return True

    def _run(self, job: Work, t: Route) -> None:
        def active() -> bool:
            return self.db.active(job)

        docs = []
        if t.urls:
            query = self.policy.gateway.query(t)
            if not self.db.authorize_read(job):
                return
            docs = self.fetch(query, active)
            if not active():
                return
        if t.paste:
            docs.append(Source("本人补文", "full", t.paste, "自述，未单独验证", "paste"))
        if any(s.kind not in ("code", "issue", "page", "post", "paste") for s in docs):
            raise LaunchDenied("unapproved data class")
        useful = sum(readable(s) for s in docs)
        labels = {
            "timeout": "超时",
            "denied": "不在白名单",
            "restricted": "受限或无正文",
            "duplicate": "重复",
            "full": "有正文",
            "partial": "部分可读",
        }
        details = "，".join(f"第{i}项{labels.get(s.status, '未核')}" for i, s in enumerate(docs, 1))
        scope = self.policy.scope(t)
        if not useful or (t.kind == "issue" and not any(s.kind == "code" and readable(s) for s in docs)):
            self.db.wait(job, f"{scope}。{details}。请补充正文或核对获准版本。")
            return
        check_sources(t, docs)
        status = f"预检 · {scope}。{useful}/{len(docs)} 份有可引用文字。{details}。未读附件不作判断。"
        if not self.db.progress(job, status):
            return
        settings = self.policy.model
        today = datetime.fromtimestamp(self.db.clock(), UTC).date()
        request = prompt(t, docs, today)
        for attempt in range(2):
            if not settings or not self.db.reserve(job, settings.calls_per_day):
                self.db.wait(job, "没有可用的获准模型或已达每日额度。", "resource")
                return
            proposal, usage = self.generate(request, active)
            self.db.meter(job, usage.total_tokens if usage.known else None, usage.cost_usd)
            if not active():
                return
            try:
                checked = build(t, docs, proposal, today, engineering=self.policy.status(t))
            except Invalid as exc:
                if attempt:
                    self.db.wait(job, "两次核对未通过，请核对原始材料与任务范围。", "failed")
                    return
                request = "上次草稿核对失败（" + str(exc) + "），逐字回查原始片段，避免未经验证的陈述。\n" + request
                continue
            self.db.finish(job, checked.body, partial=checked.partial, summary=checked.summary)
            return
