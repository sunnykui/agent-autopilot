"""Unified natural-intake thread, interactive clarification, outbound privacy gate, and GitHub Issue lifecycle."""

from __future__ import annotations

import contextlib
import json
import os
import re
import sqlite3
import subprocess
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from urllib.error import URLError
from urllib.request import Request, urlopen

from autopilot.coordinator.attachments import format_attachments_markdown
from autopilot.coordinator.context_bridge import ContextBridge, ProjectEntry, PulseItem

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
)
_LOCAL_PATH_RE = re.compile(r"(?:/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+)[^\s)\"'>`]*")
_PERSONAL_EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+-]+@(?:gmail\.com|qq\.com|163\.com|icloud\.com|outlook\.com|hotmail\.com)\b",
    re.I,
)
_PAUSE_RE = re.compile(r"(暂停|先停|挂起|hold|block)", re.I)
_RESUME_RE = re.compile(r"(恢复|继续|放行|resume|unblock)", re.I)
_CLOSE_RE = re.compile(r"(关单|关闭\s*issue|取消这单|close\s*issue)", re.I)
_ARCHIVE_ONLY_RE = re.compile(r"(不需要创建\s*issue|不用建单|不建单|正常沟通|仅归档|只留上下文|no\s*issue)", re.I)
_BUG_SIGNAL_RE = re.compile(
    r"(bug|报错|黑屏|崩溃|异常|失败|卡死|超时|漏了|有些问题|不对|修复|排查|消耗|缓存复用|打不开|crash|error|fix)",
    re.I,
)
_NEGATED_OK_RE = re.compile(r"(没问题|没有问题|无问题|无异常|已修复|处理干净了|一切正常|不用修)", re.I)
_CHAT_SIGNAL_RE = re.compile(
    r"(用了吗|记得提交|新鲜事|同步一下|辛苦|收到|好的|谢谢|求互动|周报|日历|有空吗|问一下|怎么看)",
    re.I,
)
_URL_RE = re.compile(r"https?://[^\s<>\"'`\)\]]+", re.I)
_AT_TAG_RE = re.compile(r"<at\b[^>]*>(.*?)</at>", re.I | re.S)
_AT_ALL_RE = re.compile(r"@_all\b", re.I)
_IMG_TOKEN_RE = re.compile(r"!\[[^\]]*\]\((?:img_v\d+[^)]*)\)")
_CARD_TAG_RE = re.compile(r'<card\b[^>]*?(?:title="([^"]*)")?[^>]*/?>|</card>', re.I)
_FILE_TAG_RE = re.compile(r'<file\b[^>]*?(?:name="([^"]*)")?[^>]*/?>|</file>', re.I)
_HTML_BREAK_RE = re.compile(r"</?(?:p|br|div|li|blockquote)\b[^>]*>", re.I)
_HTML_INLINE_RE = re.compile(r"</?(?:span|b|strong|i|em|u|s|ul|ol)\b[^>]*>", re.I)
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)")


def clean_intake_text(text: str) -> str:
    """Normalize raw IM/Markdown markup (<at>, <card>, <file>, <p>, ![Image](img_v3_...), duplicate [url](url))."""
    def _at(m: re.Match[str]) -> str:
        inner = m.group(1).strip()
        if inner:
            return f"@{inner}"
        tag = m.group(0).casefold()
        return "@所有人" if 'user_id="all"' in tag or "user_id='all'" in tag else ""

    def _link(m: re.Match[str]) -> str:
        label, url = m.group(1).strip(), m.group(2).strip()
        if label == url or label.rstrip("/") == url.rstrip("/"):
            return url
        return f"{label} ({url})"

    def _card(m: re.Match[str]) -> str:
        return "" if m.group(0).lower() == "</card>" else (m.group(1) or "").strip()

    def _file(m: re.Match[str]) -> str:
        if m.group(0).lower() == "</file>":
            return ""
        return f"[文件: {m.group(1).strip()}]" if m.group(1) else "[文件]"

    cleaned = _AT_TAG_RE.sub(_at, text)
    cleaned = _AT_ALL_RE.sub("@所有人", cleaned)
    cleaned = _CARD_TAG_RE.sub(_card, cleaned)
    cleaned = _FILE_TAG_RE.sub(_file, cleaned)
    cleaned = _HTML_BREAK_RE.sub("\n", cleaned)
    cleaned = _HTML_INLINE_RE.sub(" ", cleaned)
    cleaned = _IMG_TOKEN_RE.sub("[图片]", cleaned)
    cleaned = _MD_LINK_RE.sub(_link, cleaned)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in cleaned.splitlines()]
    return "\n".join(ln for ln in lines if ln).strip()

WORKFLOW_LABELS: dict[str, str] = {
    "engineering_issue": "工程 Issue",
    "content_draft": "内容草稿",
    "video_recipe": "视频拆解",
    "knowledge_card": "知识卡",
}
_VALID_WORKFLOWS = frozenset(WORKFLOW_LABELS)
_PLATFORM_DISPLAY: dict[str, str] = {
    "x": "X / Twitter",
    "youtube": "YouTube",
    "wechat": "微信公众号",
    "xiaohongshu": "小红书",
    "douyin": "抖音",
    "tiktok": "TikTok",
    "instagram": "Instagram",
    "web": "网页链接",
}


def detect_url_platform(url: str) -> str:
    lower = url.casefold()
    if "youtube.com" in lower or "youtu.be" in lower:
        return "youtube"
    if "x.com/" in lower or "twitter.com/" in lower:
        return "x"
    if "mp.weixin.qq.com" in lower:
        return "wechat"
    if "xiaohongshu.com" in lower or "xhslink.com" in lower:
        return "xiaohongshu"
    if "douyin.com" in lower or "iesdouyin.com" in lower:
        return "douyin"
    if "tiktok.com" in lower:
        return "tiktok"
    if "instagram.com" in lower:
        return "instagram"
    return "web"


def infer_workflow(text: str, *, pulse_action: str = "") -> str:
    if pulse_action in _VALID_WORKFLOWS:
        return pulse_action
    urls = _URL_RE.findall(text)
    lower = text.casefold()
    if urls:
        platform = detect_url_platform(urls[0])
        if platform in {"youtube", "douyin", "tiktok", "instagram"}:
            return "video_recipe"
        if platform in {"x", "wechat", "xiaohongshu"}:
            return "content_draft"
        return "knowledge_card"
    if any(k in lower for k in ("分镜", "剪辑", "视频拆解", "爆款配方", "video recipe")):
        return "video_recipe"
    if any(k in lower for k in ("写篇", "公众号", "小红书", "推文", "内容草稿", "选题")):
        return "content_draft"
    if any(k in lower for k in ("知识卡", "总结归档", "笔记沉淀", "digest_only")):
        return "knowledge_card"
    return "engineering_issue"


@dataclass(frozen=True)
class TriageResult:
    kind: str  # "bug_or_task" | "normal_chat" | "reference_share"
    label: str
    needs_issue: bool
    reason: str
    source: str  # "llm" | "heuristic"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "label": self.label,
            "needs_issue": self.needs_issue,
            "reason": self.reason,
            "source": self.source,
        }


TriageClassifier = Callable[[str], TriageResult | None]
UrlIngestor = Callable[[str], dict[str, Any] | None]


def _build_isolated_ingest_env(temp_home: str) -> dict[str, str]:
    """Build a minimal environment for untrusted URL fetching with zero private tokens or HOME data."""
    allowed_keys = (
        "PATH",
        "LANG",
        "LC_ALL",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
    )
    env: dict[str, str] = {"HOME": temp_home, "TMPDIR": temp_home, "PYTHONDONTWRITEBYTECODE": "1"}
    for key in allowed_keys:
        val = os.environ.get(key)
        if val:
            env[key] = val
    env.setdefault("PATH", "/usr/bin:/bin")
    return env


def make_script_url_ingestor(script_path: Path, *, python_bin: str = "python3", timeout: int = 25) -> UrlIngestor:
    """Invoke an external SourceIngest CLI (e.g. me-context/scripts/source_ingest.py --no-store).

    Runs in an isolated empty temporary directory and minimal environment so external URL
    fetching never sees private credentials, ``HOME`` dotfiles, or repository context.
    """
    resolved = script_path.resolve()

    def _ingest(url: str) -> dict[str, Any] | None:
        if not resolved.is_file():
            return None
        try:
            with tempfile.TemporaryDirectory(prefix="steward-url-clean-") as empty_home:
                proc = subprocess.run(
                    [python_bin, "-IB", str(resolved), "--no-store", url],
                    cwd=empty_home,
                    env=_build_isolated_ingest_env(empty_home),
                    capture_output=True,
                    text=True,
                    stdin=subprocess.DEVNULL,
                    timeout=timeout,
                    check=False,
                )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        try:
            data = json.loads(proc.stdout)
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    return _ingest


def make_openai_triage_classifier(
    endpoint_url: str,
    *,
    model: str = "qwen",
    api_key: str = "",
    timeout: int = 4,
) -> TriageClassifier:
    """Optional zero-cost local or remote OpenAI-compatible LLM classifier with safe fallback."""

    def _classify(text: str) -> TriageResult | None:
        prompt = (
            "你是个人工程助理的分诊器。判断下面消息属于哪一类，只返回严格 JSON："
            '{"kind":"bug_or_task"|"normal_chat"|"reference_share","reason":"不超过20字中文理由"}。\n'
            "- bug_or_task：明确的 Bug 反馈、线上故障、需要改代码或排期处理的工程任务。\n"
            "- normal_chat：同事日常问询、状态确认、提醒通知、寒暄等正常沟通（不需要建 GitHub Issue）。\n"
            "- reference_share：文章/视频/资料链接分享。\n"
            f"消息内容：{text[:400]}"
        )
        body = json.dumps(
            {
                "model": model,
                "temperature": 0,
                "max_tokens": 90,
                "messages": [{"role": "user", "content": prompt}],
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        req = Request(endpoint_url, data=body, headers=headers, method="POST")
        try:
            with urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            content = str(data["choices"][0]["message"]["content"]).strip()
            match = re.search(r"\{.*\}", content, re.S)
            if not match:
                return None
            parsed = json.loads(match.group(0))
            kind = str(parsed.get("kind", "")).strip()
            reason = str(parsed.get("reason", "")).strip()[:40]
            if kind == "bug_or_task":
                return TriageResult(
                    "bug_or_task", "疑似 Bug / 工程任务", True, reason or "模型识别为待排查工程事项", "llm"
                )
            if kind == "normal_chat":
                return TriageResult(
                    "normal_chat", "正常沟通 · 无需建单", False, reason or "模型识别为日常沟通/通知", "llm"
                )
            if kind == "reference_share":
                return TriageResult(
                    "reference_share", "资料 / 链接分享", False, reason or "模型识别为参考资料分享", "llm"
                )
        except (OSError, URLError, TimeoutError, KeyError, IndexError, ValueError):
            return None
        return None

    return _classify


def triage_intake(text: str, *, classifier: TriageClassifier | None = None) -> TriageResult:
    """Classify whether an incoming message needs a GitHub Issue or should be archived as context only."""
    cleaned = clean_intake_text(text)
    if classifier is not None:
        llm_result = classifier(cleaned)
        if llm_result is not None:
            return llm_result
    stripped_negations = _NEGATED_OK_RE.sub(" ", cleaned)
    if _BUG_SIGNAL_RE.search(stripped_negations):
        return TriageResult(
            "bug_or_task",
            "疑似 Bug / 工程任务",
            True,
            "包含故障、报错或排查诉求，建议建单跟踪",
            "heuristic",
        )
    if _URL_RE.search(cleaned):
        return TriageResult(
            "reference_share",
            "资料 / 链接分享",
            False,
            "包含外部参考链接，建议沉淀为知识卡或创作素材",
            "heuristic",
        )
    if (
        _NEGATED_OK_RE.search(cleaned)
        or _CHAT_SIGNAL_RE.search(cleaned)
        or (len(cleaned) < 42 and ("?" in cleaned or "？" in cleaned or "了吗" in cleaned))
    ):
        return TriageResult(
            "normal_chat",
            "正常沟通 · 无需建单",
            False,
            "属于同事问询、状态确认或日常提醒，建议仅归档进上下文总结",
            "heuristic",
        )
    return TriageResult(
        "needs_review",
        "待人工判断",
        False,
        "未命中明确故障或排查词，请按需建单或归档上下文",
        "heuristic",
    )


@dataclass(frozen=True)
class PrivacyCheck:
    passed: bool
    sanitized_text: str
    redactions: tuple[str, ...]
    blocked_reasons: tuple[str, ...]


@dataclass(frozen=True)
class IssueReceipt:
    repo: str
    number: int
    url: str
    state: str  # "open" | "closed"
    labels: tuple[str, ...]


class IssueBackend(Protocol):
    """Abstract GitHub Issue adapter (dry-run by default; live gh CLI requires explicit opt-in)."""

    def create_issue(self, repo: str, title: str, body: str, labels: tuple[str, ...]) -> IssueReceipt: ...

    def update_issue(
        self,
        repo: str,
        number: int,
        *,
        body: str | None = None,
        add_labels: tuple[str, ...] = (),
        remove_labels: tuple[str, ...] = (),
        state: str | None = None,
    ) -> IssueReceipt: ...


class DryRunIssueBackend:
    """In-memory deterministic issue backend for offline testing and safe local previews."""

    def __init__(self) -> None:
        self._seq = 100
        self.issues: dict[tuple[str, int], dict[str, Any]] = {}

    def create_issue(self, repo: str, title: str, body: str, labels: tuple[str, ...]) -> IssueReceipt:
        self._seq += 1
        num = self._seq
        label_list = list(dict.fromkeys(labels))
        record = {
            "repo": repo,
            "number": num,
            "title": title,
            "body": body,
            "labels": label_list,
            "state": "open",
            "url": f"https://github.com/{repo}/issues/{num}",
        }
        self.issues[(repo, num)] = record
        return IssueReceipt(repo, num, str(record["url"]), "open", tuple(label_list))

    def update_issue(
        self,
        repo: str,
        number: int,
        *,
        body: str | None = None,
        add_labels: tuple[str, ...] = (),
        remove_labels: tuple[str, ...] = (),
        state: str | None = None,
    ) -> IssueReceipt:
        key = (repo, number)
        record = self.issues.get(key)
        if record is None:
            record = {
                "repo": repo,
                "number": number,
                "title": "",
                "body": body or "",
                "labels": [],
                "state": "open",
                "url": f"https://github.com/{repo}/issues/{number}",
            }
            self.issues[key] = record
        if body is not None:
            record["body"] = body
        labels = [lbl for lbl in record["labels"] if lbl not in set(remove_labels)]
        for lbl in add_labels:
            if lbl not in labels:
                labels.append(lbl)
        record["labels"] = labels
        if state in {"open", "closed"}:
            record["state"] = state
        return IssueReceipt(repo, number, str(record["url"]), str(record["state"]), tuple(labels))


class GhCliIssueBackend:
    """Live GitHub CLI backend. Must only be enabled when explicitly authorized by the operator."""

    def __init__(self, *, gh_bin: str = "gh", timeout: int = 30) -> None:
        self.gh_bin = gh_bin
        self.timeout = timeout

    def _run(self, *args: str) -> str:
        proc = subprocess.run(
            [self.gh_bin, *args],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=self.timeout,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"gh command failed ({proc.returncode}): {proc.stderr.strip()[:240]}")
        return proc.stdout.strip()

    def _existing_labels(self, repo: str) -> set[str]:
        try:
            raw = self._run("label", "list", "--repo", repo, "--json", "name", "--limit", "200")
            rows = json.loads(raw)
        except (RuntimeError, ValueError):
            return set()
        if not isinstance(rows, list):
            return set()
        return {str(r["name"]) for r in rows if isinstance(r, dict) and "name" in r}

    def create_issue(self, repo: str, title: str, body: str, labels: tuple[str, ...]) -> IssueReceipt:
        existing = self._existing_labels(repo)
        applied_labels = tuple(lbl for lbl in labels if lbl in existing) if existing else ()
        cmd = ["issue", "create", "--repo", repo, "--title", title, "--body", body]
        for lbl in applied_labels:
            cmd.extend(["--label", lbl])
        url = self._run(*cmd)
        m = re.search(r"/issues/(\d+)$", url)
        if not m:
            raise RuntimeError(f"Unexpected gh issue create output: {url}")
        return IssueReceipt(repo, int(m.group(1)), url, "open", applied_labels)

    def update_issue(
        self,
        repo: str,
        number: int,
        *,
        body: str | None = None,
        add_labels: tuple[str, ...] = (),
        remove_labels: tuple[str, ...] = (),
        state: str | None = None,
    ) -> IssueReceipt:
        existing = self._existing_labels(repo) if (add_labels or remove_labels) else set()
        cmd = ["issue", "edit", str(number), "--repo", repo]
        if body is not None:
            cmd.extend(["--body", body])
        for lbl in add_labels:
            if lbl in existing:
                cmd.extend(["--add-label", lbl])
        for lbl in remove_labels:
            if lbl in existing:
                cmd.extend(["--remove-label", lbl])
        if len(cmd) > 5:
            self._run(*cmd)
        if state == "closed":
            self._run("issue", "close", str(number), "--repo", repo)
        elif state == "open":
            self._run("issue", "reopen", str(number), "--repo", repo)
        raw = self._run("issue", "view", str(number), "--repo", repo, "--json", "url,state,labels")
        parsed = json.loads(raw)
        final_labels = tuple(str(x["name"]) for x in parsed.get("labels", []) if isinstance(x, dict) and "name" in x)
        final_state = "closed" if str(parsed.get("state", "")).upper() == "CLOSED" else "open"
        return IssueReceipt(repo, number, str(parsed.get("url", "")), final_state, final_labels)


def sanitize_outbound(text: str, *, target_visibility: str, extra_private_terms: tuple[str, ...] = ()) -> PrivacyCheck:
    """Outbound privacy gate applied before any Issue draft leaves the private brain."""
    blocked: list[str] = []
    redactions: list[str] = []
    cleaned = text

    for label, pattern in _SECRET_PATTERNS:
        if pattern.search(cleaned):
            blocked.append(f"secret_detected:{label}")

    if _LOCAL_PATH_RE.search(cleaned):
        cleaned = _LOCAL_PATH_RE.sub("<local-path>", cleaned)
        redactions.append("local_home_path")

    if _PERSONAL_EMAIL_RE.search(cleaned):
        cleaned = _PERSONAL_EMAIL_RE.sub("<redacted-email>", cleaned)
        redactions.append("personal_email")

    if target_visibility == "public":
        lower = cleaned.casefold()
        for term in extra_private_terms:
            t = term.strip().casefold()
            if t and t in lower:
                blocked.append(f"private_term_in_public_target:{t}")

    return PrivacyCheck(
        passed=not blocked,
        sanitized_text=cleaned,
        redactions=tuple(redactions),
        blocked_reasons=tuple(blocked),
    )


class CommandDeckStore:
    """SQLite-backed state machine for Steward Command Deck threads and linked GitHub Issues."""

    def __init__(
        self,
        state_dir: Path,
        context: ContextBridge,
        backend: IssueBackend | None = None,
        *,
        private_terms: tuple[str, ...] = (),
        triage_classifier: TriageClassifier | None = None,
        url_ingestor: UrlIngestor | None = None,
        summary_sink_path: Path | None = None,
        artifact_dir: Path | None = None,
    ) -> None:
        self.state_dir = state_dir.resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.state_dir, 0o700)
        self.db_path = self.state_dir / "command_deck.sqlite3"
        self.context = context
        self.backend: IssueBackend = backend or DryRunIssueBackend()
        self.private_terms = private_terms
        self.url_ingestor = url_ingestor
        self.summary_sink_path = summary_sink_path.resolve() if summary_sink_path is not None else None
        self.artifact_dir = artifact_dir.resolve() if artifact_dir is not None else (self.state_dir / "drafts")
        if triage_classifier is not None:
            self.triage_classifier: TriageClassifier | None = triage_classifier
        else:
            env_url = os.environ.get("STEWARD_TRIAGE_URL", "").strip()
            env_model = os.environ.get("STEWARD_TRIAGE_MODEL", "qwen").strip() or "qwen"
            env_key = os.environ.get("STEWARD_TRIAGE_API_KEY", "").strip()
            self.triage_classifier = (
                make_openai_triage_classifier(env_url, model=env_model, api_key=env_key) if env_url else None
            )
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS threads (
                    id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    workflow TEXT NOT NULL DEFAULT 'engineering_issue',
                    triage_json TEXT NOT NULL DEFAULT '{}',
                    pulse_id TEXT NOT NULL DEFAULT '',
                    project_key TEXT NOT NULL,
                    repo_slug TEXT NOT NULL,
                    visibility TEXT NOT NULL,
                    title TEXT NOT NULL,
                    issue_body TEXT NOT NULL,
                    labels_json TEXT NOT NULL,
                    choices_json TEXT NOT NULL,
                    issue_number INTEGER,
                    issue_url TEXT NOT NULL,
                    privacy_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    thread_id TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS context_summaries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    thread_id TEXT NOT NULL UNIQUE REFERENCES threads(id) ON DELETE CASCADE,
                    project_key TEXT NOT NULL,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    triage_kind TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                """
            )
            cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(threads)").fetchall()}
            if "workflow" not in cols:
                conn.execute("ALTER TABLE threads ADD COLUMN workflow TEXT NOT NULL DEFAULT 'engineering_issue'")
            if "triage_json" not in cols:
                conn.execute("ALTER TABLE threads ADD COLUMN triage_json TEXT NOT NULL DEFAULT '{}'")
            if "pulse_id" not in cols:
                conn.execute("ALTER TABLE threads ADD COLUMN pulse_id TEXT NOT NULL DEFAULT ''")
            if "artifact_path" not in cols:
                conn.execute("ALTER TABLE threads ADD COLUMN artifact_path TEXT NOT NULL DEFAULT ''")
            if "attachments_json" not in cols:
                conn.execute("ALTER TABLE threads ADD COLUMN attachments_json TEXT NOT NULL DEFAULT '[]'")

    def _next_id(self, conn: sqlite3.Connection) -> str:
        row = conn.execute(
            "SELECT COALESCE(MAX(CAST(SUBSTR(id, 3) AS INTEGER)), 0) AS n FROM threads WHERE id LIKE 'D-%'"
        ).fetchone()
        max_num = int(row["n"]) if row else 0
        return f"D-{max_num + 1:05d}"

    def _emit_summary_sink(self, record: dict[str, Any]) -> None:
        if self.summary_sink_path is None:
            return
        self.summary_sink_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self.summary_sink_path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, ensure_ascii=False) + "\n")

    def backfill_summary_sink(self) -> int:
        """Sync any existing archived summaries into summary_sink_path if missing."""
        if self.summary_sink_path is None:
            return 0
        existing_ids: set[str] = set()
        if self.summary_sink_path.is_file():
            for line in self.summary_sink_path.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    existing_ids.add(str(json.loads(line).get("thread_id") or ""))
                except ValueError:
                    continue
        written = 0
        for row in reversed(self.list_context_summaries(limit=200)):
            if row["thread_id"] not in existing_ids:
                self._emit_summary_sink(
                    {
                        "thread_id": row["thread_id"],
                        "action": "archived",
                        "kind": row["triage_kind"],
                        "project_key": row["project_key"],
                        "title": row["title"],
                        "summary": row["summary"],
                        "updated_at": row["created_at"],
                    }
                )
                written += 1
        return written

    def _compose_issue_body(
        self,
        request: str,
        project: ProjectEntry | None,
        related: tuple[PulseItem, ...],
        extra_notes: list[str],
        *,
        workflow: str = "engineering_issue",
    ) -> str:
        urls = _URL_RE.findall(request)
        if workflow == "content_draft":
            lines = ["## 内容选题与原始素材", request.strip(), ""]
            if urls:
                lines.append("## 来源链接")
                for u in urls[:3]:
                    plat = detect_url_platform(u)
                    lines.append(f"- **{_PLATFORM_DISPLAY.get(plat, plat)}** · {u}")
                lines.append("")
            if related:
                lines.append("## 关联脉搏参考")
                for item in related[:3]:
                    lines.append(f"- [{item.source_label or item.kind}] {item.title}: {item.summary}")
                lines.append("")
            if extra_notes:
                lines.append("## 补充要求")
                lines.extend(f"- {n}" for n in extra_notes)
                lines.append("")
            lines.extend(
                [
                    "## 创作草稿骨架",
                    "- 核心钩子：提炼 1 句反直觉或高价值结论",
                    "- 实测依据：核对原文/代码/数据边界，不编造未验证细节",
                    "- 分发适配：提炼 X 短帖 / 公众号长文 / 小红书卡片要点",
                ]
            )
            return "\n".join(lines).strip()

        if workflow == "video_recipe":
            lines = ["## 视频拆解对象", request.strip(), ""]
            if urls:
                lines.append("## 视频来源")
                for u in urls[:3]:
                    plat = detect_url_platform(u)
                    lines.append(f"- **{_PLATFORM_DISPLAY.get(plat, plat)}** · {u}")
                lines.append("")
            if extra_notes:
                lines.append("## 补充要求")
                lines.extend(f"- {n}" for n in extra_notes)
                lines.append("")
            lines.extend(
                [
                    "## 拆解配方结构（覆盖度按实际下载字幕/画面诚实标注）",
                    "- [ ] 黄金前 3 秒钩子与冲突点",
                    "- [ ] 镜头节奏、转场与信息密度拆解",
                    "- [ ] 可复刻脚本骨架与自有素材替换点",
                ]
            )
            return "\n".join(lines).strip()

        if workflow == "knowledge_card":
            lines = ["## 知识卡摘要", request.strip(), ""]
            if urls:
                lines.append("## 原始出处")
                for u in urls[:3]:
                    plat = detect_url_platform(u)
                    lines.append(f"- **{_PLATFORM_DISPLAY.get(plat, plat)}** · {u}")
                lines.append("")
            if extra_notes:
                lines.append("## 补充笔记")
                lines.extend(f"- {n}" for n in extra_notes)
                lines.append("")
            lines.extend(
                [
                    "## 沉淀要点",
                    "- 核心结论：待提炼 3 条可复用结论",
                    "- 适用边界与反例：记录什么场景下不适用",
                    "- 关联动作：决定仅存档还是转为后续工程/内容任务",
                ]
            )
            return "\n".join(lines).strip()

        lines = ["## 目标与背景", request.strip(), ""]
        if project is not None:
            lines.append("## 项目上下文")
            if project.goal:
                lines.append(f"- 职责：{project.goal}")
            if project.check:
                lines.append(f"- 核对要点：{project.check}")
            if project.recent_rev and project.recent_change:
                lines.append(f"- 近期提交：`{project.recent_rev}` ({project.recent_day}) {project.recent_change}")
            fmap = self.context.feature_map_for(project.key)
            if fmap is not None:
                if fmap.north_star:
                    lines.append(f"- 成功指标：{fmap.north_star}")
                if fmap.verify_rollback:
                    lines.append(f"- 必跑验收/回滚：{fmap.verify_rollback}")
                if fmap.boundaries:
                    lines.append(f"- 硬禁区：{fmap.boundaries}")
            lines.append("")
        decisions = self.context.decisions_for(project.key if project is not None else "", request)
        if decisions:
            lines.append("## 决策约束（防旧结论复辟）")
            for dec in decisions[:4]:
                tag = "superseded · 禁止复活" if dec.status == "superseded" else dec.status
                lines.append(f"- [{tag}] {dec.topic}：{dec.detail}")
            lines.append("")
        if related:
            lines.append("## 关联脉搏与依据")
            for item in related[:3]:
                lines.append(f"- [{item.source_label or item.kind}] {item.title}: {item.summary}")
            lines.append("")
        if extra_notes:
            lines.append("## 交互澄清与补充")
            for note in extra_notes:
                lines.append(f"- {note}")
            lines.append("")
        lines.extend(["## 验收标准", "- [ ] 补齐覆盖本次变更的自动化测试", "- [ ] 核对边界条件并保持既有行为不退化"])
        return "\n".join(lines).strip()

    def _derive_title(self, text: str, project: ProjectEntry | None) -> str:
        cleaned = clean_intake_text(text)
        first_line = next((ln.strip() for ln in cleaned.splitlines() if ln.strip()), "新建任务")
        first_line = re.sub(r"^(?:\[@我\]\s*|@所有人\s*|@[^\s，。：:、]+\s*)+", "", first_line).strip(" ，。：:—-")
        max_len = 52
        if len(first_line) > max_len:
            head = first_line[:max_len]
            m_bound = list(re.finditer(r"[。！？!?；;，,]", head))
            if m_bound and m_bound[-1].start() >= 10:
                short = head[: m_bound[-1].start()].strip(" ，。；,.-:：")
            else:
                short = head.rstrip("，。；,.-:： ")
        else:
            short = first_line.rstrip("，。；,.-:： ")
        if project is not None and project.key.casefold() not in short.casefold():
            return f"[{project.key}] {short}"
        return short

    def create_thread(
        self,
        text: str,
        *,
        pulse_id: str | None = None,
        workflow: str | None = None,
        attachments: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        cleaned = clean_intake_text(text)
        clean_atts = [a for a in (attachments or []) if isinstance(a, dict)]
        if not cleaned and clean_atts:
            cleaned = f"附件反馈：{clean_atts[0].get('filename', 'attachment')}"
        if not cleaned:
            raise ValueError("input text must not be empty")
        now = int(time.time())
        pulse_item = self.context.get_pulse(pulse_id) if pulse_id else None
        urls = _URL_RE.findall(cleaned)
        ingested_card: dict[str, Any] | None = None
        if urls and self.url_ingestor is not None:
            ingested_card = self.url_ingestor(urls[0])
        extra_notes: list[str] = []
        if ingested_card:
            ing_title = str(ingested_card.get("title") or "").strip()
            ing_summary = str(ingested_card.get("summary") or "").strip()
            ing_cov = str(ingested_card.get("coverage") or "metadata_only").strip()
            ing_ext = str(ingested_card.get("extractor") or "source_ingest").strip()
            if ing_title and ing_title != urls[0] and cleaned == urls[0]:
                cleaned = f"{ing_title}\n{urls[0]}"
            if ing_summary:
                extra_notes.append(
                    f"自动解析摘要（{ing_ext} · 覆盖度 `{ing_cov}` · 隔离 `url_first_clean`）：{ing_summary}"
                )
        triage = triage_intake(cleaned, classifier=self.triage_classifier)
        if workflow in _VALID_WORKFLOWS:
            resolved_workflow = workflow
        elif ingested_card and str(ingested_card.get("recommended_workflow")) in _VALID_WORKFLOWS:
            resolved_workflow = str(ingested_card["recommended_workflow"])
        elif not triage.needs_issue and triage.kind == "normal_chat":
            resolved_workflow = "knowledge_card"
        else:
            resolved_workflow = infer_workflow(
                cleaned, pulse_action=pulse_item.recommended_action if pulse_item else ""
            )
        route = self.context.match(cleaned)
        candidates = route.candidates
        if not candidates and pulse_item is not None:
            candidates = tuple(
                p for k in pulse_item.project_keys if (p := self.context.get_project(k)) is not None
            )
        related = route.related_pulse
        if pulse_item is not None and pulse_item not in related:
            related = (pulse_item, *related)

        choices: list[dict[str, str]] = []
        if not triage.needs_issue and triage.kind == "normal_chat" and workflow is None:
            project: ProjectEntry | None = candidates[0] if candidates else None
            status = "preview_ready"
            choices = [
                {"id": "archive_context_only", "label": "不需要创建 Issue（归档进上下文总结）"},
                {"id": "workflow:engineering_issue", "label": "还是要按工程 Issue 跟进"},
            ]
            reply = (
                f"分诊判断：这条更像「{triage.label}」（{triage.reason}），通常不需要创建 GitHub Issue。"
                "可直接点下方按钮或右侧按钮归档进上下文总结；如果确实要跟进修复，也可以一键转为工程 Issue。"
            )
        elif resolved_workflow != "engineering_issue":
            project = candidates[0] if candidates else None
            status = "preview_ready"
            wf_label = WORKFLOW_LABELS[resolved_workflow]
            reply = (
                f"已按「{wf_label}」工作流生成右侧结构化预览卡（分诊：{triage.label}）。"
                "你可以在右侧一键切换工作流或归档进上下文总结。"
            )
        elif len(candidates) == 1:
            matched_project = candidates[0]
            project = matched_project
            if len(cleaned) < 12:
                status = "clarifying"
                choices = [
                    {"id": "scope:bugfix", "label": "按缺陷排查与最小修复建单"},
                    {"id": "scope:feature", "label": "按新需求设计与实现建单"},
                ]
                reply = (
                    f"已识别目标仓库 `{matched_project.repo_slug}`，但当前描述较简短。"
                    "请选一个处理方式，或直接补充验收标准："
                )
            else:
                status = "preview_ready"
                reply = (
                    f"已自动定位到 `{matched_project.repo_slug}` 并生成右侧 GitHub Issue 预览卡。"
                    "确认无误后可直接创建并挂载 `agent:auto`，或继续对话补充边界。"
                )
        elif len(candidates) > 1:
            project = candidates[0]
            status = "clarifying"
            for cand in candidates[:3]:
                choices.append(
                    {
                        "id": f"select_project:{cand.key}",
                        "label": f"在 {cand.repo_slug} 建单（{cand.group}）",
                    }
                )
            names = "、".join(c.repo_slug for c in candidates[:3])
            reply = f"匹配到多个相关项目（{names}）。请先确认本次要在哪个仓库建单："
        else:
            project = None
            status = "clarifying"
            for cand in self.context.projects[:3]:
                choices.append({"id": f"select_project:{cand.key}", "label": f"归入 {cand.repo_slug}"})
            reply = "暂未从这句话里确定目标仓库。请补充项目名称，或直接从下方候选里点选："

        repo_slug = project.repo_slug if project else "unassigned"
        visibility = project.visibility if project else "private"
        title = self._derive_title(cleaned, project)
        raw_body = self._compose_issue_body(cleaned, project, related, extra_notes, workflow=resolved_workflow)
        if clean_atts:
            raw_body = raw_body.rstrip() + "\n\n" + format_attachments_markdown(clean_atts)
        privacy = sanitize_outbound(raw_body, target_visibility=visibility, extra_private_terms=self.private_terms)
        if resolved_workflow != "engineering_issue":
            labels = [f"workflow:{resolved_workflow}"]
        else:
            labels = ["agent:auto"] if status == "preview_ready" else ["needs-clarification"]
        evidence_raw = [f"{item.source_label or item.kind} · {item.title}" for item in related[:3]]
        for url in _URL_RE.findall(cleaned)[:2]:
            evidence_raw.append(f"外部来源 · {detect_url_platform(url)} · {url}")
        if project and project.recent_rev:
            evidence_raw.append(f"项目线索 · {project.key} @ {project.recent_rev} ({project.recent_day})")
        evidence = list(dict.fromkeys(evidence_raw))

        conn = self._connect()
        existing_tid = ""
        try:
            conn.execute("BEGIN IMMEDIATE")
            if pulse_id:
                existing = conn.execute(
                    "SELECT id FROM threads WHERE pulse_id = ? AND status IN ('clarifying', 'preview_ready') "
                    "ORDER BY updated_at DESC LIMIT 1",
                    (pulse_id,),
                ).fetchone()
                if existing is not None:
                    existing_tid = str(existing["id"])
            if existing_tid:
                conn.rollback()
            else:
                tid = self._next_id(conn)
                conn.execute(
                    """
                    INSERT INTO threads (
                        id, status, workflow, triage_json, pulse_id, project_key, repo_slug, visibility,
                        title, issue_body, labels_json, choices_json, issue_number, issue_url, privacy_json,
                        attachments_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, '', ?, ?, ?, ?)
                    """,
                    (
                        tid,
                        status,
                        resolved_workflow,
                        json.dumps(triage.to_dict(), ensure_ascii=False),
                        pulse_id or "",
                        project.key if project else "",
                        repo_slug,
                        visibility,
                        title,
                        privacy.sanitized_text,
                        json.dumps(labels, ensure_ascii=False),
                        json.dumps(choices, ensure_ascii=False),
                        json.dumps(
                            {
                                "passed": privacy.passed,
                                "redactions": list(privacy.redactions),
                                "blocked_reasons": list(privacy.blocked_reasons),
                            },
                            ensure_ascii=False,
                        ),
                        json.dumps(clean_atts, ensure_ascii=False),
                        now,
                        now,
                    ),
                )
                conn.execute(
                    "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (tid, "owner", cleaned, "[]", now),
                )
                conn.execute(
                    "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (tid, "steward", reply, json.dumps(evidence, ensure_ascii=False), now),
                )
                conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        if existing_tid:
            if clean_atts:
                return self.add_attachments(existing_tid, clean_atts)
            return self.get_thread(existing_tid)
        return self.get_thread(tid)

    def add_attachments(self, thread_id: str, new_attachments: list[dict[str, Any]]) -> dict[str, Any]:
        """Append multimodal attachments (images/PDF/audio/video/logs) and update formatted Issue Markdown."""
        clean_new = [a for a in new_attachments if isinstance(a, dict) and a.get("id")]
        if not clean_new:
            raise ValueError("no valid attachments supplied")
        thread = self.get_thread(thread_id)
        existing: list[dict[str, Any]] = list(thread.get("attachments") or [])
        seen_ids = {str(a.get("id")) for a in existing}
        added: list[dict[str, Any]] = []
        for att in clean_new:
            aid = str(att["id"])
            if aid not in seen_ids:
                existing.append(att)
                added.append(att)
                seen_ids.add(aid)
        if not added:
            return thread

        base_body = re.sub(r"\n*## 附件与复现证据[\s\S]*$", "", str(thread["issue_body"])).rstrip()
        updated_body = base_body + "\n\n" + format_attachments_markdown(existing)
        privacy = sanitize_outbound(
            updated_body,
            target_visibility=str(thread["visibility"]),
            extra_private_terms=self.private_terms,
        )
        if thread["issue_number"] is not None:
            if not privacy.passed:
                raise RuntimeError("Outbound privacy gate blocked issue update: " + ", ".join(privacy.blocked_reasons))
            self.backend.update_issue(
                str(thread["repo_slug"]),
                int(thread["issue_number"]),
                body=privacy.sanitized_text,
            )
        now = int(time.time())
        names = "、".join(str(a.get("filename") or a.get("id")) for a in added[:3])
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE threads
                SET issue_body = ?, attachments_json = ?, privacy_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    privacy.sanitized_text,
                    json.dumps(existing, ensure_ascii=False),
                    json.dumps(
                        {
                            "passed": privacy.passed,
                            "redactions": list(privacy.redactions),
                            "blocked_reasons": list(privacy.blocked_reasons),
                        },
                        ensure_ascii=False,
                    ),
                    now,
                    thread_id,
                ),
            )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, '[]', ?)",
                (thread_id, "owner", f"补充附件：{names}", now),
            )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, '[]', ?)",
                (thread_id, "steward", f"已挂载 {len(added)} 个附件并重新排版「附件与复现证据」区块。", now),
            )
        return self.get_thread(thread_id)

    def set_title(self, thread_id: str, new_title: str) -> dict[str, Any]:
        cleaned = clean_intake_text(new_title).splitlines()[0].strip() if new_title.strip() else ""
        if not cleaned:
            raise ValueError("title must not be empty")
        _ = self.get_thread(thread_id)
        now = int(time.time())
        with self._connect() as conn:
            conn.execute("UPDATE threads SET title = ?, updated_at = ? WHERE id = ?", (cleaned[:110], now, thread_id))
        return self.get_thread(thread_id)

    def set_body(self, thread_id: str, new_body: str) -> dict[str, Any]:
        """Directly update the draft/issue Markdown body while enforcing the outbound privacy gate."""
        stripped = new_body.strip()
        if not stripped:
            raise ValueError("issue_body must not be empty")
        thread = self.get_thread(thread_id)
        privacy = sanitize_outbound(
            stripped,
            target_visibility=str(thread["visibility"]),
            extra_private_terms=self.private_terms,
        )
        if thread["issue_number"] is not None:
            if not privacy.passed:
                raise RuntimeError("Outbound privacy gate blocked issue update: " + ", ".join(privacy.blocked_reasons))
            self.backend.update_issue(
                str(thread["repo_slug"]),
                int(thread["issue_number"]),
                body=privacy.sanitized_text,
            )
        now = int(time.time())
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE threads
                SET issue_body = ?, privacy_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    privacy.sanitized_text,
                    json.dumps(
                        {
                            "passed": privacy.passed,
                            "redactions": list(privacy.redactions),
                            "blocked_reasons": list(privacy.blocked_reasons),
                        },
                        ensure_ascii=False,
                    ),
                    now,
                    thread_id,
                ),
            )
        return self.get_thread(thread_id)

    def preview_pulse_item(self, item: dict[str, Any]) -> dict[str, Any]:
        """Enrich a raw pulse dict in-memory with zero-latency triage, repo suggestions, and artifact preview."""
        title = clean_intake_text(str(item.get("title") or ""))
        summary = clean_intake_text(str(item.get("summary") or ""))
        title_stem = title.rstrip("….").strip()
        is_chat = str(item.get("kind") or "") == "chat"
        if summary and (is_chat or not title_stem or title_stem in summary):
            raw_text = summary
        elif title and summary:
            raw_text = f"{title}\n{summary}"
        else:
            raw_text = summary or title or "未命名脉搏"

        triage = triage_intake(raw_text)
        if not triage.needs_issue and triage.kind == "normal_chat":
            workflow = "knowledge_card"
        else:
            workflow = infer_workflow(raw_text, pulse_action=str(item.get("recommended_action") or ""))

        route = self.context.match(raw_text)
        candidates = list(route.candidates)
        if not candidates:
            raw_keys = [str(k).strip() for k in (item.get("projects") or []) if str(k).strip()]
            direct_entries = tuple(p for k in raw_keys if (p := self.context.get_project(k)) is not None)
            candidates = list(self.context._expand_real_repos(direct_entries))

        primary: ProjectEntry | None = candidates[0] if candidates else None
        visibility = primary.visibility if primary else "company"
        title_source = raw_text if (is_chat and title.endswith("…")) else (title or raw_text)
        preview_title = self._derive_title(title_source, primary)
        preview_body = self._compose_issue_body(raw_text, primary, (), [], workflow=workflow)
        privacy = sanitize_outbound(preview_body, target_visibility=visibility, extra_private_terms=self.private_terms)

        enriched = dict(item)
        enriched["title"] = title or str(item.get("title") or "")
        enriched["summary"] = summary or str(item.get("summary") or "")
        enriched["raw_text"] = raw_text
        enriched["triage"] = triage.to_dict()
        enriched["suggested_workflow"] = workflow
        enriched["suggested_project_key"] = primary.key if primary else ""
        enriched["suggested_repo_slug"] = primary.repo_slug if primary else ""
        enriched["suggested_candidates"] = [
            {"key": c.key, "repo_slug": c.repo_slug, "group": c.group, "my_repo": c.my_repo}
            for c in candidates[:4]
        ]
        enriched["preview_title"] = preview_title
        enriched["preview_body"] = privacy.sanitized_text
        enriched["privacy_passed"] = privacy.passed
        return enriched

    def set_workflow(self, thread_id: str, workflow: str) -> dict[str, Any]:
        if workflow not in _VALID_WORKFLOWS:
            raise ValueError(f"Unsupported workflow: {workflow}")
        thread = self.get_thread(thread_id)
        now = int(time.time())
        first_owner = next((m["content"] for m in thread["messages"] if m["role"] == "owner"), thread["title"])
        project = self.context.get_project(str(thread["project_key"])) if thread["project_key"] else None
        related = self.context.match(str(thread["project_key"] or first_owner)).related_pulse
        raw_body = self._compose_issue_body(first_owner, project, related, [], workflow=workflow)
        privacy = sanitize_outbound(
            raw_body, target_visibility=str(thread["visibility"]), extra_private_terms=self.private_terms
        )
        labels = ["agent:auto"] if workflow == "engineering_issue" else [f"workflow:{workflow}"]
        new_status = thread["status"]
        if thread["issue_number"] is None:
            new_status = "preview_ready" if (workflow != "engineering_issue" or project is not None) else "clarifying"
        reply_msg = f"已切换至「{WORKFLOW_LABELS[workflow]}」工作流，并按对应模板刷新右侧预览卡。"
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE threads
                SET status = ?, workflow = ?, issue_body = ?, labels_json = ?, privacy_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    new_status,
                    workflow,
                    privacy.sanitized_text,
                    json.dumps(labels, ensure_ascii=False),
                    json.dumps(
                        {
                            "passed": privacy.passed,
                            "redactions": list(privacy.redactions),
                            "blocked_reasons": list(privacy.blocked_reasons),
                        },
                        ensure_ascii=False,
                    ),
                    now,
                    thread_id,
                ),
            )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, '[]', ?)",
                (thread_id, "steward", reply_msg, now),
            )
        return self.get_thread(thread_id)

    def reply(self, thread_id: str, text: str, *, choice_id: str | None = None) -> dict[str, Any]:
        thread = self.get_thread(thread_id)
        cleaned = text.strip()
        if not cleaned and not choice_id:
            raise ValueError("reply text or choice_id is required")
        now = int(time.time())

        if choice_id == "archive_context_only":
            return self.archive_context_only(thread_id, note=cleaned)

        if choice_id and choice_id.startswith("workflow:"):
            wf = choice_id.split(":", 1)[1]
            return self.set_workflow(thread_id, wf)

        if choice_id and choice_id.startswith("select_project:"):
            key = choice_id.split(":", 1)[1]
            chosen = self.context.get_project(key)
            if chosen is None:
                raise ValueError(f"Unknown project key: {key}")
            return self._switch_project(thread, chosen, cleaned or f"选择项目 {chosen.repo_slug}", now)

        if choice_id and choice_id.startswith("scope:"):
            scope_label = "缺陷排查与最小修复" if choice_id.endswith("bugfix") else "新需求设计与实现"
            return self._append_clarification(thread, cleaned or f"按{scope_label}处理", now)

        if thread["issue_number"] is None and _ARCHIVE_ONLY_RE.search(cleaned):
            return self.archive_context_only(thread_id, note=cleaned)

        # Natural-language state control when an issue is already linked.
        if thread["issue_number"] is not None:
            if _CLOSE_RE.search(cleaned):
                return self.transition_issue_state(thread_id, "closed", note=cleaned)
            if _PAUSE_RE.search(cleaned):
                return self.transition_issue_state(thread_id, "paused", note=cleaned)
            if _RESUME_RE.search(cleaned):
                return self.transition_issue_state(thread_id, "active", note=cleaned)

        # Check if user explicitly named another project while clarifying.
        route = self.context.match(cleaned)
        if (
            route.status == "matched"
            and route.candidates[0].key != thread["project_key"]
            and thread["issue_number"] is None
        ):
            return self._switch_project(thread, route.candidates[0], cleaned, now)

        return self._append_clarification(thread, cleaned, now)

    def set_project(self, thread_id: str, project_key: str) -> dict[str, Any]:
        """Manually switch the target project before an Issue is created, refreshing context & privacy gate."""
        thread = self.get_thread(thread_id)
        if thread["issue_number"] is not None:
            raise RuntimeError("Cannot change target project after a GitHub Issue has been created")
        chosen = self.context.get_project(project_key)
        if chosen is None:
            raise ValueError(f"Unknown project key: {project_key}")
        now = int(time.time())
        return self._switch_project(thread, chosen, f"手动切换目标项目为 {chosen.repo_slug}", now)

    def _switch_project(
        self, thread: dict[str, Any], project: ProjectEntry, owner_text: str, now: int
    ) -> dict[str, Any]:
        first_owner = next((m["content"] for m in thread["messages"] if m["role"] == "owner"), thread["title"])
        related = self.context.match(project.key).related_pulse
        workflow = str(thread.get("workflow") or "engineering_issue")
        raw_body = self._compose_issue_body(
            first_owner, project, related, [f"目标仓已确认为 {project.repo_slug}"], workflow=workflow
        )
        privacy = sanitize_outbound(
            raw_body, target_visibility=project.visibility, extra_private_terms=self.private_terms
        )
        title = self._derive_title(first_owner, project)
        labels = ["agent:auto"] if workflow == "engineering_issue" else [f"workflow:{workflow}"]
        reply_msg = f"目标仓库已切换为 `{project.repo_slug}`，右侧预览卡与出口隐私阀已同步刷新。"
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE threads
                SET status = ?, project_key = ?, repo_slug = ?, visibility = ?, title = ?,
                    issue_body = ?, labels_json = ?, choices_json = '[]', privacy_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    "preview_ready",
                    project.key,
                    project.repo_slug,
                    project.visibility,
                    title,
                    privacy.sanitized_text,
                    json.dumps(labels, ensure_ascii=False),
                    json.dumps(
                        {
                            "passed": privacy.passed,
                            "redactions": list(privacy.redactions),
                            "blocked_reasons": list(privacy.blocked_reasons),
                        },
                        ensure_ascii=False,
                    ),
                    now,
                    thread["id"],
                ),
            )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, '[]', ?)",
                (thread["id"], "owner", owner_text, now),
            )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, '[]', ?)",
                (thread["id"], "steward", reply_msg, now),
            )
        return self.get_thread(str(thread["id"]))

    def _append_clarification(self, thread: dict[str, Any], owner_text: str, now: int) -> dict[str, Any]:
        updated_body = thread["issue_body"].rstrip() + f"\n\n### 补充要求\n- {owner_text}"
        privacy = sanitize_outbound(
            updated_body,
            target_visibility=str(thread["visibility"]),
            extra_private_terms=self.private_terms,
        )
        new_status = thread["status"]
        labels = list(thread["labels"])
        if thread["issue_number"] is None and thread["project_key"]:
            new_status = "preview_ready"
            labels = ["agent:auto"]
        if thread["issue_number"] is not None:
            if not privacy.passed:
                raise RuntimeError("Outbound privacy gate blocked issue update: " + ", ".join(privacy.blocked_reasons))
            self.backend.update_issue(
                str(thread["repo_slug"]), int(thread["issue_number"]), body=privacy.sanitized_text
            )
            reply_msg = f"已把你的补充要求同步更新到 GitHub Issue `#{thread['issue_number']}` 正文。"
        else:
            reply_msg = "已按你的补充要求刷新右侧 Issue 预览卡，旧稿已作废。"
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE threads
                SET status = ?, issue_body = ?, labels_json = ?, choices_json = '[]', privacy_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    new_status,
                    privacy.sanitized_text,
                    json.dumps(labels, ensure_ascii=False),
                    json.dumps(
                        {
                            "passed": privacy.passed,
                            "redactions": list(privacy.redactions),
                            "blocked_reasons": list(privacy.blocked_reasons),
                        },
                        ensure_ascii=False,
                    ),
                    now,
                    thread["id"],
                ),
            )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, '[]', ?)",
                (thread["id"], "owner", owner_text, now),
            )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, '[]', ?)",
                (thread["id"], "steward", reply_msg, now),
            )
        return self.get_thread(str(thread["id"]))

    def archive_context_only(self, thread_id: str, *, note: str = "") -> dict[str, Any]:
        """Mark a thread as not needing a GitHub Issue and persist a concise entry into context_summaries."""
        thread = self.get_thread(thread_id)
        if thread["issue_number"] is not None:
            raise RuntimeError("Thread already has a linked GitHub Issue; close or pause it instead")
        now = int(time.time())
        first_owner = next((m["content"] for m in thread["messages"] if m["role"] == "owner"), thread["title"])
        compact_summary = re.sub(r"\s+", " ", first_owner).strip()
        if note and note not in compact_summary and not _ARCHIVE_ONLY_RE.fullmatch(note.strip()):
            compact_summary = f"{compact_summary}（补充：{note.strip()}）"
        if len(compact_summary) > 220:
            compact_summary = compact_summary[:219].rstrip() + "…"
        triage_kind = str((thread.get("triage") or {}).get("kind") or "normal_chat")
        reply_msg = (
            "已标记为「不需要创建 Issue」并归档至上下文总结（状态：`context_only`），不会创建 GitHub Issue。"
            "如需反悔，可随时在右侧切换工作流重新转为建单。"
        )
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE threads
                SET status = 'context_only', labels_json = ?, choices_json = '[]', updated_at = ?
                WHERE id = ?
                """,
                (json.dumps(["context:archived"], ensure_ascii=False), now, thread_id),
            )
            conn.execute(
                """
                INSERT INTO context_summaries (thread_id, project_key, title, summary, triage_kind, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(thread_id) DO UPDATE SET
                    project_key = excluded.project_key,
                    title = excluded.title,
                    summary = excluded.summary,
                    triage_kind = excluded.triage_kind,
                    created_at = excluded.created_at
                """,
                (
                    thread_id,
                    str(thread["project_key"]),
                    str(thread["title"]),
                    compact_summary,
                    triage_kind,
                    now,
                ),
            )
            if note:
                conn.execute(
                    "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) "
                    "VALUES (?, ?, ?, '[]', ?)",
                    (thread_id, "owner", note, now),
                )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, '[]', ?)",
                (thread_id, "steward", reply_msg, now),
            )
        self._emit_summary_sink(
            {
                "thread_id": thread_id,
                "action": "archived",
                "kind": triage_kind,
                "project_key": str(thread["project_key"]),
                "title": str(thread["title"]),
                "summary": compact_summary,
                "updated_at": now,
            }
        )
        return self.get_thread(thread_id)

    def unarchive_thread(self, thread_id: str) -> dict[str, Any]:
        """Single-key Undo (Z): restore a context_only or artifact_saved thread back to active triage."""
        thread = self.get_thread(thread_id)
        if thread["status"] not in {"context_only", "artifact_saved"}:
            return thread
        now = int(time.time())
        workflow = str(thread.get("workflow") or "engineering_issue")
        restored_status = (
            "preview_ready" if (workflow != "engineering_issue" or thread["project_key"]) else "clarifying"
        )
        labels = ["agent:auto"] if workflow == "engineering_issue" else [f"workflow:{workflow}"]
        artifact_p = str(thread.get("artifact_path") or "")
        if artifact_p:
            with contextlib.suppress(OSError):
                Path(artifact_p).unlink(missing_ok=True)
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE threads
                SET status = ?, labels_json = ?, artifact_path = '', updated_at = ?
                WHERE id = ?
                """,
                (restored_status, json.dumps(labels, ensure_ascii=False), now, thread_id),
            )
            conn.execute("DELETE FROM context_summaries WHERE thread_id = ?", (thread_id,))
        self._emit_summary_sink({"thread_id": thread_id, "action": "unarchived", "updated_at": now})
        return self.get_thread(thread_id)

    def save_local_artifact(self, thread_id: str) -> dict[str, Any]:
        """Persist non-engineering workflows (content_draft / video_recipe / knowledge_card) to local Markdown."""
        thread = self.get_thread(thread_id)
        if thread["issue_number"] is not None:
            raise RuntimeError("Thread already has a linked GitHub Issue")
        now = int(time.time())
        workflow = str(thread.get("workflow") or "knowledge_card")
        self.artifact_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        slug = re.sub(r"[^A-Za-z0-9\u4e00-\u9fff_-]+", "-", str(thread["title"])).strip("-")[:36] or "draft"
        out_path = self.artifact_dir / f"{thread_id}-{workflow}-{slug}.md"
        md_text = (
            f"# {thread['title']}\n\n"
            f"- 工作流：`{workflow}`\n"
            f"- 关联项目：`{thread['project_key'] or '通用'}`\n\n"
            f"{thread['issue_body']}\n"
        )
        out_path.write_text(md_text, encoding="utf-8")
        summary_line = re.sub(r"\s+", " ", str(thread["issue_body"])).strip()[:200]
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE threads
                SET status = 'artifact_saved', labels_json = ?, artifact_path = ?, choices_json = '[]', updated_at = ?
                WHERE id = ?
                """,
                (json.dumps([f"saved:{workflow}"], ensure_ascii=False), str(out_path), now, thread_id),
            )
            conn.execute(
                """
                INSERT INTO context_summaries (thread_id, project_key, title, summary, triage_kind, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(thread_id) DO UPDATE SET
                    project_key = excluded.project_key,
                    title = excluded.title,
                    summary = excluded.summary,
                    triage_kind = excluded.triage_kind,
                    created_at = excluded.created_at
                """,
                (thread_id, str(thread["project_key"]), str(thread["title"]), summary_line, workflow, now),
            )
        self._emit_summary_sink(
            {
                "thread_id": thread_id,
                "action": "artifact_saved",
                "kind": workflow,
                "project_key": str(thread["project_key"]),
                "title": str(thread["title"]),
                "summary": summary_line,
                "artifact_path": str(out_path),
                "updated_at": now,
            }
        )
        return self.get_thread(thread_id)

    def handled_pulse_ids(self) -> set[str]:
        """Return pulse IDs already resolved (archived as context_only, linked to an Issue, or closed)."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT t.pulse_id, m.content AS first_msg
                FROM threads t
                LEFT JOIN messages m ON m.id = (
                    SELECT MIN(id) FROM messages WHERE thread_id = t.id AND role = 'owner'
                )
                WHERE t.status IN ('context_only', 'artifact_saved', 'issue_linked', 'closed')
                """
            ).fetchall()
        handled = {str(r["pulse_id"]) for r in rows if str(r["pulse_id"] or "").strip()}
        legacy_msgs = [str(r["first_msg"] or "") for r in rows if not str(r["pulse_id"] or "").strip()]
        if legacy_msgs:
            for item in self.context.pulse_items:
                sig = f"{item.title}\n{item.summary}"
                alt_sig = f"{item.title}：{item.summary}"
                if any(msg in (sig, alt_sig) or (item.summary and item.summary in msg) for msg in legacy_msgs):
                    handled.add(item.item_id)
        return handled

    def list_context_summaries(self, *, limit: int = 30) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT thread_id, project_key, title, summary, triage_kind, created_at
                FROM context_summaries
                ORDER BY created_at DESC, id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "thread_id": str(r["thread_id"]),
                "project_key": str(r["project_key"]),
                "title": str(r["title"]),
                "summary": str(r["summary"]),
                "triage_kind": str(r["triage_kind"]),
                "created_at": int(r["created_at"]),
            }
            for r in rows
        ]

    def publish_issue(self, thread_id: str) -> dict[str, Any]:
        thread = self.get_thread(thread_id)
        if thread["status"] == "context_only":
            raise RuntimeError("Thread is archived as context_only; switch workflow before creating an Issue")
        if not thread["project_key"] or thread["repo_slug"] == "unassigned":
            raise RuntimeError("Cannot create GitHub Issue before a target project is selected")
        if thread["issue_number"] is not None:
            return thread
        privacy = sanitize_outbound(
            str(thread["issue_body"]),
            target_visibility=str(thread["visibility"]),
            extra_private_terms=self.private_terms,
        )
        if not privacy.passed:
            raise RuntimeError("Outbound privacy gate blocked issue creation: " + ", ".join(privacy.blocked_reasons))
        labels = tuple(dict.fromkeys([*thread["labels"], "agent:auto"]))
        labels = tuple(lbl for lbl in labels if lbl != "needs-clarification")
        receipt = self.backend.create_issue(
            str(thread["repo_slug"]),
            str(thread["title"]),
            privacy.sanitized_text,
            labels,
        )
        now = int(time.time())
        reply_msg = (
            f"已创建 GitHub Issue `{receipt.repo}#{receipt.number}` 并挂载 `agent:auto`，"
            "随时可说“暂停”或“补充要求”。"
        )
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE threads
                SET status = 'issue_linked', issue_number = ?, issue_url = ?, labels_json = ?,
                    choices_json = '[]', updated_at = ?
                WHERE id = ?
                """,
                (receipt.number, receipt.url, json.dumps(list(receipt.labels), ensure_ascii=False), now, thread_id),
            )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, '[]', ?)",
                (thread_id, "steward", reply_msg, now),
            )
        return self.get_thread(thread_id)

    def transition_issue_state(self, thread_id: str, action: str, *, note: str = "") -> dict[str, Any]:
        thread = self.get_thread(thread_id)
        if thread["issue_number"] is None:
            raise RuntimeError("No GitHub Issue is linked to this thread yet")
        repo = str(thread["repo_slug"])
        num = int(thread["issue_number"])
        now = int(time.time())

        if action == "paused":
            receipt = self.backend.update_issue(
                repo, num, add_labels=("agent:blocked", "needs-decision"), remove_labels=("agent:auto",)
            )
            status = "paused"
            reply_msg = f"已将 `{repo}#{num}` 切换为暂停（`agent:blocked` + `needs-decision`），等待你确认后再恢复。"
        elif action == "active":
            receipt = self.backend.update_issue(
                repo, num, add_labels=("agent:auto",), remove_labels=("agent:blocked", "needs-decision"), state="open"
            )
            status = "issue_linked"
            reply_msg = f"已恢复 `{repo}#{num}` 并挂回 `agent:auto`。"
        elif action == "closed":
            receipt = self.backend.update_issue(
                repo, num, remove_labels=("agent:auto",), state="closed"
            )
            status = "closed"
            reply_msg = f"已关闭 `{repo}#{num}`。"
        else:
            raise ValueError(f"Unsupported issue state action: {action}")

        with self._connect() as conn:
            conn.execute(
                "UPDATE threads SET status = ?, labels_json = ?, updated_at = ? WHERE id = ?",
                (status, json.dumps(list(receipt.labels), ensure_ascii=False), now, thread_id),
            )
            if note:
                conn.execute(
                    "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) "
                    "VALUES (?, ?, ?, '[]', ?)",
                    (thread_id, "owner", note, now),
                )
            conn.execute(
                "INSERT INTO messages (thread_id, role, content, evidence_json, created_at) VALUES (?, ?, ?, '[]', ?)",
                (thread_id, "steward", reply_msg, now),
            )
        return self.get_thread(thread_id)

    @staticmethod
    def _row_to_thread(row: sqlite3.Row, msgs: list[sqlite3.Row]) -> dict[str, Any]:
        keys = row.keys()
        return {
            "id": str(row["id"]),
            "status": str(row["status"]),
            "workflow": str(row["workflow"]),
            "triage": json.loads(str(row["triage_json"] or "{}")),
            "pulse_id": str(row["pulse_id"] or ""),
            "artifact_path": str(row["artifact_path"] or "") if "artifact_path" in keys else "",
            "attachments": json.loads(str(row["attachments_json"] or "[]")) if "attachments_json" in keys else [],
            "project_key": str(row["project_key"]),
            "repo_slug": str(row["repo_slug"]),
            "visibility": str(row["visibility"]),
            "title": str(row["title"]),
            "issue_body": str(row["issue_body"]),
            "labels": json.loads(str(row["labels_json"])),
            "choices": json.loads(str(row["choices_json"])),
            "issue_number": row["issue_number"],
            "issue_url": str(row["issue_url"]),
            "privacy": json.loads(str(row["privacy_json"])),
            "created_at": int(row["created_at"]),
            "updated_at": int(row["updated_at"]),
            "messages": [
                {
                    "role": str(m["role"]),
                    "content": str(m["content"]),
                    "evidence": json.loads(str(m["evidence_json"])),
                    "created_at": int(m["created_at"]),
                }
                for m in msgs
            ],
        }

    def list_threads(self) -> list[dict[str, Any]]:
        """Batch-fetch recent threads and their messages in a single SQLite connection (zero N+1)."""
        with self._connect() as conn:
            t_rows = conn.execute("SELECT * FROM threads ORDER BY updated_at DESC, id DESC LIMIT 50").fetchall()
            if not t_rows:
                return []
            t_ids = [str(r["id"]) for r in t_rows]
            placeholders = ",".join("?" for _ in t_ids)
            m_rows = conn.execute(
                f"SELECT thread_id, role, content, evidence_json, created_at FROM messages "
                f"WHERE thread_id IN ({placeholders}) ORDER BY id ASC",
                t_ids,
            ).fetchall()
        msgs_by_tid: dict[str, list[sqlite3.Row]] = {tid: [] for tid in t_ids}
        for m in m_rows:
            msgs_by_tid[str(m["thread_id"])].append(m)
        return [self._row_to_thread(r, msgs_by_tid[str(r["id"])]) for r in t_rows]

    def get_thread(self, thread_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM threads WHERE id = ?", (thread_id,)).fetchone()
            if row is None:
                raise KeyError(f"Thread not found: {thread_id}")
            msgs = conn.execute(
                "SELECT role, content, evidence_json, created_at FROM messages WHERE thread_id = ? ORDER BY id ASC",
                (thread_id,),
            ).fetchall()
        return self._row_to_thread(row, msgs)
