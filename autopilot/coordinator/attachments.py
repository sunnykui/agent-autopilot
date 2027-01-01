"""Safe local multimodal attachment store and analyzer for Steward Command Deck.

Supports images, PDFs, audio, video, logs/text, and generic files without bloating Git.
All model endpoints are strictly operator-supplied via environment variables (no hardcoded hosts).
"""

from __future__ import annotations

import base64
import hashlib
import json
import mimetypes
import os
import re
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MiB per attachment
_SAFE_ID_RE = re.compile(r"^[0-9a-f]{24}\.[a-z0-9]{1,8}$")
_IMAGE_EXTS = frozenset({".png", ".jpg", ".jpeg", ".webp", ".gif"})
_PDF_EXTS = frozenset({".pdf"})
_AUDIO_EXTS = frozenset({".mp3", ".wav", ".m4a", ".ogg", ".flac", ".aac"})
_VIDEO_EXTS = frozenset({".mp4", ".mov", ".webm", ".mkv"})
_TEXT_EXTS = frozenset({".txt", ".md", ".log", ".json", ".csv", ".yaml", ".yml", ".py", ".ts", ".js", ".go", ".sql"})
_ALLOWED_EXTS = _IMAGE_EXTS | _PDF_EXTS | _AUDIO_EXTS | _VIDEO_EXTS | _TEXT_EXTS | {".zip", ".har"}
_SECRET_REDACT_RE = re.compile(
    r"(?:-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    r"|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
    r"|\bsk-[A-Za-z0-9_-]{20,}\b"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b)"
)


@dataclass(frozen=True)
class AttachmentMeta:
    att_id: str
    filename: str
    ext: str
    kind: str  # "image" | "pdf" | "audio" | "video" | "text" | "file"
    mime_type: str
    size_bytes: int
    summary: str
    coverage: str  # "vision_analyzed" | "pdf_analyzed" | "text_excerpt" | "metadata_only"
    preview_url: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.att_id,
            "filename": self.filename,
            "ext": self.ext,
            "kind": self.kind,
            "mime_type": self.mime_type,
            "size_bytes": self.size_bytes,
            "summary": self.summary,
            "coverage": self.coverage,
            "preview_url": self.preview_url,
        }


def _classify_ext(ext: str) -> str:
    low = ext.lower()
    if low in _IMAGE_EXTS:
        return "image"
    if low in _PDF_EXTS:
        return "pdf"
    if low in _AUDIO_EXTS:
        return "audio"
    if low in _VIDEO_EXTS:
        return "video"
    if low in _TEXT_EXTS:
        return "text"
    return "file"


def _human_size(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / (1024 * 1024):.1f} MB"


def _safe_filename(raw: str) -> tuple[str, str]:
    base = Path(str(raw or "attachment.bin")).name
    base = re.sub(r"[\r\n\t\"'`<>|]+", "_", base).strip(" .") or "attachment.bin"
    ext = Path(base).suffix.lower() or ".txt"
    if ext not in _ALLOWED_EXTS:
        raise ValueError(f"Unsupported attachment extension: {ext}")
    return base[:96], ext


def _probe_media_duration(path: Path) -> str:
    try:
        proc = subprocess.run(
            [
                "ffprobe",
                "-v",
                "error",
                "-show_entries",
                "format=duration,format_name",
                "-of",
                "json",
                str(path),
            ],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=6,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return ""
        data = json.loads(proc.stdout)
        fmt = data.get("format") or {}
        dur = float(fmt.get("duration") or 0)
        name = str(fmt.get("format_name") or "").split(",")[0]
        bits = []
        if dur > 0:
            bits.append(f"时长 {dur:.1f}s")
        if name:
            bits.append(f"格式 {name}")
        return " · ".join(bits)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return ""


def _call_vision_endpoint(data_url: str, prompt: str) -> str:
    """Optional vision/PDF analysis via STEWARD_VISION_URL (+ optional STEWARD_VISION_FALLBACK_URL)."""
    primary_url = os.environ.get("STEWARD_VISION_URL", "").strip()
    primary_model = os.environ.get("STEWARD_VISION_MODEL", "").strip()
    fb_url = os.environ.get("STEWARD_VISION_FALLBACK_URL", "").strip()
    fb_model = os.environ.get("STEWARD_VISION_FALLBACK_MODEL", "").strip()
    attempts: list[tuple[str, str]] = []
    if primary_url and primary_model:
        attempts.append((primary_url, primary_model))
    if fb_url and fb_model:
        attempts.append((fb_url, fb_model))
    if not attempts:
        return ""

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for url, model in attempts:
        payload = {
            "model": model,
            "temperature": 0,
            "max_tokens": 180,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": prompt},
                        {"type": "image_url", "image_url": {"url": data_url}},
                    ],
                }
            ],
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with opener.open(req, timeout=14) as resp:
                parsed = json.loads(resp.read().decode("utf-8", errors="replace"))
            text = str(parsed["choices"][0]["message"]["content"]).strip()
            if text:
                return _SECRET_REDACT_RE.sub("[REDACTED]", text)[:420]
        except (OSError, urllib.error.URLError, TimeoutError, KeyError, IndexError, ValueError):
            continue
    return ""


class AttachmentStore:
    """Content-addressed local upload store isolated outside Git repositories."""

    def __init__(self, root_dir: Path) -> None:
        self.root_dir = root_dir.resolve()
        self.root_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.root_dir, 0o700)

    def save_bytes(self, filename: str, raw: bytes, *, analyze: bool = True) -> dict[str, Any]:
        if not raw:
            raise ValueError("attachment payload is empty")
        if len(raw) > MAX_UPLOAD_BYTES:
            raise ValueError(f"attachment exceeds max size ({MAX_UPLOAD_BYTES // (1024 * 1024)} MB)")
        safe_name, ext = _safe_filename(filename)
        digest = hashlib.sha256(raw).hexdigest()[:24]
        att_id = f"{digest}{ext}"
        dest = (self.root_dir / att_id).resolve()
        if dest.parent != self.root_dir:
            raise ValueError("invalid attachment path")
        if not dest.exists():
            dest.write_bytes(raw)
            os.chmod(dest, 0o600)

        kind = _classify_ext(ext)
        mime_type = mimetypes.guess_type(safe_name)[0] or "application/octet-stream"
        summary = ""
        coverage = "metadata_only"

        if kind == "text":
            excerpt = raw[:4096].decode("utf-8", errors="replace").strip()
            excerpt = _SECRET_REDACT_RE.sub("[REDACTED]", excerpt)
            excerpt = re.sub(r"\s+", " ", excerpt)[:320]
            summary = f"文本摘录：{excerpt}" if excerpt else "空文本文件"
            coverage = "text_excerpt"
        elif kind in {"audio", "video"}:
            probe = _probe_media_duration(dest)
            summary = f"{kind} 媒体文件（{probe or _human_size(len(raw))}，原件仅存本机，可补充转写或关键帧）"
            coverage = "metadata_only"
        elif kind == "image" and analyze and len(raw) <= 8 * 1024 * 1024:
            b64 = base64.b64encode(raw).decode("ascii")
            prompt = "请用不超过3句话提取这张截图里的关键报错文字、界面状态与可复现线索。不要编造。"
            vision_text = _call_vision_endpoint(f"data:{mime_type};base64,{b64}", prompt)
            if vision_text:
                summary = f"画面识别：{vision_text}"
                coverage = "vision_analyzed"
            else:
                summary = f"图片附件（{_human_size(len(raw))}，原件已留本机待补充或手动粘贴进 Issue）"
        elif kind == "pdf":
            summary = f"PDF 文档（{_human_size(len(raw))}，原件已留本机）"
            coverage = "metadata_only"
        else:
            summary = f"附件（{_human_size(len(raw))}，原件已留本机）"

        meta = AttachmentMeta(
            att_id=att_id,
            filename=safe_name,
            ext=ext,
            kind=kind,
            mime_type=mime_type,
            size_bytes=len(raw),
            summary=summary,
            coverage=coverage,
            preview_url=f"/api/deck/attachments/{att_id}",
        )
        return meta.to_dict()

    def resolve_path(self, att_id: str) -> Path:
        if not _SAFE_ID_RE.fullmatch(att_id):
            raise ValueError("invalid attachment id")
        path = (self.root_dir / att_id).resolve()
        if path.parent != self.root_dir or not path.is_file():
            raise FileNotFoundError(f"attachment not found: {att_id}")
        return path


def format_attachments_markdown(attachments: list[dict[str, Any]]) -> str:
    """Render clean, Issue-ready Markdown evidence block for uploaded multimodal attachments."""
    if not attachments:
        return ""
    type_labels = {
        "image": "截图/图片",
        "pdf": "PDF 文档",
        "audio": "音频",
        "video": "视频",
        "text": "文本/日志",
        "file": "文件",
    }
    lines = ["## 附件与复现证据"]
    for idx, att in enumerate(attachments, 1):
        name = str(att.get("filename") or att.get("id") or f"attachment-{idx}")
        kind = type_labels.get(str(att.get("kind") or "file"), "文件")
        size_s = _human_size(int(att.get("size_bytes") or 0))
        cov = str(att.get("coverage") or "metadata_only")
        summary = str(att.get("summary") or "").strip()
        lines.append(f"- **[{kind}] `{name}`**（{size_s} · `{cov}`）")
        if summary:
            lines.append(f"  - {summary}")
    return "\n".join(lines)
