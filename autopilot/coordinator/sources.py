"""Anonymous public reads. No account, cookies, selected project text or tools."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import partial

from autopilot.coordinator.routing import Repository
from autopilot.gate.pagefetch import PageRefused

_X = re.compile(r"https://x\.com/([A-Za-z0-9_]{1,15})/status/([1-9][0-9]{5,21})/?")
_PUBLIC = re.compile(r"https://([a-z0-9.-]+)(/[a-zA-Z0-9_./~+-]*)?")
_CUT = " [cut: the page is longer than it was read]"
_BLOCKED = {"github.com", "api.github.com", "raw.githubusercontent.com", "api.fxtwitter.com"}
Get = Callable[[str], str]


@dataclass(frozen=True)
class Source:
    url: str
    status: str
    text: str = ""
    note: str = ""
    kind: str = "page"

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.text.encode()).hexdigest() if self.text else ""

    def line_url(self, quote: str) -> str:
        if not quote or quote not in self.text:
            raise ValueError("missing quotation")
        if self.kind != "code":
            return self.url
        if self.text.count(quote) != 1:
            raise ValueError("ambiguous code reference")
        start = 1 + self.text.count("\n", 0, self.text.index(quote))
        end = start + quote.count("\n")
        return f"{self.url}#L{start}" + (f"-L{end}" if start != end else "")


def _post(url: str, data: str, author: str, identifier: str) -> Source:
    item = json.loads(data)
    tweet = item["tweet"]
    if (
        item.get("code") != 200
        or str(tweet["id"]) != identifier
        or tweet["author"]["screen_name"].casefold() != author.casefold()
        or tweet.get("truncated")
    ):
        raise ValueError("post mismatch")
    if tweet.get("article") is not None:
        blocks = tweet["article"]["content"]["blocks"]
        body = "\n".join(b.get("text") or "" for b in blocks).strip()
        if not body or not isinstance(blocks, list):
            raise ValueError("missing article body")
    else:
        body = tweet["text"].strip()
    if len(re.sub(r"https?://\S+", "", body).strip()) < 8 or "\ufffd" in body:
        raise ValueError("no usable text")
    gaps = [
        label
        for key, label in (("media", "附件未核"), ("quote", "引用帖未核"), ("external", "外链未核"))
        if tweet.get(key)
    ]
    return Source(url, "partial" if gaps else "full", body, " · ".join(["FxEmbed 文字", *gaps]), "post")


def _guarded(url: str, read: Callable[[], Source]) -> Source:
    try:
        return read()
    except TimeoutError:
        return Source(url, "timeout", note="读取超时")
    except PageRefused as exc:
        return Source(url, "timeout" if "too slow" in str(exc) else "restricted", note="未能核对正文或访问受限")
    except (ValueError, TypeError, KeyError, AttributeError, IndexError, RecursionError):
        return Source(url, "restricted", note="原文、作者或版本无法核对")


class Reader:
    def __init__(self, get: Get, hosts: tuple[str, ...], *, fx: bool = False):
        self.get, self.hosts, self.fx = get, hosts, fx

    def _one(self, url: str) -> Source:
        p = _PUBLIC.fullmatch(url)
        if (
            not p
            or len(url) > 600
            or p[1] not in self.hosts
            or p[1] in _BLOCKED
            or any(part in {".", ".."} for part in (p[2] or "").split("/"))
        ):
            return Source("未获准的地址", "denied", note="地址超出读取范围")
        if p[1] == "x.com":
            x = _X.fullmatch(url)
            if not x or not self.fx:
                return Source("未获准的帖子", "denied", note="未启用公开帖文读取或地址不符合要求")
            endpoint = f"https://api.fxtwitter.com/{x[1]}/status/{x[2]}"
            return _post(url, self.get(endpoint), x[1], x[2])
        body = self.get(url)
        cut = body.endswith(_CUT)
        body = body.removesuffix(_CUT).strip()
        if (
            len(body) < 200
            or "\ufffd" in body
            or re.search(
                r"(?:enable javascript to continue|sign in to (?:continue|view)|登录后查看|请先登录)", body[:600], re.I
            )
        ):
            raise ValueError("unusable body")
        return Source(url, "partial" if cut else "full", body, "cut · 只读到部分文本" if cut else "可见文字")

    def collect(self, urls: tuple[str, ...]) -> list[Source]:
        if len(urls) > 6:
            raise ValueError("source limit")
        seen: dict[str, int] = {}
        out: list[Source] = []
        # A single admission authorizes the bounded batch. Deduplicate before
        # starting any reads, preserve input order regardless of completion.
        with ThreadPoolExecutor(max_workers=6) as pool:
            readers = {url: pool.submit(_guarded, url, partial(self._one, url)) for url in dict.fromkeys(urls)}
        for i, url in enumerate(urls, 1):
            if url in seen:
                doc = Source(out[seen[url] - 1].url, "duplicate", note=f"同第 {seen[url]} 项")
            else:
                doc = readers[url].result()
                if doc.digest and doc.digest in seen:
                    doc = Source(url, "duplicate", note=f"正文同第 {seen[doc.digest]} 项")
                elif doc.digest:
                    seen[doc.digest] = i
                seen[url] = i
            out.append(doc)
        return out

    def issue(self, url: str, repo: Repository) -> list[Source]:
        number = repo.issue_number(url)
        if not number:
            return [Source("未获准的工单", "denied", note="工单与只读映射不符")]
        root = "https://api.github.com/repos/" + repo.name

        def ticket() -> Source:
            obj = json.loads(self.get(f"{root}/issues/{number}"))
            if (
                "pull_request" in obj
                or obj["html_url"] != url.rstrip("/")
                or obj["number"] != number
                or obj["state"] not in ("open", "closed")
                or not obj["title"].strip()
            ):
                raise ValueError("issue mismatch")
            text = (obj["title"] + "\n" + (obj.get("body") or "")).strip()
            return Source(url, "full", text, "工单状态 " + obj["state"], "issue")

        docs = [_guarded(url, ticket)]
        if not docs[0].text:
            return docs

        def read_code(path: str) -> Source:
            target = f"https://github.com/{repo.name}/blob/{repo.sha}/{path}"
            return _guarded(target, partial(self._code, root, repo, path, target))

        with ThreadPoolExecutor(max_workers=6) as pool:
            docs.extend(pool.map(read_code, repo.files))
        return docs

    def _code(self, root: str, repo: Repository, path: str, target: str) -> Source:
        obj = json.loads(self.get(f"{root}/contents/{path}?ref={repo.sha}"))
        if (
            obj["download_url"] != f"https://raw.githubusercontent.com/{repo.name}/{repo.sha}/{path}"
            or obj["path"] != path
            or obj["type"] != "file"
            or obj["encoding"] != "base64"
        ):
            raise ValueError("wrong path or revision")
        raw = base64.b64decode(obj["content"].replace("\n", ""), validate=True)
        if not raw or len(raw) != obj["size"] or b"\0" in raw or len(raw) > 200000:
            raise ValueError("missing or truncated source")
        return Source(target, "full", raw.decode("utf-8"), path, "code")
