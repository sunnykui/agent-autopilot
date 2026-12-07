"""Reading a public web page that a ticket links to (SPEC §5.4 rule 13).

Only the gate does this, and only for hosts the owner listed for the repository (``intake.read_hosts``). The
page is untrusted text. The rules that keep it from being a way into the gate's network:

* http and https only, the default ports only, no user name in the address;
* the host name is resolved here, every address it resolves to must be a public one (no loopback, private,
  link-local, metadata-service, multicast or reserved address), and the connection goes to the address that
  was checked, so a name that answers differently a second time gains nothing;
* a redirect is followed only within the same host (and never from https to http), at most 3 times; a redirect
  to another host is usually a login page and is refused;
* 15 seconds in all, at most 200 000 bytes, text-like content only; HTML is reduced to its text.

Pages that need a login are not read: the answer says so.
"""

from __future__ import annotations

import contextlib
import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
import urllib.parse
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import partial
from html.parser import HTMLParser

TIMEOUT_SECONDS = 15.0
MAX_BYTES = 200_000
MAX_HOPS = 3
_TEXT_TYPES = ("text/html", "application/xhtml+xml", "text/plain", "text/markdown", "application/json", "text/csv")
_SKIPPED = frozenset({"script", "style", "noscript", "template", "svg"})
MIN_TEXT = 200  # a web page with less visible text than this is a login wall or a page a script fills in
SHELL_TEXT = 600  # an empty mount point (a single-page app's root) with less text than this is such a page
_SHELL = re.compile(r"<div[^>]*\bid\s*=\s*[\"']?(?:root|__next|app|__nuxt)[\"']?[^>]*>\s*</div>", re.I)
UNREADABLE = "no readable text (a script-rendered page)"


class PageRefused(Exception):
    """The page is not read; the message says why (it is shown to the models and the owner)."""


@dataclass(frozen=True)
class Reply:
    status: int
    headers: dict[str, str]  # keys in lower case
    body: bytes  # at most the limit asked for, plus one byte to show it was cut


Resolver = Callable[[str, int], Sequence[str]]
#: (scheme, host, port, address checked, path with query, byte limit, seconds left) -> reply
Sender = Callable[[str, str, int, str, str, int, float], Reply]


_NAT64 = ipaddress.ip_network("64:ff9b::/96")
# Local-use NAT64, Teredo and the discard prefix: tunnels and translators that can reach private hosts.
_NOT_PUBLIC_V6 = tuple(ipaddress.ip_network(n) for n in ("64:ff9b:1::/48", "2001::/32", "100::/64"))
MAX_ADDRESSES = 4  # addresses of one host that are tried in turn


def public(address: str) -> bool:
    """Whether ``address`` is a public unicast address a page may be fetched from."""
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return public(str(ip.ipv4_mapped))  # ::ffff:127.0.0.1 is 127.0.0.1
        if ip.sixtofour is not None:
            return public(str(ip.sixtofour))  # 2002:7f00:1:: carries 127.0.0.1
        if ip in _NAT64:
            return public(str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)))  # 64:ff9b::7f00:1 carries 127.0.0.1
        if any(ip in net for net in _NOT_PUBLIC_V6):
            return False
    return (
        ip.is_global
        and not (ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_private)
        and not (ip.is_reserved or ip.is_unspecified)
    )


def host_listed(host: str, patterns: Sequence[str]) -> bool:
    """``host`` is one of ``patterns``: a name, or ``*.name`` for every sub-domain of it (not the name itself)."""
    host = host.lower().rstrip(".")
    for raw in patterns:
        pattern = raw.lower().rstrip(".")
        if pattern.startswith("*."):
            if host.endswith(pattern[1:]) and len(host) > len(pattern) - 1:
                return True
        elif host == pattern:
            return True
    return False


def valid_pattern(pattern: str) -> bool:
    """A host name as written in the configuration: letters, digits, dots and dashes, optionally ``*.`` first.
    An address, a port or a path is not a host name here."""
    name = pattern[2:] if pattern.startswith("*.") else pattern
    labels = name.split(".")
    if len(labels) < 2 or not all(re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?", label) for label in labels):
        return False
    return not re.fullmatch(r"[0-9.]+", name)  # an IPv4 address


def _within(seconds: float, call: Callable[[], Sequence[str]]) -> Sequence[str]:
    """``call()``, abandoned (its thread left to finish alone) when it takes longer than ``seconds``: a name
    lookup cannot be interrupted any other way."""
    box: list[Sequence[str] | BaseException] = []

    def run() -> None:
        try:
            box.append(call())
        except BaseException as error:  # noqa: BLE001 - handed to the caller
            box.append(error)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(max(seconds, 0.0))
    if not box:
        raise PageRefused("the page was too slow (the name did not resolve in time)")
    if isinstance(box[0], BaseException):
        raise box[0]
    return box[0]


def _resolve(host: str, port: int) -> list[str]:
    try:
        found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as error:
        raise PageRefused(f"the name {host} does not resolve ({type(error).__name__})") from error
    return list(dict.fromkeys(str(item[4][0]) for item in found))


class _Pinned(http.client.HTTPConnection):
    """Connects to the address that was checked, whatever the name resolves to now."""

    def __init__(self, host: str, port: int, address: str, timeout: float, tls: bool) -> None:
        super().__init__(host, port, timeout=timeout)
        self._address, self._tls, self._ctx = address, tls, ssl.create_default_context()
        self.cancelled = False

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._ctx.wrap_socket(sock, server_hostname=self.host) if self._tls else sock
        if self.cancelled:  # the deadline passed while connecting
            self.abort()

    def abort(self) -> None:
        """Called from the deadline timer: shut the socket so a blocked read returns at once."""
        self.cancelled = True
        sock = self.sock
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)


def _send(scheme: str, host: str, port: int, address: str, path: str, limit: int, seconds: float) -> Reply:
    deadline = time.monotonic() + seconds
    conn = _Pinned(host, port, address, max(0.1, seconds), scheme == "https")
    # The socket timeout restarts at every byte, so a host that trickles headers or body would hold the gate for
    # ever: an absolute timer shuts the socket at the deadline, whatever the read is blocked in.
    timer = threading.Timer(max(0.05, seconds), conn.abort)
    timer.daemon = True
    timer.start()
    try:
        conn.request("GET", path, headers={"User-Agent": "autopilot-ticket-reader", "Accept-Encoding": "identity",
                                           "Accept": "text/html,text/plain,application/json;q=0.9"})  # fmt: skip
        reply = conn.getresponse()
        chunks: list[bytes] = []
        size = 0
        while size <= limit:
            if time.monotonic() > deadline:
                raise PageRefused("the page was too slow")
            chunk = reply.read(min(8192, limit + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        headers = {k.lower(): v for k, v in reply.getheaders()}
        return Reply(reply.status, headers, b"".join(chunks))
    except (OSError, http.client.HTTPException) as error:
        if conn.cancelled:
            raise PageRefused("the page was too slow") from error
        raise PageRefused(f"the page could not be read ({type(error).__name__})") from error
    finally:
        timer.cancel()
        conn.close()


@dataclass
class PageFetcher:
    """Fetches the pages of the listed hosts. ``resolve`` and ``send`` are replaceable for tests."""

    hosts: tuple[str, ...]
    resolve: Resolver = _resolve
    send: Sender = _send
    seconds: float = TIMEOUT_SECONDS
    max_bytes: int = MAX_BYTES

    def read(self, url: str) -> str:
        """The page's text, or ``PageRefused`` with the reason."""
        deadline = time.monotonic() + self.seconds
        start = _split(url)
        if not host_listed(start.host, self.hosts):
            raise PageRefused("the host is not on this repository's read_hosts list")
        current = start
        for _ in range(MAX_HOPS + 1):
            host, port = current.host, current.port
            addresses = list(_within(deadline - time.monotonic(), partial(self.resolve, host, port)))
            if not addresses or not all(public(a) for a in addresses):
                raise PageRefused("the host resolves to an address that is not public")
            reply = self._first_that_answers(current, addresses, deadline)
            if reply.status in (301, 302, 303, 307, 308):
                where = reply.headers.get("location", "")
                nxt = _split(urllib.parse.urljoin(current.url, where)) if where else None
                if nxt is None or nxt.host != start.host:
                    raise PageRefused("it redirects to another host (a login page, usually); not followed")
                if current.scheme == "https" and nxt.scheme != "https":
                    raise PageRefused("it redirects from https to http; not followed")
                current = nxt
                continue
            return _text_of(reply, self.max_bytes)
        raise PageRefused("too many redirects")


    def _first_that_answers(self, url: _Url, addresses: Sequence[str], deadline: float) -> Reply:
        """The page from the first checked address that connects (a dual-stack name may list an address this host
        cannot reach first); only addresses of the checked list are ever tried."""
        failure = PageRefused("the page could not be read")
        for address in addresses[:MAX_ADDRESSES]:
            left = deadline - time.monotonic()
            if left <= 0:
                raise PageRefused("the page was too slow")
            try:
                return self.send(url.scheme, url.host, url.port, address, url.target, self.max_bytes, left)
            except PageRefused as error:
                if "too slow" in str(error):
                    raise
                failure = error
        raise failure


@dataclass(frozen=True)
class _Url:
    url: str
    scheme: str
    host: str
    port: int
    target: str


def _split(url: str) -> _Url:
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError as error:
        raise PageRefused("the address is not valid") from error
    if parts.scheme not in ("http", "https"):
        raise PageRefused("only http and https addresses are read")
    if parts.username is not None or parts.password is not None:
        raise PageRefused("an address with a user name is not read")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise PageRefused("the address has no host")
    try:
        port = parts.port
    except ValueError as error:
        raise PageRefused("the address has a bad port") from error
    default = 443 if parts.scheme == "https" else 80
    if port not in (None, default):
        raise PageRefused("only the default port is read")
    target = parts.path or "/"
    if parts.query:
        target += f"?{parts.query}"
    return _Url(url, parts.scheme, host, default, target)


def _text_of(reply: Reply, limit: int) -> str:
    if reply.status in (401, 403):
        raise PageRefused("it needs a login")
    if reply.status == 404 or reply.status == 410:
        raise PageRefused("not found")
    if reply.status != 200:
        raise PageRefused(f"the host answered {reply.status}")
    kind = reply.headers.get("content-type", "").split(";")[0].strip().lower()
    if kind not in _TEXT_TYPES:
        raise PageRefused(f"content of type {kind or 'unknown'} is not read")
    match = re.search(r"charset=([\w.-]+)", reply.headers.get("content-type", ""), re.IGNORECASE)
    try:
        text = reply.body[:limit].decode(match.group(1) if match else "utf-8", "replace")
    except LookupError:
        text = reply.body[:limit].decode("utf-8", "replace")
    cut = " [cut: the page is longer than it was read]" if len(reply.body) > limit else ""
    if kind in ("text/html", "application/xhtml+xml"):
        visible = html_text(text).strip()
        if len(visible) < MIN_TEXT or (_SHELL.search(text) and len(visible) < SHELL_TEXT):
            raise PageRefused(UNREADABLE)  # a login wall or a single-page app's shell: not the content
        text = visible
    return text.strip() + cut


class _Text(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _SKIPPED:
            self._skip += 1
        elif tag in ("p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "pre", "section", "article"):
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIPPED:
            self._skip = max(0, self._skip - 1)

    def handle_data(self, data: str) -> None:
        if not self._skip:
            self.parts.append(data)


def html_text(page: str) -> str:
    """The visible text of an HTML page: no scripts, styles or markup, blank runs squeezed."""
    parser = _Text()
    try:
        parser.feed(page)
        parser.close()
    except Exception:  # noqa: BLE001 - broken markup: what was read so far is still the best there is
        pass
    lines = [" ".join(line.split()) for line in "".join(parser.parts).splitlines()]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines))
