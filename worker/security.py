"""Browser worker security helpers and the URL policy re-exported by app.harness.url_guard."""
from __future__ import annotations

import asyncio
import concurrent.futures
import hmac
import ipaddress
import logging
import math
import os
import re
import socket
import urllib.parse
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, NamedTuple, Self

log = logging.getLogger(__name__)

CHROMIUM_SECURITY_ARGS: tuple[str, ...] = (
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
    "--disable-quic",
)

_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_IPV4_COMPAT = ipaddress.IPv6Network("::/96")

_BLOCKED_HOSTS = frozenset({
    "localhost",
    "metadata",
    "metadata.goog",
    "metadata.google.internal",
})
_BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".metadata.goog",
)
_NUMERIC_LABEL_RE = re.compile(r"(?:0[xX][0-9a-fA-F]*|[0-9]+)")
_USER_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")


def verify_worker_secret(header: str | None) -> bool:
    """Fail-closed constant-time verification of X-Worker-Secret against WORKER_SHARED_SECRET."""
    expected = os.environ.get("WORKER_SHARED_SECRET", "")
    if not expected or not expected.strip():
        return False
    if not isinstance(header, str) or not header:
        return False
    return hmac.compare_digest(header.encode("utf-8"), expected.encode("utf-8"))


def safe_profile_dir(base_dir: str, user_id: str) -> str:
    """Validate user_id and return a contained profile directory path inside base_dir."""
    if not isinstance(user_id, str) or not _USER_ID_RE.fullmatch(user_id):
        raise ValueError("Invalid user_id for browser profile.")
    base = Path(base_dir).resolve()
    target = (base / user_id).resolve()
    if target == base or not target.is_relative_to(base):
        raise ValueError("Profile path escapes base directory.")
    return str(target)


def _is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True iff `ip` is globally routable and embeds no non-public IPv4 address."""
    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False

    if isinstance(ip, ipaddress.IPv6Address):
        if ip.is_site_local:
            return False
        if ip.ipv4_mapped is not None and not _is_public_ip(ip.ipv4_mapped):
            return False
        if ip.sixtofour is not None and not _is_public_ip(ip.sixtofour):
            return False
        if ip.teredo is not None:
            server_ip, client_ip = ip.teredo
            if not _is_public_ip(server_ip) or not _is_public_ip(client_ip):
                return False
        if ip in _NAT64_LOCAL or ip in _IPV4_COMPAT:
            return False
        if ip in _NAT64_WELL_KNOWN:
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            if not _is_public_ip(embedded):
                return False
    return True


def validate_public_host_port(host: str, port: int, *, resolve_dns: bool = True) -> list[str]:
    """Validate that `host`:`port` is a public unicast endpoint, returning resolved public IP literals."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid URL port: {port!r}")
    if not isinstance(host, str) or not host.strip():
        raise ValueError("URL is missing a hostname.")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in host):
        raise ValueError("Whitespace or control characters are not allowed in hostname.")
    if not host.isascii():
        raise ValueError("Non-ASCII hostnames must be Punycode-encoded.")
    if "%" in host:
        raise ValueError("IPv6 zone identifiers are not allowed.")
    if "\\" in host or "@" in host or "/" in host:
        raise ValueError("Invalid characters in hostname.")

    cleaned_host = host.strip()
    if cleaned_host.startswith("[") and cleaned_host.endswith("]"):
        cleaned_host = cleaned_host[1:-1]
    normalized = cleaned_host.rstrip(".").lower()
    if not normalized:
        raise ValueError("URL is missing a hostname.")
    if normalized in _BLOCKED_HOSTS or normalized.endswith(_BLOCKED_SUFFIXES):
        raise ValueError(f"Blocked internal host: {normalized}")

    try:
        literal_ip = ipaddress.ip_address(normalized)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if not _is_public_ip(literal_ip):
            raise ValueError(f"Non-public IP address blocked: {normalized}")
        return [str(literal_ip)]

    labels = normalized.split(".")
    if all(_NUMERIC_LABEL_RE.fullmatch(label) for label in labels):
        raise ValueError(f"Non-canonical numeric host blocked: {normalized}")
    if "." not in normalized and ":" not in normalized:
        raise ValueError(f"Single-label internal host blocked: {normalized}")

    if not resolve_dns:
        return []
    return _resolve_public_addresses(normalized, port)


def _resolve_public_addresses(normalized: str, port: int) -> list[str]:
    """Resolve once and accept the answer only if every address is public."""
    try:
        infos = socket.getaddrinfo(normalized, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"Unable to resolve host {normalized!r}: {exc}") from exc
    if not infos:
        raise ValueError(f"Host {normalized!r} resolved to no addresses.")

    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        addr = str(info[4][0]).split("%", 1)[0]
        try:
            resolved_ip = ipaddress.ip_address(addr)
        except ValueError as exc:
            raise ValueError(f"Invalid resolved address for {normalized!r}: {addr!r}") from exc
        if not _is_public_ip(resolved_ip):
            raise ValueError(f"Host {normalized!r} resolved to non-public IP: {addr}")
        ip_str = str(resolved_ip)
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    return ips


def _validate_url_with_schemes(
    url: str,
    *,
    schemes: tuple[str, ...],
    default_ports: dict[str, int],
    resolve_dns: bool = True,
) -> tuple[str, str, int, list[str]]:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string.")
    cleaned = url.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError("URL contains control characters.")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in schemes:
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}")

    sep = cleaned.find("://")
    if sep == -1:
        raise ValueError("URL is missing '://'.")
    rest = cleaned[sep + 3 :]
    raw_authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    if any(ch.isspace() for ch in raw_authority):
        raise ValueError("Whitespace is not allowed in URL authority.")
    if "\\" in raw_authority or "\\" in parsed.netloc:
        raise ValueError("Backslashes are not allowed in URL authority.")
    if "@" in raw_authority or parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials are not allowed in URLs.")

    port = parsed.port
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Invalid URL port: {port}")

    raw_host = parsed.hostname
    if not raw_host:
        raise ValueError("URL is missing a hostname.")

    target_port = port if port is not None else default_ports[scheme]
    ips = validate_public_host_port(raw_host, target_port, resolve_dns=resolve_dns)
    return cleaned, raw_host.rstrip(".").lower(), target_port, ips


def validate_public_http_url(url: str, *, resolve_dns: bool = True) -> str:
    """Validate that `url` is a public http(s) URL safe for outbound browser or HTTP fetch."""
    cleaned, _host, _port, _ips = _validate_url_with_schemes(
        url,
        schemes=("http", "https"),
        default_ports={"http": 80, "https": 443},
        resolve_dns=resolve_dns,
    )
    return cleaned


def validate_public_ws_url(url: str, *, resolve_dns: bool = True) -> str:
    """Validate that `url` is a public ws(s) URL safe for WebSocket egress."""
    cleaned, _host, _port, _ips = _validate_url_with_schemes(
        url,
        schemes=("ws", "wss"),
        default_ports={"ws": 80, "wss": 443},
        resolve_dns=resolve_dns,
    )
    return cleaned


def make_websocket_guard(
    *,
    allowed_hosts: frozenset[str] | None = None,
) -> Callable[[Any], Awaitable[None]]:
    """Build a Playwright ctx.route_web_socket handler blocking all WebSockets by default (fail closed)."""
    normalized_allowed = (
        {h.strip().rstrip(".").lower() for h in allowed_hosts if isinstance(h, str) and h.strip()}
        if allowed_hosts is not None
        else None
    )

    async def _handle_ws(ws: Any) -> None:
        if normalized_allowed is None:
            await ws.close(code=1008, reason="WebSocket blocked")
            return
        ws_url = getattr(ws, "url", "")
        try:
            cleaned = await asyncio.to_thread(validate_public_ws_url, ws_url)
        except ValueError:
            await ws.close(code=1008, reason="WebSocket blocked")
            return
        host = (urllib.parse.urlsplit(cleaned).hostname or "").rstrip(".").lower()
        if not host or host not in normalized_allowed:
            await ws.close(code=1008, reason="WebSocket blocked")
            return
        ws.connect_to_server()

    return _handle_ws


def make_proxy_route_guard() -> Callable[[Any], Awaitable[None]]:
    """Build a Playwright ctx.route handler for proxy-backed contexts (aborts invalid schemes/internal hosts)."""

    async def _handle_route(route: Any) -> None:
        url = route.request.url
        try:
            validate_public_http_url(url, resolve_dns=False)
        except ValueError:
            await route.abort("blockedbyclient")
            return
        await route.continue_()

    return _handle_route


_MAX_LINE_BYTES = 8192
_MAX_HEAD_BYTES = 65536
_MAX_BODY_BYTES = 16 * 1024 * 1024
_BUFFER_BYTES = 65536
_MAX_CONNECTION_SECONDS = 150
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HOP_BY_HOP_HEADERS = frozenset({
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
})


class _ProxyRequest(NamedTuple):
    host: str
    port: int
    head: bytes | None = None  # CONNECT has no forwarded HTTP head.
    content_length: int | None = 0  # None means chunked.


def _parse_authority(authority: str, *, default_port: int | None = None) -> tuple[str, int]:
    match = re.fullmatch(r"(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?", authority)
    if not match:
        raise ValueError("Invalid HTTP authority.")
    host, port_text = match.groups()
    port = int(port_text) if port_text else default_port
    if port is None or not 1 <= port <= 65535:
        raise ValueError("Missing or invalid HTTP port.")
    if host.startswith("["):
        return str(ipaddress.IPv6Address(host[1:-1])), port
    host = host.removesuffix(".").lower()
    if len(host) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split(".")
    ):
        raise ValueError("Invalid HTTP hostname.")
    return host, port


async def _read_headers(reader: asyncio.StreamReader, total: int) -> tuple[dict[str, str], list[str]]:
    """Separate authority and framing fields from the end-to-end headers."""
    headers: list[tuple[str, str]] = []
    options: set[str] = set()
    fields: dict[str, str] = {}
    while True:
        line = await reader.readline()
        total += len(line)
        if total > _MAX_HEAD_BYTES or not line.endswith(b"\r\n"):
            raise ValueError("Invalid HTTP header block.")
        if line == b"\r\n":
            break
        name, sep, value = line[:-2].decode("latin-1").partition(":")
        if not sep or not _TOKEN.fullmatch(name) or re.search(r"[\x00-\x08\x0a-\x1f\x7f]", value):
            raise ValueError("Malformed HTTP header.")
        key = name.lower()
        value = value.strip(" \t")
        if key in ("host", "content-length", "transfer-encoding"):
            if key in fields:
                raise ValueError("Duplicate authority or framing field.")
            fields[key] = value
        elif key in ("connection", "proxy-connection"):
            for token in value.split(","):
                token = token.strip(" \t")
                if not _TOKEN.fullmatch(token):
                    raise ValueError("Invalid connection option.")
                options.add(token.lower())
        elif key == "upgrade":
            raise PermissionError("Protocol upgrade is blocked.")
        elif key in ("expect", "trailer"):
            raise ValueError("Unsupported HTTP request header.")
        elif key not in _HOP_BY_HOP_HEADERS:
            headers.append((name, value))

    if "upgrade" in options:
        raise PermissionError("Protocol upgrade is blocked.")
    if options.intersection(fields):
        raise ValueError("Connection options cannot override authority or framing.")
    return fields, [f"{name}: {value}" for name, value in headers if name.lower() not in options]


def _http_target(target: str) -> tuple[str, int, str, str]:
    """Derive the endpoint, Host value and origin-form path from the same target."""
    parsed = urllib.parse.urlsplit(target)
    if parsed.scheme != "http" or "#" in target or "\\" in target:
        raise ValueError("Expected an absolute HTTP target.")
    host, port = _parse_authority(parsed.netloc, default_port=80)
    authority = f"[{host}]" if ":" in host else host
    if port != 80:
        authority += f":{port}"
    path = (parsed.path or "/") + (f"?{parsed.query}" if "?" in target else "")
    return host, port, authority, path


def _body_length(fields: dict[str, str], version: str) -> int | None:
    """Return a bounded length, or None for a plain chunked upload."""
    if "transfer-encoding" in fields:
        if version != "1.1" or "content-length" in fields or fields["transfer-encoding"].lower() != "chunked":
            raise ValueError("Unsupported or ambiguous transfer encoding.")
        return None
    raw = fields.get("content-length", "0")
    if not re.fullmatch(r"[0-9]{1,8}", raw) or int(raw) > _MAX_BODY_BYTES:
        raise ValueError("Invalid or excessive content length.")
    return int(raw)


async def _read_http_head(reader: asyncio.StreamReader) -> _ProxyRequest:
    """Accept one browser request. Rebuild Host and framing from validated fields only."""
    line = await reader.readline()
    match = re.fullmatch(r"(GET|HEAD|POST|OPTIONS|CONNECT) ([!-~]+) HTTP/(1\.[01])\r\n", line.decode("ascii"))
    if not match:
        raise ValueError("Unsupported request line.")
    method, target, version = match.groups()
    fields, headers = await _read_headers(reader, len(line))
    host_header = _parse_authority(fields["host"], default_port=80) if "host" in fields else None
    if host_header is None and version == "1.1":
        raise ValueError("Missing Host header.")
    if method == "CONNECT":
        if "content-length" in fields or "transfer-encoding" in fields:
            raise ValueError("CONNECT cannot carry a request body.")
        target_host, target_port = _parse_authority(target)
        if "host" in fields and _parse_authority(fields["host"], default_port=target_port) != (
            target_host,
            target_port,
        ):
            raise ValueError("Host header does not match target.")
        return _ProxyRequest(target_host, target_port)

    host, port, authority, path = _http_target(target)
    if host_header is not None and host_header != (host, port):
        raise ValueError("Host header does not match target.")
    outgoing = [f"{method} {path} HTTP/1.1", f"Host: {authority}", *headers]
    length = _body_length(fields, version)
    if length is None:
        outgoing.append("Transfer-Encoding: chunked")
    elif "content-length" in fields:
        outgoing.append(f"Content-Length: {length}")
    outgoing.append("Connection: close\r\n\r\n")
    return _ProxyRequest(host, port, "\r\n".join(outgoing).encode("latin-1"), length)


class _ClientReadError(Exception):
    """Internal marker distinguishing browser body read errors from upstream write failures."""


async def _read_client_body(awaitable: Awaitable[bytes], idle_timeout: float) -> bytes:
    try:
        async with asyncio.timeout(idle_timeout):
            return await awaitable
    except (TimeoutError, asyncio.IncompleteReadError, ValueError, OSError) as exc:
        raise _ClientReadError(str(exc)) from exc


async def _write_upstream(writer: asyncio.StreamWriter, data: bytes, idle_timeout: float) -> None:
    writer.write(data)
    async with asyncio.timeout(idle_timeout):
        await writer.drain()


async def _copy_bytes(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, count: int, idle_timeout: float
) -> None:
    while count:
        data = await _read_client_body(reader.read(min(count, _BUFFER_BYTES)), idle_timeout)
        if not data:
            raise ValueError("Incomplete request body.")
        await _write_upstream(writer, data, idle_timeout)
        count -= len(data)


async def _forward_body(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    length: int | None,
    *,
    idle_timeout: float = 30.0,
) -> None:
    if length is not None:
        await _copy_bytes(reader, writer, length, idle_timeout)
        return

    # Browser uploads need plain chunks only. Never relay raw size lines, extensions or trailers.
    remaining = _MAX_BODY_BYTES
    while True:
        line = await _read_client_body(reader.readline(), idle_timeout)
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}\r\n", line):
            raise ValueError("Invalid chunk size.")
        size = int(line[:-2], 16)
        if size > remaining:
            raise ValueError("Excessive request body.")
        if size:
            remaining -= size
            await _write_upstream(writer, f"{size:x}\r\n".encode("ascii"), idle_timeout)
            await _copy_bytes(reader, writer, size, idle_timeout)
        if await _read_client_body(reader.readexactly(2), idle_timeout) != b"\r\n":
            raise ValueError("Invalid chunk terminator or unsupported trailers.")
        if not size:
            await _write_upstream(writer, b"0\r\n\r\n", idle_timeout)
            return
        writer.write(b"\r\n")


async def _close_writer(writer: asyncio.StreamWriter) -> None:
    writer.close()
    try:
        async with asyncio.timeout(2):
            await writer.wait_closed()
    except asyncio.CancelledError:
        writer.transport.abort()
        raise
    except OSError:
        writer.transport.abort()


async def _write_http_error(writer: asyncio.StreamWriter, status: int, reason: str, body: str = "") -> None:
    payload = body.encode("utf-8")
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Connection: close\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(payload)}\r\n"
        "\r\n"
    ).encode("ascii")
    try:
        writer.write(head + payload)
        await writer.drain()
    except OSError:
        log.debug("Browser disconnected while sending proxy error %d", status, exc_info=True)


class DnsPinnedProxy:
    """Loopback HTTP/CONNECT proxy that validates DNS once and connects strictly to validated IP literals."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        connect_timeout: float = 15.0,
        connect_fn: Callable[[str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]] | None = None,
        dns_workers: int = 4,
        max_connections: int = 64,
        idle_timeout: float = 30.0,
        max_response_bytes: int = 32 * 1024 * 1024,
        max_tunnel_bytes: int = 64 * 1024 * 1024,
    ) -> None:
        if host != "127.0.0.1":
            raise ValueError("The browser proxy must listen on 127.0.0.1.")
        if isinstance(dns_workers, bool) or not isinstance(dns_workers, int) or dns_workers <= 0:
            raise ValueError("dns_workers must be a positive integer.")
        if isinstance(max_connections, bool) or not isinstance(max_connections, int) or max_connections <= 0:
            raise ValueError("max_connections must be a positive integer.")
        if (
            isinstance(idle_timeout, bool)
            or not isinstance(idle_timeout, (int, float))
            or not math.isfinite(idle_timeout)
            or idle_timeout <= 0
        ):
            raise ValueError("idle_timeout must be a positive finite number.")
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be a positive integer.")
        if isinstance(max_tunnel_bytes, bool) or not isinstance(max_tunnel_bytes, int) or max_tunnel_bytes <= 0:
            raise ValueError("max_tunnel_bytes must be a positive integer.")
        self.host = host
        self.port = port
        self.connect_timeout = connect_timeout
        self._connect_fn = connect_fn
        self._dns_workers = dns_workers
        self._max_connections = max_connections
        self._idle_timeout = float(idle_timeout)
        self._max_response_bytes = max_response_bytes
        self._max_tunnel_bytes = max_tunnel_bytes
        self._server: asyncio.Server | None = None
        self._dns_executor: concurrent.futures.ThreadPoolExecutor | None = None
        self._dns_sem: asyncio.Semaphore | None = None
        self._active_conns = 0
        self._active_tasks: set[asyncio.Task[Any]] = set()

    @property
    def url(self) -> str:
        if self._server is None or self.port <= 0:
            raise RuntimeError("DnsPinnedProxy has not been started.")
        return f"http://{self.host}:{self.port}"

    async def start(self) -> str:
        if self._server is not None:
            return self.url
        self._dns_executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=self._dns_workers,
            thread_name_prefix="proxy-dns",
        )
        self._dns_sem = asyncio.Semaphore(self._dns_workers)
        try:
            # StreamReader.readline counts the CR but not the final LF in its limit.
            self._server = await asyncio.start_server(
                self._on_client, host="127.0.0.1", port=self.port, limit=_MAX_LINE_BYTES - 1
            )
            socks = self._server.sockets
            if not socks:
                await self.stop()
                raise RuntimeError("Failed to bind DnsPinnedProxy listening socket.")
            self.port = int(socks[0].getsockname()[1])
        except BaseException:
            await self.stop()
            raise
        return self.url

    async def stop(self) -> None:
        server = self._server
        self._server = None
        executor = self._dns_executor
        self._dns_executor = None
        self._dns_sem = None
        if server is not None:
            server.close()
        # On Python 3.12, wait_closed also waits for every accepted client to disconnect.
        tasks = tuple(self._active_tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        if server is not None:
            await server.wait_closed()
        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)

    async def __aenter__(self) -> Self:
        await self.start()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.stop()

    async def _connect_pinned(self, ips: list[str], port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        last_exc: OSError | None = None
        for ip in ips:
            try:
                if self._connect_fn is not None:
                    return await self._connect_fn(ip, port)
                return await asyncio.open_connection(ip, port)
            except OSError as exc:
                last_exc = exc
        raise OSError(f"All pinned IP connections failed: {last_exc}") from last_exc

    async def _on_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._active_tasks.add(task)
        try:
            # The listener may have stopped between accept and this task's first turn.
            if self._server is not None:
                if self._active_conns >= self._max_connections:
                    await _write_http_error(writer, 503, "Service Unavailable", "Too many proxy connections.")
                    return
                self._active_conns += 1
                try:
                    async with asyncio.timeout(_MAX_CONNECTION_SECONDS):
                        await self._handle_client(reader, writer)
                finally:
                    self._active_conns -= 1
        except Exception:
            log.debug("DnsPinnedProxy client connection terminated with error", exc_info=True)
        finally:
            try:
                await _close_writer(writer)
            finally:
                if task is not None:
                    self._active_tasks.discard(task)

    async def _pipe(
        self,
        src: asyncio.StreamReader,
        dst: asyncio.StreamWriter,
        *,
        max_bytes: int,
        idle_timeout: float,
        on_first_write: Callable[[], None] | None = None,
    ) -> None:
        total = 0
        wrote = False
        while True:
            async with asyncio.timeout(idle_timeout):
                chunk = await src.read(_BUFFER_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("Upstream response or tunnel exceeded byte limit.")
            if dst.is_closing():
                break
            if not wrote and on_first_write is not None:
                on_first_write()
            wrote = True
            dst.write(chunk)
            async with asyncio.timeout(idle_timeout):
                await dst.drain()
        if dst.can_write_eof() and not dst.is_closing():
            dst.write_eof()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            async with asyncio.timeout(self.connect_timeout):
                request = await _read_http_head(reader)
        except PermissionError:
            await _write_http_error(writer, 403, "Forbidden", "Protocol upgrade is blocked.")
            return
        except (TimeoutError, ValueError):
            await _write_http_error(writer, 400, "Bad Request", "Malformed HTTP proxy request.")
            return

        loop = asyncio.get_running_loop()
        dns_executor = self._dns_executor
        dns_sem = self._dns_sem
        if dns_executor is None or dns_sem is None:
            await _write_http_error(writer, 503, "Service Unavailable", "Proxy is shutting down.")
            return

        try:
            async with asyncio.timeout(self.connect_timeout):
                async with dns_sem:
                    ips = await loop.run_in_executor(
                        dns_executor, validate_public_host_port, request.host, request.port
                    )
                up_reader, up_writer = await self._connect_pinned(ips, request.port)
        except ValueError:
            await _write_http_error(writer, 403, "Forbidden", "Destination is not allowed.")
            return
        except TimeoutError:
            await _write_http_error(writer, 504, "Gateway Timeout", "Upstream connection timed out.")
            return
        except OSError:
            await _write_http_error(writer, 502, "Bad Gateway", "Upstream connection failed.")
            return

        try:
            if request.head is None:
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                c2u = asyncio.create_task(
                    self._pipe(
                        reader,
                        up_writer,
                        max_bytes=self._max_tunnel_bytes,
                        idle_timeout=self._idle_timeout,
                    )
                )
                u2c = asyncio.create_task(
                    self._pipe(
                        up_reader,
                        writer,
                        max_bytes=self._max_tunnel_bytes,
                        idle_timeout=self._idle_timeout,
                    )
                )
                try:
                    done, pending = await asyncio.wait((c2u, u2c), return_when=asyncio.FIRST_COMPLETED)
                    first = next(iter(done))
                    exc = first.exception()
                    if exc is not None:
                        for task in pending:
                            task.cancel()
                        await asyncio.gather(*pending, return_exceptions=True)
                        raise exc
                    if pending:
                        other = next(iter(pending))
                        try:
                            async with asyncio.timeout(min(5.0, self._idle_timeout)):
                                await other
                        except TimeoutError:
                            other.cancel()
                            await asyncio.gather(other, return_exceptions=True)
                finally:
                    for task in (c2u, u2c):
                        if not task.done():
                            task.cancel()
                    await asyncio.gather(c2u, u2c, return_exceptions=True)
                return

            try:
                async with asyncio.timeout(self.connect_timeout):
                    up_writer.write(request.head)
                    await up_writer.drain()
            except TimeoutError:
                await _write_http_error(writer, 504, "Gateway Timeout", "Upstream request head timed out.")
                return
            except OSError:
                await _write_http_error(writer, 502, "Bad Gateway", "Upstream write failed.")
                return

            try:
                await _forward_body(
                    reader, up_writer, request.content_length, idle_timeout=self._idle_timeout
                )
            except (_ClientReadError, ValueError):
                await _write_http_error(writer, 400, "Bad Request", "Malformed HTTP request body.")
                return
            except TimeoutError:
                await _write_http_error(writer, 504, "Gateway Timeout", "Upstream request body timed out.")
                return
            except OSError:
                await _write_http_error(writer, 502, "Bad Gateway", "Upstream write failed.")
                return

            # Chromium owns redirects and cookie handling. Relay the response unchanged.
            response_started = False

            def mark_started() -> None:
                nonlocal response_started
                response_started = True

            try:
                await self._pipe(
                    up_reader,
                    writer,
                    max_bytes=self._max_response_bytes,
                    idle_timeout=self._idle_timeout,
                    on_first_write=mark_started,
                )
            except TimeoutError:
                if not response_started:
                    await _write_http_error(writer, 504, "Gateway Timeout", "Upstream response timed out.")
            except (OSError, ValueError):
                if not response_started:
                    await _write_http_error(writer, 502, "Bad Gateway", "Upstream response failed.")
        finally:
            await _close_writer(up_writer)
