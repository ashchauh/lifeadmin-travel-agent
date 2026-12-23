"""Standalone security helpers for the browser worker container (mirrors app/harness/url_guard.py)."""
from __future__ import annotations

import asyncio
import hmac
import ipaddress
import logging
import os
import re
import socket
import urllib.parse
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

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
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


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


def origin_of(url: str) -> tuple[str, str, int]:
    """Return normalized (scheme, hostname, port) with default HTTP/HTTPS ports filled in."""
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").rstrip(".").lower()
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


def validate_public_http_url(url: str, *, resolve_dns: bool = True) -> str:
    """Validate that `url` is a public http(s) URL safe for outbound browser or HTTP fetch."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string.")
    cleaned = url.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError("URL contains control characters.")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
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
    if not raw_host.isascii():
        raise ValueError("Non-ASCII hostnames must be Punycode-encoded.")
    if "%" in raw_host:
        raise ValueError("IPv6 zone identifiers are not allowed.")

    host = raw_host.rstrip(".").lower()
    if not host:
        raise ValueError("URL is missing a hostname.")
    if host in _BLOCKED_HOSTS or host.endswith(_BLOCKED_SUFFIXES):
        raise ValueError(f"Blocked internal host: {host}")

    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if not _is_public_ip(literal_ip):
            raise ValueError(f"Non-public IP address blocked: {host}")
        return cleaned

    labels = host.split(".")
    if all(_NUMERIC_LABEL_RE.fullmatch(label) for label in labels):
        raise ValueError(f"Non-canonical numeric host blocked: {host}")
    if "." not in host and ":" not in host:
        raise ValueError(f"Single-label internal host blocked: {host}")

    if resolve_dns:
        target_port = port or (443 if scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, target_port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"Unable to resolve host {host!r}: {exc}") from exc
        if not infos:
            raise ValueError(f"Host {host!r} resolved to no addresses.")
        for info in infos:
            addr = str(info[4][0]).split("%", 1)[0]
            try:
                resolved_ip = ipaddress.ip_address(addr)
            except ValueError as exc:
                raise ValueError(f"Invalid resolved address for {host!r}: {addr!r}") from exc
            if not _is_public_ip(resolved_ip):
                raise ValueError(f"Host {host!r} resolved to non-public IP: {addr}")

    return cleaned


def make_ssrf_route_handler(
    ctx: Any,
    page: Any,
    on_main_nav: Callable[[str, str], None] | None = None,
    *,
    max_hops: int = 10,
) -> Callable[[Any], Awaitable[None]]:
    """Build a Playwright ctx.route handler that validates every request and manual redirect hop."""

    async def _handle_route(route: Any) -> None:
        req = route.request
        current_url = req.url
        try:
            await asyncio.to_thread(validate_public_http_url, current_url)
        except ValueError:
            await route.abort("blockedbyclient")
            return

        method = req.method
        body = req.post_data_buffer
        raw_headers = req.headers or {}
        headers = {
            k.lower(): v
            for k, v in raw_headers.items()
            if isinstance(k, str) and not k.startswith(":")
        }
        headers.pop("host", None)
        headers.pop("cookie", None)
        headers.pop("transfer-encoding", None)

        resp: Any = None
        for hop in range(max_hops):
            try:
                if hop == 0:
                    resp = await route.fetch(max_redirects=0)
                else:
                    fetch_kwargs: dict[str, Any] = {
                        "method": method,
                        "headers": dict(headers),
                        "max_redirects": 0,
                    }
                    if body is not None:
                        fetch_kwargs["data"] = body
                    resp = await ctx.request.fetch(current_url, **fetch_kwargs)
            except Exception:
                log.warning("Blocking Playwright route after fetch failure on %s", current_url, exc_info=True)
                await route.abort("blockedbyclient")
                return

            if resp.status not in _REDIRECT_STATUSES:
                break

            resp_headers = resp.headers or {}
            location = next(
                (v for k, v in resp_headers.items() if isinstance(k, str) and k.lower() == "location"),
                None,
            )
            if not isinstance(location, str) or not location.strip():
                await route.abort("blockedbyclient")
                return

            next_url = urllib.parse.urljoin(current_url, location.strip())
            try:
                await asyncio.to_thread(validate_public_http_url, next_url)
            except ValueError:
                await route.abort("blockedbyclient")
                return

            if (resp.status == 303 and method.upper() not in ("GET", "HEAD")) or (
                resp.status in (301, 302) and method.upper() == "POST"
            ):
                method = "GET"
                body = None
                headers.pop("content-length", None)
                headers.pop("content-type", None)

            headers.pop("host", None)
            headers.pop("cookie", None)
            headers.pop("transfer-encoding", None)
            prev_origin = origin_of(current_url)
            next_origin = origin_of(next_url)
            if prev_origin != next_origin:
                headers.pop("authorization", None)
                headers.pop("proxy-authorization", None)
            if prev_origin[0] == "https" and next_origin[0] == "http":
                headers.pop("referer", None)

            current_url = next_url
        else:
            await route.abort("blockedbyclient")
            return

        if on_main_nav is not None:
            try:
                is_main_nav = bool(req.is_navigation_request() and req.frame == page.main_frame)
            except Exception:
                log.debug("Ignoring unavailable Playwright frame during main-nav tracking", exc_info=True)
                is_main_nav = False
            if is_main_nav:
                on_main_nav(req.url, current_url)
        await route.fulfill(response=resp)

    return _handle_route
