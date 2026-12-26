"""Browser transport tests with loopback clients and an in-process upstream."""
import asyncio
import concurrent.futures
import ipaddress
import socket
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock

import pytest

from app.harness import url_guard
from worker import security
from worker.security import CHROMIUM_SECURITY_ARGS, DnsPinnedProxy

_Stream = tuple[asyncio.StreamReader, asyncio.StreamWriter]
_POST = b"POST http://93.184.216.34/form HTTP/1.1\r\nHost: 93.184.216.34\r\n"
_CHUNKED = _POST + b"Transfer-Encoding: chunked\r\n\r\n"
_NO_CONTENT = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"


@asynccontextmanager
async def _transport() -> AsyncIterator[tuple[DnsPinnedProxy, _Stream, _Stream]]:
    left, right = socket.socketpair()
    upstream = await asyncio.open_connection(sock=left)
    origin = await asyncio.open_connection(sock=right)

    async def connect(ip: str, port: int) -> _Stream:
        return upstream

    async with asyncio.timeout(5), DnsPinnedProxy(connect_fn=connect) as proxy:
        browser = await asyncio.open_connection(proxy.host, proxy.port)
        try:
            yield proxy, browser, origin
        finally:
            for _, writer in (browser, upstream, origin):
                writer.close()
                await writer.wait_closed()


@pytest.mark.parametrize(
    ("url", "allowed"),
    [("https://example.org/form", True), ("http://localhost/", False), ("about:blank", False)],
)
def test_proxy_route_leaves_fetching_to_chromium(monkeypatch: pytest.MonkeyPatch, url: str, allowed: bool) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", Mock(side_effect=AssertionError("Only the proxy resolves DNS")))
    route = SimpleNamespace(
        request=SimpleNamespace(url=url),
        continue_=AsyncMock(),
        abort=AsyncMock(),
        fetch=AsyncMock(),
        fulfill=AsyncMock(),
    )

    async def exercise() -> None:
        await security.make_proxy_route_guard()(route)

    asyncio.run(exercise())
    if allowed:
        route.continue_.assert_awaited_once_with()
        route.abort.assert_not_called()
    else:
        route.abort.assert_awaited_once_with("blockedbyclient")
        route.continue_.assert_not_called()
    route.fetch.assert_not_called()
    route.fulfill.assert_not_called()


def test_listener_requires_ipv4_loopback() -> None:
    with pytest.raises(ValueError, match="127.0.0.1"):
        DnsPinnedProxy(host="localhost")


def test_connect_round_trip_and_shutdown_with_both_ends_open() -> None:
    async def exercise() -> None:
        async with _transport() as (proxy, (browser, client), (origin, server)):
            client.write(b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n")
            await client.drain()
            assert await browser.readuntil(b"\r\n\r\n") == b"HTTP/1.1 200 Connection Established\r\n\r\n"
            client.write(b"ping")
            await client.drain()
            assert await origin.readexactly(4) == b"ping"
            server.write(b"pong")
            await server.drain()
            assert await browser.readexactly(4) == b"pong"

            async with asyncio.timeout(1):
                await proxy.stop()
                assert await browser.read() == b""
                assert await origin.read() == b""

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("framing", "prefix", "suffix"),
    [
        (b"Content-Length: 65537", b"", b"z"),
        (b"Transfer-Encoding: chunked", b"10001\r\n", b"z\r\n0\r\n\r\n"),
    ],
)
def test_http_upload_streams_before_completion(framing: bytes, prefix: bytes, suffix: bytes) -> None:
    async def exercise() -> None:
        async with _transport() as (_, (browser, client), (origin, server)):
            first = prefix + b"a" * 65536
            client.write(
                b"POST http://93.184.216.34:8080/form?q=one HTTP/1.1\r\n"
                b"Host: 93.184.216.34:08080\r\nConnection: X-Hint\r\nX-Hint: local\r\n"
                + framing + b"\r\n\r\n" + first
            )
            await client.drain()
            head = await origin.readuntil(b"\r\n\r\n")
            assert head.startswith(b"POST /form?q=one HTTP/1.1\r\n")
            assert b"Host: 93.184.216.34:8080\r\n" in head
            assert b"X-Hint" not in head
            assert framing in head
            assert await origin.readexactly(len(first)) == first
            client.write(suffix)
            await client.drain()
            assert await origin.readexactly(len(suffix)) == suffix

            server.write(_NO_CONTENT)
            await server.drain()
            server.write_eof()
            assert await browser.read() == _NO_CONTENT

    asyncio.run(exercise())


async def _response_status(request: bytes) -> int:
    async with _transport() as (_, (browser, client), (_, server)):
        # Only requests accepted by the proxy will see this upstream response.
        server.write(_NO_CONTENT)
        server.write_eof()
        client.write(request)
        await client.drain()
        response = await browser.read()
        return int(response.split()[1])


@pytest.mark.parametrize(("size", "status"), [(8192, 204), (8193, 400)])
def test_request_line_limit_includes_crlf(size: int, status: int) -> None:
    ending = b" HTTP/1.1\r\n"
    line = b"GET http://93.184.216.34/".ljust(size - len(ending), b"a") + ending
    assert asyncio.run(_response_status(line + b"Host: 93.184.216.34\r\n\r\n")) == status


@pytest.mark.parametrize(("size", "status"), [(8192, 204), (8193, 400)])
def test_header_line_limit_includes_crlf(size: int, status: int) -> None:
    line = b"X-Pad: ".ljust(size - 2, b"b") + b"\r\n"
    assert asyncio.run(_response_status(_POST + line + b"\r\n")) == status


@pytest.mark.parametrize(("size", "status"), [(65536, 204), (65537, 400)])
def test_total_head_limit_includes_request_line_and_final_crlf(size: int, status: int) -> None:
    # Keep each field below the separate per-line limit.
    prefix = _POST + (b"X-Data: " + b"c" * 4096 + b"\r\n") * 15 + b"X-Tail: "
    request = prefix.ljust(size - 4, b"d") + b"\r\n\r\n"
    assert asyncio.run(_response_status(request)) == status


def test_http_head_enforces_default_content_length_limit() -> None:
    async def parse_length(head: bytes) -> int | None:
        reader = asyncio.StreamReader()
        reader.feed_data(head)
        reader.feed_eof()
        request = await security._read_http_head(reader)
        return request.content_length

    assert asyncio.run(parse_length(_POST + b"Content-Length: 16777216\r\n\r\n")) == 16_777_216
    with pytest.raises(ValueError, match="excessive content length"):
        asyncio.run(parse_length(_POST + b"Content-Length: 16777217\r\n\r\n"))


@pytest.mark.parametrize(("size", "status"), [(11, 204), (12, 400)])
def test_fixed_upload_limit(monkeypatch: pytest.MonkeyPatch, size: int, status: int) -> None:
    monkeypatch.setattr(security, "_MAX_BODY_BYTES", 11)
    request = _POST + f"Content-Length: {size}\r\n\r\n".encode() + b"e" * size
    assert asyncio.run(_response_status(request)) == status


def _chunks(parts: tuple[bytes, ...]) -> bytes:
    return b"".join(f"{len(part):x}\r\n".encode() + part + b"\r\n" for part in parts) + b"0\r\n\r\n"


@pytest.mark.parametrize("parts", [(b"hello world",), (b"hello", b" world"), (b"h", b"ello w", b"orl", b"d")])
def test_chunked_upload_at_limit_round_trips_across_segmentations(
    monkeypatch: pytest.MonkeyPatch, parts: tuple[bytes, ...]
) -> None:
    monkeypatch.setattr(security, "_MAX_BODY_BYTES", 11)
    body = _chunks(parts)

    async def exercise() -> None:
        async with _transport() as (_, (browser, client), (origin, server)):
            client.write(_CHUNKED + body)
            await client.drain()
            await origin.readuntil(b"\r\n\r\n")
            assert await origin.readexactly(len(body)) == body
            server.write(_NO_CONTENT)
            server.write_eof()
            assert await browser.read() == _NO_CONTENT

    asyncio.run(exercise())


def test_chunked_upload_rejects_one_byte_over_cumulative_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(security, "_MAX_BODY_BYTES", 11)
    request = _CHUNKED + _chunks((b"hello", b" world", b"!"))
    assert asyncio.run(_response_status(request)) == 400


def test_chromium_security_args_contract_and_reexport() -> None:
    assert CHROMIUM_SECURITY_ARGS == (
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        "--disable-quic",
    )
    assert url_guard.CHROMIUM_SECURITY_ARGS == CHROMIUM_SECURITY_ARGS


@pytest.mark.parametrize(
    "kwargs",
    [
        {"dns_workers": 0},
        {"dns_workers": True},
        {"max_connections": 0},
        {"max_connections": -1},
        {"idle_timeout": 0},
        {"idle_timeout": float("nan")},
        {"idle_timeout": float("inf")},
        {"max_response_bytes": 0},
        {"max_tunnel_bytes": False},
    ],
)
def test_proxy_rejects_non_positive_limits(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        DnsPinnedProxy(**kwargs)  # type: ignore[arg-type]


def test_ipv6_site_local_fec0_is_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    assert not security._is_public_ip(ipaddress.ip_address("fec0::1"))
    assert not security._is_public_ip(ipaddress.ip_address("feff::1"))
    with pytest.raises(ValueError, match="Non-public IP"):
        security.validate_public_http_url("http://[fec0::1]/")

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fec0::1", 80, 0, 0))],
    )
    with pytest.raises(ValueError, match="non-public IP"):
        security.validate_public_http_url("http://site-local.example/")

    connect_fn = AsyncMock(side_effect=AssertionError("connect_fn must not be called"))

    async def exercise() -> tuple[int, int]:
        async with DnsPinnedProxy(connect_fn=connect_fn) as proxy:
            r1, w1 = await asyncio.open_connection(proxy.host, proxy.port)
            w1.write(b"CONNECT [fec0::1]:443 HTTP/1.1\r\nHost: [fec0::1]:443\r\n\r\n")
            await w1.drain()
            s1 = int((await r1.read()).split()[1])
            w1.close()
            await w1.wait_closed()

            r2, w2 = await asyncio.open_connection(proxy.host, proxy.port)
            w2.write(b"GET http://site-local.example/ HTTP/1.1\r\nHost: site-local.example\r\n\r\n")
            await w2.drain()
            s2 = int((await r2.read()).split()[1])
            w2.close()
            await w2.wait_closed()
            return s1, s2

    assert asyncio.run(exercise()) == (403, 403)
    connect_fn.assert_not_called()


def test_dedicated_dns_executor_isolated_from_default_executor(monkeypatch: pytest.MonkeyPatch) -> None:
    seen_threads: list[str] = []

    def fake_getaddrinfo(host: str, port: int, **_kwargs: object) -> list[tuple[Any, ...]]:
        seen_threads.append(threading.current_thread().name)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    async def exercise_when_default_saturated() -> int:
        loop = asyncio.get_running_loop()
        default_exec = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="default-test")
        loop.set_default_executor(default_exec)
        entered = 0
        lock = threading.Lock()
        all_saturated = asyncio.Event()
        release = threading.Event()

        def hold_default() -> None:
            nonlocal entered
            with lock:
                entered += 1
                if entered == 2:
                    loop.call_soon_threadsafe(all_saturated.set)
            release.wait(timeout=5)

        left, right = socket.socketpair()
        upstream = await asyncio.open_connection(sock=left)
        origin = await asyncio.open_connection(sock=right)

        async def connect(_ip: str, _port: int) -> _Stream:
            return upstream

        f1 = loop.run_in_executor(None, hold_default)
        f2 = loop.run_in_executor(None, hold_default)
        try:
            await asyncio.wait_for(all_saturated.wait(), timeout=2.0)
            async with asyncio.timeout(3), DnsPinnedProxy(connect_fn=connect, dns_workers=2) as proxy:
                browser, client = await asyncio.open_connection(proxy.host, proxy.port)
                try:
                    origin[1].write(_NO_CONTENT)
                    origin[1].write_eof()
                    client.write(b"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\n\r\n")
                    await client.drain()
                    resp = await browser.read()
                    return int(resp.split()[1])
                finally:
                    client.close()
                    await client.wait_closed()
        finally:
            release.set()
            await asyncio.gather(f1, f2)
            for _, w in (upstream, origin):
                w.close()
                await w.wait_closed()
            default_exec.shutdown(wait=True)

    assert asyncio.run(exercise_when_default_saturated()) == 204
    assert any(name.startswith("proxy-dns") for name in seen_threads)

    dns_started_box: list[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = []
    dns_release = threading.Event()

    def slow_getaddrinfo(host: str, port: int, **_kwargs: object) -> list[tuple[Any, ...]]:
        ev_loop, ev = dns_started_box[0]
        ev_loop.call_soon_threadsafe(ev.set)
        dns_release.wait(timeout=5)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", slow_getaddrinfo)

    async def exercise_slow_dns_does_not_block_default() -> str:
        loop = asyncio.get_running_loop()
        dns_started_ev = asyncio.Event()
        dns_started_box.append((loop, dns_started_ev))
        default_exec = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="default-one")
        loop.set_default_executor(default_exec)
        connect_fn = AsyncMock(side_effect=AssertionError("should not connect before DNS completes"))
        try:
            async with asyncio.timeout(3), DnsPinnedProxy(connect_fn=connect_fn, dns_workers=1, connect_timeout=0.5) as proxy:
                browser, client = await asyncio.open_connection(proxy.host, proxy.port)
                try:
                    client.write(b"GET http://slow.example/ HTTP/1.1\r\nHost: slow.example\r\n\r\n")
                    await client.drain()
                    await asyncio.wait_for(dns_started_ev.wait(), timeout=2.0)
                    result = await asyncio.wait_for(loop.run_in_executor(None, lambda: "ok"), timeout=1.0)
                    return result
                finally:
                    dns_release.set()
                    client.close()
                    await client.wait_closed()
        finally:
            dns_release.set()
            default_exec.shutdown(wait=True)

    assert asyncio.run(exercise_slow_dns_does_not_block_default()) == "ok"


def test_max_connections_rejects_with_503_without_queuing() -> None:
    async def exercise() -> None:
        upstreams: list[_Stream] = []
        origins: list[_Stream] = []

        async def connect(_ip: str, _port: int) -> _Stream:
            left, right = socket.socketpair()
            up = await asyncio.open_connection(sock=left)
            orig = await asyncio.open_connection(sock=right)
            upstreams.append(up)
            origins.append(orig)
            return up

        async with asyncio.timeout(5), DnsPinnedProxy(connect_fn=connect, max_connections=2) as proxy:
            b1, c1 = await asyncio.open_connection(proxy.host, proxy.port)
            c1.write(b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n")
            await c1.drain()
            assert await b1.readuntil(b"\r\n\r\n") == b"HTTP/1.1 200 Connection Established\r\n\r\n"

            b2, c2 = await asyncio.open_connection(proxy.host, proxy.port)
            c2.write(b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n")
            await c2.drain()
            assert await b2.readuntil(b"\r\n\r\n") == b"HTTP/1.1 200 Connection Established\r\n\r\n"

            # 3rd connection must be rejected immediately with 503 instead of blocking.
            b3, c3 = await asyncio.open_connection(proxy.host, proxy.port)
            async with asyncio.timeout(1):
                rejected = await b3.read()
            assert rejected.startswith(b"HTTP/1.1 503 Service Unavailable\r\n")
            assert b"Too many proxy connections." in rejected
            c3.close()
            await c3.wait_closed()

            # Closing one tunnel frees a connection slot.
            c1.close()
            await c1.wait_closed()
            origins[0][1].close()
            await origins[0][1].wait_closed()
            for _ in range(50):
                if proxy._active_conns < 2:
                    break
                await asyncio.sleep(0.01)

            b4, c4 = await asyncio.open_connection(proxy.host, proxy.port)
            c4.write(b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n")
            await c4.drain()
            assert await b4.readuntil(b"\r\n\r\n") == b"HTTP/1.1 200 Connection Established\r\n\r\n"

            for _, w in [(b2, c2), (b4, c4), *upstreams, *origins]:
                w.close()
                await w.wait_closed()

    asyncio.run(exercise())


def test_upstream_head_errors_vs_client_body_errors() -> None:
    async def run_case(mode: str) -> int:
        left, right = socket.socketpair()
        up_reader, real_up_writer = await asyncio.open_connection(sock=left)
        orig_reader, orig_writer = await asyncio.open_connection(sock=right)

        class _FaultyWriter:
            def __init__(self, inner: asyncio.StreamWriter) -> None:
                self._inner = inner
                self._drains = 0

            def write(self, data: bytes) -> None:
                self._inner.write(data)

            async def drain(self) -> None:
                self._drains += 1
                if mode == "head_timeout" and self._drains == 1:
                    await asyncio.sleep(1.0)
                if mode == "head_oserror" and self._drains == 1:
                    raise BrokenPipeError("upstream reset during head")
                if mode == "body_oserror" and self._drains == 2:
                    raise BrokenPipeError("upstream reset during body")
                await self._inner.drain()

            def close(self) -> None:
                self._inner.close()

            async def wait_closed(self) -> None:
                await self._inner.wait_closed()

            @property
            def transport(self) -> asyncio.WriteTransport:
                return self._inner.transport

            def is_closing(self) -> bool:
                return self._inner.is_closing()

            def can_write_eof(self) -> bool:
                return self._inner.can_write_eof()

            def write_eof(self) -> None:
                self._inner.write_eof()

        wrapped_writer: Any = _FaultyWriter(real_up_writer)

        async def connect(_ip: str, _port: int) -> Any:
            return up_reader, wrapped_writer

        async with asyncio.timeout(5), DnsPinnedProxy(
            connect_fn=connect, connect_timeout=0.05, idle_timeout=0.05
        ) as proxy:
            browser, client = await asyncio.open_connection(proxy.host, proxy.port)
            try:
                if mode == "client_short_body":
                    client.write(_POST + b"Content-Length: 10\r\n\r\nabc")
                    client.write_eof()
                elif mode == "client_stalled_body":
                    client.write(_POST + b"Content-Length: 10\r\n\r\nabc")
                else:
                    client.write(_POST + b"Content-Length: 3\r\n\r\nabc")
                await client.drain()
                resp = await browser.read()
                return int(resp.split()[1])
            finally:
                for w in (client, real_up_writer, orig_writer):
                    w.close()
                    await w.wait_closed()

    assert asyncio.run(run_case("head_timeout")) == 504
    assert asyncio.run(run_case("head_oserror")) == 502
    assert asyncio.run(run_case("body_oserror")) == 502
    assert asyncio.run(run_case("client_short_body")) == 400
    assert asyncio.run(run_case("client_stalled_body")) == 400


def test_pipe_enforces_idle_timeout_and_max_bytes() -> None:
    proxy = DnsPinnedProxy()

    async def test_idle() -> None:
        src = asyncio.StreamReader()
        dst = Mock(spec=asyncio.StreamWriter)
        dst.is_closing.return_value = False
        with pytest.raises(TimeoutError):
            await proxy._pipe(src, dst, max_bytes=1024, idle_timeout=0.05)

    async def test_max_bytes() -> None:
        src = asyncio.StreamReader()
        src.feed_data(b"hello")
        written: list[bytes] = []
        dst = Mock(spec=asyncio.StreamWriter)
        dst.is_closing.return_value = False
        dst.can_write_eof.return_value = False
        dst.write.side_effect = written.append

        async def feed_second() -> None:
            src.feed_data(b"world!")
            src.feed_eof()

        dst.drain = AsyncMock(side_effect=feed_second)
        with pytest.raises(ValueError, match="exceeded byte limit"):
            await proxy._pipe(src, dst, max_bytes=5, idle_timeout=1.0)
        assert written == [b"hello"]

    asyncio.run(test_idle())
    asyncio.run(test_max_bytes())


def test_proxy_response_limits_and_half_closed_client() -> None:
    async def run_response_over_limit(first_chunk: bytes, second_chunk: bytes) -> bytes:
        left, right = socket.socketpair()
        upstream = await asyncio.open_connection(sock=left)
        origin = await asyncio.open_connection(sock=right)

        async def connect(_ip: str, _port: int) -> _Stream:
            return upstream

        async with asyncio.timeout(5), DnsPinnedProxy(
            connect_fn=connect, max_response_bytes=len(first_chunk) + 10 if second_chunk else len(first_chunk) - 1,
            idle_timeout=0.2,
        ) as proxy:
            browser, client = await asyncio.open_connection(proxy.host, proxy.port)
            try:
                client.write(b"GET http://93.184.216.34/ HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n")
                await client.drain()
                await origin[0].readuntil(b"\r\n\r\n")
                origin[1].write(first_chunk)
                await origin[1].drain()
                if second_chunk:
                    await asyncio.sleep(0.02)
                    origin[1].write(second_chunk)
                    await origin[1].drain()
                origin[1].write_eof()
                return await browser.read()
            finally:
                for _, w in ((browser, client), upstream, origin):
                    w.close()
                    await w.wait_closed()

    # Over limit on first chunk -> 502 Bad Gateway.
    r1 = asyncio.run(run_response_over_limit(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + b"x" * 100, b""))
    assert r1.startswith(b"HTTP/1.1 502 Bad Gateway\r\n")

    # Over limit mid-stream -> closes cleanly without corrupting body with raw 502 text.
    head = b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\n\r\n"
    r2 = asyncio.run(run_response_over_limit(head + b"a" * 5, b"b" * 195))
    assert r2 == head + b"a" * 5

    # Half-closed HTTP client (write_eof immediately after GET) must still get full response.
    async def run_half_closed_get() -> bytes:
        async with _transport() as (_, (browser, client), (origin_r, origin_w)):
            client.write(b"GET http://93.184.216.34/ HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n")
            await client.drain()
            client.write_eof()
            await origin_r.readuntil(b"\r\n\r\n")
            origin_w.write(_NO_CONTENT)
            origin_w.write_eof()
            return await browser.read()

    assert asyncio.run(run_half_closed_get()) == _NO_CONTENT


def test_connect_half_close_timeout_closes_stalled_peer() -> None:
    async def exercise() -> None:
        left, right = socket.socketpair()
        upstream = await asyncio.open_connection(sock=left)
        origin = await asyncio.open_connection(sock=right)

        async def connect(_ip: str, _port: int) -> _Stream:
            return upstream

        async with asyncio.timeout(3), DnsPinnedProxy(connect_fn=connect, idle_timeout=0.05) as proxy:
            browser, client = await asyncio.open_connection(proxy.host, proxy.port)
            try:
                client.write(b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n")
                await client.drain()
                assert await browser.readuntil(b"\r\n\r\n") == b"HTTP/1.1 200 Connection Established\r\n\r\n"
                client.write_eof()
                # Upstream never writes anything or EOF; half-close timeout should close browser cleanly.
                async with asyncio.timeout(1):
                    assert await browser.read() == b""
            finally:
                for _, w in ((browser, client), upstream, origin):
                    w.close()
                    await w.wait_closed()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("request_bytes", "expected_status"),
    [
        # CL + TE smuggling
        (
            b"POST http://93.184.216.34/form HTTP/1.1\r\nHost: 93.184.216.34\r\n"
            b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
            400,
        ),
        # Duplicate Content-Length
        (
            b"POST http://93.184.216.34/form HTTP/1.1\r\nHost: 93.184.216.34\r\n"
            b"Content-Length: 5\r\nContent-Length: 5\r\n\r\n",
            400,
        ),
        # Duplicate Host
        (
            b"GET http://93.184.216.34/ HTTP/1.1\r\nHost: 93.184.216.34\r\nHost: 93.184.216.34\r\n\r\n",
            400,
        ),
        # Duplicate Transfer-Encoding
        (
            b"POST http://93.184.216.34/form HTTP/1.1\r\nHost: 93.184.216.34\r\n"
            b"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            400,
        ),
        # Obfuscated Transfer-Encoding
        (
            b"POST http://93.184.216.34/form HTTP/1.1\r\nHost: 93.184.216.34\r\n"
            b"Transfer-Encoding: gzip, chunked\r\n\r\n",
            400,
        ),
        # HTTP/1.0 Transfer-Encoding
        (
            b"POST http://93.184.216.34/form HTTP/1.0\r\nHost: 93.184.216.34\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n",
            400,
        ),
        # Bare LF in request line
        (b"GET http://93.184.216.34/ HTTP/1.1\nHost: 93.184.216.34\r\n\r\n", 400),
        # Bare LF in header
        (b"GET http://93.184.216.34/ HTTP/1.1\r\nHost: 93.184.216.34\n\r\n", 400),
        # Obs-fold
        (b"GET http://93.184.216.34/ HTTP/1.1\r\nHost: 93.184.216.34\r\nX-Fold: a\r\n b\r\n\r\n", 400),
        # Control character in header
        (b"GET http://93.184.216.34/ HTTP/1.1\r\nHost: 93.184.216.34\r\nX-Ctl: a\x00b\r\n\r\n", 400),
        # Upgrade header
        (b"GET http://93.184.216.34/ HTTP/1.1\r\nHost: 93.184.216.34\r\nUpgrade: websocket\r\n\r\n", 403),
        # Connection: upgrade
        (b"GET http://93.184.216.34/ HTTP/1.1\r\nHost: 93.184.216.34\r\nConnection: upgrade\r\n\r\n", 403),
        # Connection: content-length
        (
            b"POST http://93.184.216.34/form HTTP/1.1\r\nHost: 93.184.216.34\r\n"
            b"Connection: content-length\r\nContent-Length: 0\r\n\r\n",
            400,
        ),
        # Connection: host
        (b"GET http://93.184.216.34/ HTTP/1.1\r\nHost: 93.184.216.34\r\nConnection: host\r\n\r\n", 400),
        # Expect: 100-continue
        (
            b"POST http://93.184.216.34/form HTTP/1.1\r\nHost: 93.184.216.34\r\n"
            b"Expect: 100-continue\r\nContent-Length: 0\r\n\r\n",
            400,
        ),
        # Trailer header
        (
            b"POST http://93.184.216.34/form HTTP/1.1\r\nHost: 93.184.216.34\r\n"
            b"Transfer-Encoding: chunked\r\nTrailer: X-Foo\r\n\r\n",
            400,
        ),
        # CONNECT with Content-Length
        (b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\nContent-Length: 1\r\n\r\n", 400),
        # CONNECT with Transfer-Encoding
        (
            b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n",
            400,
        ),
        # CONNECT missing port
        (b"CONNECT 93.184.216.34 HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n", 400),
        # CONNECT userinfo
        (b"CONNECT user@93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n", 400),
        # CONNECT IPv6 loopback
        (b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n", 403),
        # Origin-form target
        (b"GET /admin HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n", 400),
        # Disallowed methods
        (b"PUT http://93.184.216.34/form HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n", 400),
        (b"DELETE http://93.184.216.34/form HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n", 400),
        # Host header mismatch vs target (HTTP & CONNECT)
        (b"GET http://93.184.216.34/ HTTP/1.1\r\nHost: 1.1.1.1\r\n\r\n", 400),
        (b"GET http://93.184.216.34:8080/ HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n", 400),
        (b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n", 400),
        (b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:80\r\n\r\n", 400),
    ],
)
def test_http_smuggling_and_authority_guard_matrix(request_bytes: bytes, expected_status: int) -> None:
    connect_fn = AsyncMock(side_effect=AssertionError("connect_fn must not be called"))

    async def exercise() -> int:
        async with asyncio.timeout(5), DnsPinnedProxy(connect_fn=connect_fn) as proxy:
            browser, client = await asyncio.open_connection(proxy.host, proxy.port)
            try:
                client.write(request_bytes)
                await client.drain()
                resp = await browser.read()
                return int(resp.split()[1])
            finally:
                client.close()
                await client.wait_closed()

    assert asyncio.run(exercise()) == expected_status
    connect_fn.assert_not_called()


@pytest.mark.parametrize(
    "chunk_body",
    [
        b"1;ext=1\r\na\r\n0\r\n\r\n",
        b"0\r\nX-Trailer: 1\r\n\r\n",
    ],
)
def test_chunked_extension_and_trailer_rejected(chunk_body: bytes) -> None:
    assert asyncio.run(_response_status(_CHUNKED + chunk_body)) == 400


def test_connect_host_without_port_matches_connect_target() -> None:
    async def exercise() -> bytes:
        async with _transport() as (_, (browser, client), _):
            client.write(b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n")
            await client.drain()
            return await browser.readuntil(b"\r\n\r\n")

    assert asyncio.run(exercise()) == b"HTTP/1.1 200 Connection Established\r\n\r\n"


def test_connect_pinned_ip_failover_and_all_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.35", port)),
        ],
    )

    async def exercise_failover() -> tuple[list[str], bytes]:
        attempts: list[str] = []
        left, right = socket.socketpair()
        upstream = await asyncio.open_connection(sock=left)
        origin = await asyncio.open_connection(sock=right)

        async def connect(ip: str, _port: int) -> _Stream:
            attempts.append(ip)
            if ip == "93.184.216.34":
                raise OSError("first IP unreachable")
            return upstream

        async with asyncio.timeout(5), DnsPinnedProxy(connect_fn=connect) as proxy:
            browser, client = await asyncio.open_connection(proxy.host, proxy.port)
            try:
                origin[1].write(_NO_CONTENT)
                origin[1].write_eof()
                client.write(b"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\n\r\n")
                await client.drain()
                return attempts, await browser.read()
            finally:
                for _, w in ((browser, client), upstream, origin):
                    w.close()
                    await w.wait_closed()

    attempts, resp = asyncio.run(exercise_failover())
    assert attempts == ["93.184.216.34", "93.184.216.35"]
    assert resp == _NO_CONTENT

    async def exercise_all_fail() -> int:
        async def connect(_ip: str, _port: int) -> _Stream:
            raise OSError("connection refused")

        async with asyncio.timeout(5), DnsPinnedProxy(connect_fn=connect) as proxy:
            browser, client = await asyncio.open_connection(proxy.host, proxy.port)
            try:
                client.write(b"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\n\r\n")
                await client.drain()
                return int((await browser.read()).split()[1])
            finally:
                client.close()
                await client.wait_closed()

    assert asyncio.run(exercise_all_fail()) == 502


def test_connect_timeout_during_dns_or_connect_returns_504(monkeypatch: pytest.MonkeyPatch) -> None:
    gate = asyncio.Event()
    dns_entered = asyncio.Event()
    loop_ref: list[asyncio.AbstractEventLoop] = []

    def slow_dns(host: str, port: int, **_kwargs: object) -> list[tuple]:
        loop_ref[0].call_soon_threadsafe(dns_entered.set)
        import time

        time.sleep(0.3)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", slow_dns)

    async def exercise_dns_timeout() -> bytes:
        loop_ref.append(asyncio.get_running_loop())
        async with asyncio.timeout(3), DnsPinnedProxy(connect_timeout=0.05) as proxy:
            browser, client = await asyncio.open_connection(proxy.host, proxy.port)
            try:
                client.write(b"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\n\r\n")
                await client.drain()
                await dns_entered.wait()
                return await browser.read()
            finally:
                client.close()
                await client.wait_closed()

    assert asyncio.run(exercise_dns_timeout()).startswith(b"HTTP/1.1 504 ")

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )

    async def slow_connect(_ip: str, _port: int) -> _Stream:
        await gate.wait()
        raise AssertionError("should time out")

    async def exercise_connect_timeout() -> bytes:
        async with asyncio.timeout(3), DnsPinnedProxy(connect_timeout=0.05, connect_fn=slow_connect) as proxy:
            browser, client = await asyncio.open_connection(proxy.host, proxy.port)
            try:
                client.write(b"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\n\r\n")
                await client.drain()
                return await browser.read()
            finally:
                client.close()
                await client.wait_closed()

    assert asyncio.run(exercise_connect_timeout()).startswith(b"HTTP/1.1 504 ")
