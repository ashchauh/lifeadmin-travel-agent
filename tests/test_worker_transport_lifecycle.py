"""Browser transport tests with loopback clients and an in-process upstream."""
import asyncio
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from worker import security
from worker.security import DnsPinnedProxy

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
