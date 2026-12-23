"""Acceptance tests for PR 4: browser worker auth, profile containment, and SSRF protection."""
import asyncio
import socket
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from app.harness import url_guard
from app.tools import browser, computer
from worker import browser_worker, security


def _mock_dns_factory(mapping: dict[str, list[str]]):
    def _fake_getaddrinfo(host, port, *_args, **_kwargs):
        addrs = mapping.get(host)
        if addrs is None:
            raise socket.gaierror(f"unmocked host: {host}")
        return [
            (socket.AF_INET6 if ":" in addr else socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, port or 443))
            for addr in addrs
        ]

    return _fake_getaddrinfo


def _make_route(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    post_data_buffer: bytes | None = None,
    is_nav: bool = True,
    frame: object | None = None,
    fetch_side_effect=None,
):
    req = NS(
        url=url,
        method=method,
        headers=headers or {},
        post_data_buffer=post_data_buffer,
        is_navigation_request=lambda: is_nav,
        frame=frame,
    )
    route = NS(
        request=req,
        abort=AsyncMock(),
        fulfill=AsyncMock(),
        fetch=AsyncMock(side_effect=fetch_side_effect),
    )
    return route


def test_worker_rejects_missing_empty_or_wrong_secret(monkeypatch):
    launch_called = False

    def _fail_playwright():
        nonlocal launch_called
        launch_called = True
        raise AssertionError("Playwright must not be launched on unauthorized requests")

    monkeypatch.setattr(browser_worker, "async_playwright", _fail_playwright)
    client = TestClient(browser_worker.app)
    payload = {"user_id": "u_alice", "action": "read", "url": "https://example.com"}

    # Unset WORKER_SHARED_SECRET -> fail closed (401)
    monkeypatch.delenv("WORKER_SHARED_SECRET", raising=False)
    assert client.post("/run", json=payload).status_code == 401
    assert client.post("/run", json=payload, headers={"X-Worker-Secret": "anything"}).status_code == 401

    # Blank / whitespace secret -> fail closed (401)
    monkeypatch.setenv("WORKER_SHARED_SECRET", "   ")
    assert client.post("/run", json=payload, headers={"X-Worker-Secret": "   "}).status_code == 401

    # Configured secret -> reject missing, empty, wrong, or non-ASCII header (401, never 500)
    monkeypatch.setenv("WORKER_SHARED_SECRET", "top-secret-worker-key")
    assert client.post("/run", json=payload).status_code == 401
    assert client.post("/run", json=payload, headers={"X-Worker-Secret": ""}).status_code == 401
    assert client.post("/run", json=payload, headers={"X-Worker-Secret": "wrong-key"}).status_code == 401
    assert client.post("/run", json=payload, headers=[(b"x-worker-secret", b"caf\xe9")]).status_code == 401
    assert security.verify_worker_secret("caf\xe9") is False
    monkeypatch.setenv("WORKER_SHARED_SECRET", "caf\xe9")
    assert security.verify_worker_secret("caf\xe9") is True
    assert launch_called is False


@pytest.mark.parametrize(
    "bad_user_id",
    [
        "../victim",
        "a/b",
        "a\\b",
        "..",
        "",
        "a" * 65,
        "user\x00x",
        "user id",
    ],
)
def test_worker_rejects_path_traversal_user_ids(monkeypatch, tmp_path, bad_user_id):
    launch_called = False

    def _fail_playwright():
        nonlocal launch_called
        launch_called = True
        raise AssertionError("Playwright must not be launched for invalid user_id")

    monkeypatch.setenv("WORKER_SHARED_SECRET", "s3cr3t")
    monkeypatch.setattr(browser_worker, "PROFILES", str(tmp_path))
    monkeypatch.setattr(browser_worker, "async_playwright", _fail_playwright)
    monkeypatch.setattr(
        security.socket,
        "getaddrinfo",
        _mock_dns_factory({"example.com": ["93.184.216.34"]}),
    )

    client = TestClient(browser_worker.app)
    resp = client.post(
        "/run",
        json={"user_id": bad_user_id, "action": "read", "url": "https://example.com"},
        headers={"X-Worker-Secret": "s3cr3t"},
    )
    assert resp.status_code == 400
    assert launch_called is False


def test_safe_profile_dir_blocks_symlinks_escaping_base_and_matches_parity(tmp_path):
    base = tmp_path / "profiles"
    outside = tmp_path / "outside"
    base.mkdir()
    outside.mkdir()
    (base / "u_escape").symlink_to(outside)

    for fn in (security.safe_profile_dir, url_guard.safe_profile_dir):
        with pytest.raises(ValueError):
            fn(str(base), "u_escape")
        resolved = fn(str(base), "u_valid_1")
        assert resolved == str((base / "u_valid_1").resolve())


_SYNTAX_BLOCKED_URLS = [
    "http://\xdf.example.com/",
    "http://\uff11\uff16\uff19.\uff12\uff15\uff14.\uff11\uff16\uff19.\uff12\uff15\uff14/",
    "http://\uff11\uff12\uff17.\uff10.\uff10.\uff11/",
    "http://metadata.google\u3002internal/",
    "http://127.0.0.1 /",
    "http://127.0x.0x.1/",
    "http://127.0x.1/",
    "http://[2606:2800:220:1:248:1893:25c8:1946%25eth0]/",
]


@pytest.mark.parametrize("bad_url", _SYNTAX_BLOCKED_URLS)
@pytest.mark.parametrize("resolve_dns", [True, False])
def test_url_guard_blocks_unicode_whitespace_bare_hex_and_zone_ids(bad_url, resolve_dns):
    with pytest.raises(ValueError):
        url_guard.validate_public_http_url(bad_url, resolve_dns=resolve_dns)
    with pytest.raises(ValueError):
        security.validate_public_http_url(bad_url, resolve_dns=resolve_dns)


_BLOCKED_URLS = [
    "file:///etc/passwd",
    "javascript:alert(1)",
    "ftp://example.com",
    "http://user:pass@example.com",
    "http://169.254.169.254\\@example.com",
    "http://127.0.0.1",
    "http://169.254.169.254/computeMetadata/v1/",
    "http://100.64.0.1",
    "http://10.0.0.1",
    "http://172.16.0.1",
    "http://192.168.1.1",
    "http://0.0.0.0",
    "http://[::1]",
    "http://[::ffff:127.0.0.1]",
    "http://[64:ff9b::169.254.169.254]",
    "http://[::169.254.169.254]",
    "http://[2002:0a00:0001::1]",
    "http://[fe80::1]",
    "http://metadata.google.internal",
    "http://metadata.goog",
    "http://foo.metadata.goog",
    "http://metadata",
    "http://localhost.",
    "http://sub.localhost",
    "http://2130706433/",
    "http://0x7f000001/",
    "http://0177.0.0.1/",
    "http://127.1/",
    "http://private.example.org/hook",
]


@pytest.mark.parametrize("bad_url", _BLOCKED_URLS)
def test_url_guard_blocks_non_public_schemes_hosts_and_embedded_ips(monkeypatch, bad_url):
    fake_dns = _mock_dns_factory({"private.example.org": ["10.1.2.3"]})
    monkeypatch.setattr(url_guard.socket, "getaddrinfo", fake_dns)
    monkeypatch.setattr(security.socket, "getaddrinfo", fake_dns)

    with pytest.raises(ValueError):
        url_guard.validate_public_http_url(bad_url)
    with pytest.raises(ValueError):
        security.validate_public_http_url(bad_url)


def test_url_guard_allows_public_https_and_matches_worker_security_parity(monkeypatch):
    fake_dns = _mock_dns_factory(
        {
            "example.com": ["93.184.216.34"],
            "private.example.org": ["10.1.2.3"],
            "dual.example.org": ["93.184.216.34", "192.168.1.5"],
        }
    )
    monkeypatch.setattr(url_guard.socket, "getaddrinfo", fake_dns)
    monkeypatch.setattr(security.socket, "getaddrinfo", fake_dns)

    corpus = [
        ("https://example.com/flights?from=BOS", True),
        ("http://example.com:8080/path", True),
        ("https://93.184.216.34/pay", True),
        ("https://[2606:2800:220:1:248:1893:25c8:1946]/", True),
        ("https://dual.example.org/", False),
        ("https://unresolvable.example.invalid/", False),
        *[(u, False) for u in _BLOCKED_URLS],
    ]
    for candidate, expected_ok in corpus:
        def _run_validator(fn, url=candidate):
            try:
                fn(url)
                return True
            except ValueError:
                return False

        app_res = _run_validator(url_guard.validate_public_http_url)
        worker_res = _run_validator(security.validate_public_http_url)
        assert app_res is expected_ok, f"url_guard mismatch for {candidate}"
        assert worker_res is app_res, f"worker.security parity mismatch for {candidate}"


@pytest.mark.parametrize("impl", ["worker", "computer"])
def test_ctx_route_blocks_subresource_ssrf_and_redirect_chains(monkeypatch, impl):
    fake_dns = _mock_dns_factory(
        {
            "example.com": ["93.184.216.34"],
            "cdn.example.com": ["93.184.216.35"],
        }
    )
    monkeypatch.setattr(url_guard.socket, "getaddrinfo", fake_dns)
    monkeypatch.setattr(security.socket, "getaddrinfo", fake_dns)

    async def exercise():
        main_frame = object()
        page = NS(
            main_frame=main_frame,
            url="http://example.com/start",
            title=AsyncMock(return_value="Order"),
            screenshot=AsyncMock(return_value=b"\x89PNG"),
        )
        nav_records: list[tuple[str, str]] = []
        comp = computer.PlaywrightComputer("u_ssrf")
        comp.page = page  # type: ignore[assignment]

        def _build_handler(ctx_obj):
            if impl == "worker":
                return security.make_ssrf_route_handler(
                    ctx_obj,
                    page,
                    on_main_nav=lambda req_u, fin_u: nav_records.append((req_u, fin_u)),
                )
            return url_guard.make_ssrf_route_handler(
                ctx_obj,
                page,
                on_main_nav=comp._record_main_nav,
            )

        # (a) Private subresource aborted before route.fetch is ever called.
        ctx_a = NS(request=NS(fetch=AsyncMock()))
        handler_a = _build_handler(ctx_a)
        route_a = _make_route("http://169.254.169.254/latest/meta-data/", is_nav=False, frame=main_frame)
        await handler_a(route_a)
        route_a.abort.assert_awaited_once_with("blockedbyclient")
        route_a.fetch.assert_not_awaited()
        ctx_a.request.fetch.assert_not_awaited()
        route_a.fulfill.assert_not_awaited()

        # (b) 1-hop 302 from public site to metadata IP aborts without ctx.request.fetch.
        ctx_b = NS(request=NS(fetch=AsyncMock()))
        handler_b = _build_handler(ctx_b)
        route_b = _make_route(
            "https://example.com/start",
            frame=main_frame,
            fetch_side_effect=[NS(status=302, headers={"Location": "http://169.254.169.254/"})],
        )
        await handler_b(route_b)
        route_b.fetch.assert_awaited_once_with(max_redirects=0)
        route_b.abort.assert_awaited_once_with("blockedbyclient")
        ctx_b.request.fetch.assert_not_awaited()
        route_b.fulfill.assert_not_awaited()

        # (c) 2-hop chain http -> https -> private IP strips host/cookie/authorization & pseudo-headers across origins.
        hop1_calls: list[tuple[tuple, dict]] = []

        async def _hop1_fetch(*args, **kwargs):
            hop1_calls.append((args, kwargs))
            return NS(status=302, headers={"location": "http://10.0.0.1/secret"})

        ctx_c = NS(request=NS(fetch=AsyncMock(side_effect=_hop1_fetch)))
        handler_c = _build_handler(ctx_c)
        route_c = _make_route(
            "http://example.com/a",
            headers={
                ":authority": "example.com",
                ":method": "GET",
                "Host": "example.com",
                "Cookie": "sid=abc",
                "Authorization": "Bearer secret",
                "Proxy-Authorization": "Basic xyz",
                "Accept": "text/html",
            },
            frame=main_frame,
            fetch_side_effect=[NS(status=302, headers={"Location": "https://cdn.example.com/b"})],
        )
        await handler_c(route_c)
        route_c.fetch.assert_awaited_once_with(max_redirects=0)
        assert len(hop1_calls) == 1
        hop1_url = hop1_calls[0][0][0]
        hop1_kw = hop1_calls[0][1]
        assert hop1_url == "https://cdn.example.com/b"
        assert hop1_kw["max_redirects"] == 0
        assert "authorization" not in hop1_kw["headers"]
        assert "proxy-authorization" not in hop1_kw["headers"]
        assert "cookie" not in hop1_kw["headers"]
        assert "host" not in hop1_kw["headers"]
        assert ":authority" not in hop1_kw["headers"]
        assert hop1_kw["headers"].get("accept") == "text/html"
        route_c.abort.assert_awaited_once_with("blockedbyclient")
        route_c.fulfill.assert_not_awaited()

        # (d) POST receiving 302 to /checkout switches to GET without data, fulfills only final 200, updates tracking.
        post_hop_calls: list[tuple[tuple, dict]] = []
        final_resp = NS(status=200, headers={"content-type": "text/html"})

        async def _post_hop_fetch(*args, **kwargs):
            post_hop_calls.append((args, kwargs))
            return final_resp

        ctx_d = NS(request=NS(fetch=AsyncMock(side_effect=_post_hop_fetch)))
        handler_d = _build_handler(ctx_d)
        route_d = _make_route(
            "http://example.com/start",
            method="POST",
            headers={
                "Host": "example.com",
                "Content-Type": "application/x-www-form-urlencoded",
                "Content-Length": "7",
                "Authorization": "Bearer keep-same-origin",
            },
            post_data_buffer=b"item=42",
            is_nav=True,
            frame=main_frame,
            fetch_side_effect=[NS(status=302, headers={"Location": "http://example.com:80/checkout"})],
        )
        await handler_d(route_d)
        assert len(post_hop_calls) == 1
        assert post_hop_calls[0][0][0] == "http://example.com:80/checkout"
        assert post_hop_calls[0][1]["method"] == "GET"
        assert "data" not in post_hop_calls[0][1]
        assert "content-length" not in post_hop_calls[0][1]["headers"]
        assert "content-type" not in post_hop_calls[0][1]["headers"]
        # Same origin after default-port normalization (http :80 == http default) retains Authorization.
        assert post_hop_calls[0][1]["headers"].get("authorization") == "Bearer keep-same-origin"
        route_d.fulfill.assert_awaited_once_with(response=final_resp)
        route_d.abort.assert_not_awaited()

        if impl == "worker":
            assert nav_records == [("http://example.com/start", "http://example.com:80/checkout")]
        else:
            st = await comp._state()
            assert st.url == "http://example.com:80/checkout"
            assert comp.last_url == "http://example.com:80/checkout"
            assert comp.checkout_flagged is True

        # (e) 302 with missing Location aborts.
        ctx_e = NS(request=NS(fetch=AsyncMock()))
        handler_e = _build_handler(ctx_e)
        route_e = _make_route(
            "https://example.com/missing-loc",
            frame=main_frame,
            fetch_side_effect=[NS(status=302, headers={})],
        )
        await handler_e(route_e)
        route_e.abort.assert_awaited_once_with("blockedbyclient")
        route_e.fulfill.assert_not_awaited()

        # (f) 10 consecutive 302 responses abort without calling route.fulfill.
        ctx_f = NS(
            request=NS(
                fetch=AsyncMock(
                    side_effect=[NS(status=302, headers={"Location": f"https://example.com/hop/{i}"}) for i in range(1, 10)]
                )
            )
        )
        handler_f = _build_handler(ctx_f)
        route_f = _make_route(
            "https://example.com/hop/0",
            frame=main_frame,
            fetch_side_effect=[NS(status=302, headers={"Location": "https://example.com/hop/1"})],
        )
        await handler_f(route_f)
        assert ctx_f.request.fetch.await_count == 9
        route_f.abort.assert_awaited_once_with("blockedbyclient")
        route_f.fulfill.assert_not_awaited()

        # (g) 303 on PUT switches to GET without body; 303 on HEAD preserves HEAD; 307/308 preserve POST + body.
        put_calls: list[dict] = []

        async def _put_fetch(_u, **kw):
            put_calls.append(kw)
            return NS(status=200, headers={})

        ctx_g1 = NS(request=NS(fetch=AsyncMock(side_effect=_put_fetch)))
        route_g1 = _make_route(
            "https://example.com/item",
            method="PUT",
            headers={"Content-Type": "application/json", "Content-Length": "2", "Referer": "https://example.com/form"},
            post_data_buffer=b"{}",
            frame=main_frame,
            fetch_side_effect=[NS(status=303, headers={"Location": "http://example.com/done"})],
        )
        await _build_handler(ctx_g1)(route_g1)
        assert put_calls[0]["method"] == "GET"
        assert "data" not in put_calls[0]
        assert "content-type" not in put_calls[0]["headers"]
        assert "content-length" not in put_calls[0]["headers"]
        # https -> http downgrade strips Referer
        assert "referer" not in put_calls[0]["headers"]

        head_calls: list[dict] = []

        async def _head_fetch(_u, **kw):
            head_calls.append(kw)
            return NS(status=200, headers={})

        ctx_g2 = NS(request=NS(fetch=AsyncMock(side_effect=_head_fetch)))
        route_g2 = _make_route(
            "https://example.com/item",
            method="HEAD",
            frame=main_frame,
            fetch_side_effect=[NS(status=303, headers={"Location": "https://example.com/other"})],
        )
        await _build_handler(ctx_g2)(route_g2)
        assert head_calls[0]["method"] == "HEAD"

        for status_code in (307, 308):
            preserve_calls: list[dict] = []

            async def _preserve_fetch(_u, _calls=preserve_calls, **kw):
                _calls.append(kw)
                return NS(status=200, headers={})

            ctx_p = NS(request=NS(fetch=AsyncMock(side_effect=_preserve_fetch)))
            route_p = _make_route(
                "https://example.com/submit",
                method="POST",
                headers={"Content-Type": "text/plain"},
                post_data_buffer=b"payload",
                frame=main_frame,
                fetch_side_effect=[NS(status=status_code, headers={"Location": "https://example.com/submit2"})],
            )
            await _build_handler(ctx_p)(route_p)
            assert preserve_calls[0]["method"] == "POST"
            assert preserve_calls[0]["data"] == b"payload"

        # (h) Fetch exceptions on hop 0 or hop 1 abort cleanly without fulfilling.
        ctx_h0 = NS(request=NS(fetch=AsyncMock()))
        route_h0 = _make_route("https://example.com/err0", frame=main_frame, fetch_side_effect=RuntimeError("net err"))
        await _build_handler(ctx_h0)(route_h0)
        route_h0.abort.assert_awaited_once_with("blockedbyclient")
        route_h0.fulfill.assert_not_awaited()

        ctx_h1 = NS(request=NS(fetch=AsyncMock(side_effect=RuntimeError("hop1 err"))))
        route_h1 = _make_route(
            "https://example.com/err1",
            frame=main_frame,
            fetch_side_effect=[NS(status=302, headers={"Location": "https://example.com/next"})],
        )
        await _build_handler(ctx_h1)(route_h1)
        route_h1.abort.assert_awaited_once_with("blockedbyclient")
        route_h1.fulfill.assert_not_awaited()

        # (i) Detached/unavailable req.frame does not block route.fulfill(response=resp).
        class _DetachedReq:
            def __init__(self):
                self.url = "https://example.com/popup"
                self.method = "GET"
                self.headers: dict[str, str] = {}
                self.post_data_buffer = None

            def is_navigation_request(self):
                return True

            @property
            def frame(self):
                raise RuntimeError("Frame not yet available")

        ok_popup_resp = NS(status=200, headers={})
        route_i = NS(
            request=_DetachedReq(),
            abort=AsyncMock(),
            fulfill=AsyncMock(),
            fetch=AsyncMock(return_value=ok_popup_resp),
        )
        await _build_handler(NS(request=NS(fetch=AsyncMock())))(route_i)
        route_i.fulfill.assert_awaited_once_with(response=ok_popup_resp)
        route_i.abort.assert_not_awaited()

    asyncio.run(exercise())


def test_worker_run_returns_tracked_final_url_and_blocks_ssrf_url(monkeypatch, tmp_path):
    monkeypatch.setenv("WORKER_SHARED_SECRET", "worker-sec")
    monkeypatch.setattr(browser_worker, "PROFILES", str(tmp_path))
    fake_dns = _mock_dns_factory({"example.com": ["93.184.216.34"]})
    monkeypatch.setattr(security.socket, "getaddrinfo", fake_dns)

    client = TestClient(browser_worker.app)
    # Direct private URL blocked before launching Playwright
    bad = client.post(
        "/run",
        json={"user_id": "u_alice", "action": "read", "url": "http://169.254.169.254/"},
        headers={"X-Worker-Secret": "worker-sec"},
    )
    assert bad.status_code == 400

    # Successful redirect updates final_url in both reason and url fields
    main_frame = object()
    installed_handlers: list = []

    class _FakePage:
        def __init__(self):
            self.main_frame = main_frame
            # Chromium preserves #fragment on page.url even though HTTP route.request.url strips it.
            self.url = "https://example.com/start#step1"

        async def goto(self, _url, **_kw):
            route = _make_route(
                "https://example.com/start",
                is_nav=True,
                frame=main_frame,
                fetch_side_effect=[NS(status=302, headers={"Location": "https://example.com/portal/cancel"})],
            )
            await installed_handlers[0](route)

        async def inner_text(self, _selector):
            return "Cancel subscription"

    fake_page = _FakePage()
    fake_ctx = NS(
        route=AsyncMock(side_effect=lambda _pat, fn: installed_handlers.append(fn)),
        request=NS(fetch=AsyncMock(return_value=NS(status=200, headers={}))),
        close=AsyncMock(),
    )
    fake_pw = NS(stop=AsyncMock())

    async def _fake_page(uid: str):
        assert uid == "u_alice"
        return fake_pw, fake_ctx, fake_page

    monkeypatch.setattr(browser_worker, "_page", _fake_page)
    res = client.post(
        "/run",
        json={"user_id": "u_alice", "action": "cancel", "url": "https://example.com/start#step1"},
        headers={"X-Worker-Secret": "worker-sec"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["outcome"] == "needs_human"
    assert body["url"] == "https://example.com/portal/cancel"
    assert "https://example.com/portal/cancel" in body["reason"]
    fake_ctx.close.assert_awaited_once()
    fake_pw.stop.assert_awaited_once()


def test_worker_page_blocks_service_workers(monkeypatch, tmp_path):
    monkeypatch.setattr(browser_worker, "PROFILES", str(tmp_path))
    launch_mock = AsyncMock(return_value=NS(new_page=AsyncMock(return_value=NS())))
    fake_pw = NS(chromium=NS(launch_persistent_context=launch_mock))
    monkeypatch.setattr(browser_worker, "async_playwright", lambda: NS(start=AsyncMock(return_value=fake_pw)))

    asyncio.run(browser_worker._page("u_sw"))
    launch_mock.assert_awaited_once()
    assert launch_mock.await_args.kwargs.get("service_workers") == "block"
    assert launch_mock.await_args.args[0] == str((tmp_path / "u_sw").resolve())


def test_browser_client_requires_https_sends_oidc_secret_and_wraps_all_actions(monkeypatch):
    monkeypatch.setattr(
        url_guard.socket,
        "getaddrinfo",
        _mock_dns_factory({"example.com": ["93.184.216.34"]}),
    )
    post_calls: list[tuple[tuple, dict]] = []

    def _fake_post(*args, **kwargs):
        post_calls.append((args, kwargs))
        return NS(
            raise_for_status=lambda: None,
            json=lambda: {
                "outcome": "filled_not_submitted",
                "url": "https://example.com/final",
                "reason": "Site asked for confirmation",
                "note": "Fields filled",
                "text": "Hello world",
            },
        )

    monkeypatch.setattr(httpx, "post", _fake_post)
    monkeypatch.setattr(browser.id_token, "fetch_id_token", lambda _req, aud: f"tok_for_{aud}")
    tc = NS(state={"user_id": "u_1"})

    # Reject http://worker.example.com even with ALLOW_INSECURE_WORKER_HTTP=true
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://worker.example.com")
    monkeypatch.setenv("WORKER_SHARED_SECRET", "sec_123")
    monkeypatch.setenv("ALLOW_INSECURE_WORKER_HTTP", "true")
    err_non_loopback = browser.read_page("https://example.com", tc)  # type: ignore[arg-type]
    assert err_non_loopback["outcome"] == "error"
    assert post_calls == []

    # Reject http://127.0.0.1:9090 when ALLOW_INSECURE_WORKER_HTTP is unset
    monkeypatch.setenv("BROWSER_WORKER_URL", "http://127.0.0.1:9090")
    monkeypatch.delenv("ALLOW_INSECURE_WORKER_HTTP", raising=False)
    err_loopback_disabled = browser.read_page("https://example.com", tc)  # type: ignore[arg-type]
    assert err_loopback_disabled["outcome"] == "error"
    assert post_calls == []

    # Allow http://127.0.0.1:9090, localhost, and [::1] only when ALLOW_INSECURE_WORKER_HTTP=true (no OIDC header)
    monkeypatch.setenv("ALLOW_INSECURE_WORKER_HTTP", "true")
    for local_url in ("http://127.0.0.1:9090", "http://localhost:9090", "http://[::1]:9090"):
        monkeypatch.setenv("BROWSER_WORKER_URL", local_url)
        ok_local = browser.read_page("https://example.com", tc)  # type: ignore[arg-type]
        assert ok_local["outcome"] == "filled_not_submitted"
        assert len(post_calls) == 1
        assert post_calls[0][1]["headers"] == {"X-Worker-Secret": "sec_123"}
        post_calls.clear()

    # Reject query or fragment in BROWSER_WORKER_URL
    for bad_worker in ("https://worker.run.app/?x=1", "https://worker.run.app/#frag"):
        monkeypatch.setenv("BROWSER_WORKER_URL", bad_worker)
        assert browser.read_page("https://example.com", tc)["outcome"] == "error"  # type: ignore[arg-type]
    assert post_calls == []

    # Empty WORKER_SHARED_SECRET fails closed on https://worker.run.app
    monkeypatch.setenv("BROWSER_WORKER_URL", "https://worker.run.app/")
    monkeypatch.delenv("WORKER_SHARED_SECRET", raising=False)
    err_no_secret = browser.read_page("https://example.com", tc)  # type: ignore[arg-type]
    assert err_no_secret["outcome"] == "error"
    assert post_calls == []

    # OIDC fetch exception and empty token fail closed without calling worker
    monkeypatch.setenv("WORKER_SHARED_SECRET", "sec_prod")
    monkeypatch.setattr(browser.id_token, "fetch_id_token", lambda *_a: (_ for _ in ()).throw(RuntimeError("meta down")))
    assert browser.read_page("https://example.com", tc)["outcome"] == "error"  # type: ignore[arg-type]
    monkeypatch.setattr(browser.id_token, "fetch_id_token", lambda *_a: "")
    assert browser.read_page("https://example.com", tc)["outcome"] == "error"  # type: ignore[arg-type]
    assert post_calls == []
    monkeypatch.setattr(browser.id_token, "fetch_id_token", lambda _req, aud: f"tok_for_{aud}")

    # Uppercase/trailing-dot/default-port HTTPS worker canonicalizes URL and OIDC audience
    monkeypatch.setenv("BROWSER_WORKER_URL", "HTTPS://WORKER.RUN.APP.:443/")
    res_read = browser.read_page("https://example.com/page", tc)  # type: ignore[arg-type]
    assert len(post_calls) == 1
    assert post_calls[0][0][0] == "https://worker.run.app/run"
    assert post_calls[0][1]["headers"] == {
        "X-Worker-Secret": "sec_prod",
        "X-Serverless-Authorization": "Bearer tok_for_https://worker.run.app",
    }
    assert post_calls[0][1]["follow_redirects"] is False
    assert res_read["url"].startswith("[content from browser worker url;")
    assert res_read["reason"].startswith("[content from browser worker reason;")
    assert res_read["note"].startswith("[content from browser worker note;")
    assert res_read["text"].startswith("[content from web page https://example.com/page;")
    post_calls.clear()

    # Non-public URL rejected across read_page, fill_form, and cancel_in_portal without calling worker
    assert browser.read_page("http://169.254.169.254/", tc)["outcome"] == "error"  # type: ignore[arg-type]
    assert browser.fill_form("http://127.0.0.1/form", {"a": "1"}, "fill", tc)["outcome"] == "error"  # type: ignore[arg-type]
    assert browser.cancel_in_portal("http://10.0.0.1/cancel", "cancel", tc)["outcome"] == "error"  # type: ignore[arg-type]
    assert post_calls == []

    # fill_form and cancel_in_portal also wrap returned url/reason/note
    res_fill = browser.fill_form("https://example.com/form", {"Name": "Ada"}, "Fill form", tc)  # type: ignore[arg-type]
    res_cancel = browser.cancel_in_portal("https://example.com/sub", "Cancel sub", tc)  # type: ignore[arg-type]
    assert res_fill["url"].startswith("[content from browser worker url;")
    assert res_fill["note"].startswith("[content from browser worker note;")
    assert res_cancel["url"].startswith("[content from browser worker url;")
    assert res_cancel["reason"].startswith("[content from browser worker reason;")


def test_computer_navigate_blocks_ssrf_and_installs_ctx_route(monkeypatch):
    monkeypatch.setattr(
        url_guard.socket,
        "getaddrinfo",
        _mock_dns_factory({"example.com": ["93.184.216.34"]}),
    )

    async def exercise():
        comp = computer.PlaywrightComputer("u_nav")
        fake_page = NS(
            url="https://example.com/home",
            goto=AsyncMock(),
            title=AsyncMock(return_value="Home"),
            screenshot=AsyncMock(return_value=b"\x89PNG"),
        )
        comp.page = fake_page  # type: ignore[assignment]

        with pytest.raises(ValueError):
            await comp.navigate("http://169.254.169.254/computeMetadata/v1/")
        fake_page.goto.assert_not_awaited()

        # Post-goto URL validation also blocks if browser landed on a non-public URL
        async def _goto_evil(_url, **_kw):
            fake_page.url = "http://127.0.0.1/internal"

        fake_page.goto = AsyncMock(side_effect=_goto_evil)
        with pytest.raises(ValueError):
            await comp.navigate("https://example.com/jump")

        # Fragment-preserving page.url still tracks redirected checkout URL; SPA pushState updates last_url.
        comp._record_main_nav("https://example.com/cart", "https://example.com/checkout")
        fake_page.url = "https://example.com/cart#review"
        fake_page.title = AsyncMock(return_value="Order")
        st_frag = await comp._state()
        assert st_frag.url == "https://example.com/checkout"
        assert comp.last_url == "https://example.com/checkout"
        assert comp.checkout_flagged is True

        fake_page.url = "https://example.com/search"
        st_spa = await comp._state()
        assert st_spa.url == "https://example.com/search"
        assert comp.last_url == "https://example.com/search"
        assert comp.checkout_flagged is False

        # initialize() validates user_id path containment, blocks service workers, and registers ctx.route("**/*", ...)
        route_mock = AsyncMock()
        new_page = NS(main_frame=object(), url="about:blank")
        fake_ctx = NS(pages=[new_page], route=route_mock)
        launch_mock = AsyncMock(return_value=fake_ctx)
        fake_pw = NS(chromium=NS(launch_persistent_context=launch_mock), stop=AsyncMock())
        monkeypatch.setattr(computer, "async_playwright", lambda: NS(start=AsyncMock(return_value=fake_pw)))

        with pytest.raises(ValueError):
            await computer.PlaywrightComputer("../evil").initialize()
        launch_mock.assert_not_awaited()

        comp2 = computer.PlaywrightComputer("u_nav")
        await comp2.initialize()
        launch_mock.assert_awaited_once()
        assert launch_mock.await_args.kwargs.get("service_workers") == "block"
        route_mock.assert_awaited_once()
        assert route_mock.await_args.args[0] == "**/*"
        assert callable(route_mock.await_args.args[1])

    asyncio.run(exercise())
