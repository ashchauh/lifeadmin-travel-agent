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
        continue_=AsyncMock(),
        fulfill=AsyncMock(),
        fetch=AsyncMock(side_effect=fetch_side_effect),
    )
    return route


def _assert_proxy_routes(allowed, blocked):
    allowed.continue_.assert_awaited_once_with()
    allowed.abort.assert_not_awaited()
    blocked.abort.assert_awaited_once_with("blockedbyclient")
    blocked.continue_.assert_not_awaited()
    for route in (allowed, blocked):
        route.fetch.assert_not_awaited()
        route.fulfill.assert_not_awaited()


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
@pytest.mark.parametrize(
    ("url", "should_allow"),
    [
        ("https://example.com/start", True),
        ("http://cdn.example.org:8080/asset.js", True),
        ("https://93.184.216.34/pay", True),
        ("https://unresolvable.example.invalid/page", True),
        ("file:///etc/passwd", False),
        ("data:text/html,<script>alert(1)</script>", False),
        ("javascript:alert(1)", False),
        ("ws://example.com/socket", False),
        ("http://127.0.0.1/internal", False),
        ("http://[::1]/internal", False),
        ("http://169.254.169.254/latest/meta-data/", False),
        ("http://10.0.0.1/secret", False),
        ("http://metadata.google.internal/", False),
        ("http://localhost:8080/", False),
    ],
)
def test_proxy_route_guard_blocks_non_public_urls_without_dns(monkeypatch, impl, url, should_allow):
    def _fail_dns(*_args, **_kwargs):
        raise AssertionError("make_proxy_route_guard must not resolve DNS synchronously")

    monkeypatch.setattr(url_guard.socket, "getaddrinfo", _fail_dns)
    monkeypatch.setattr(security.socket, "getaddrinfo", _fail_dns)

    api = security if impl == "worker" else url_guard
    guard = api.make_proxy_route_guard()
    route = _make_route(url, is_nav=False)
    asyncio.run(guard(route))
    if should_allow:
        route.continue_.assert_awaited_once_with()
        route.abort.assert_not_awaited()
    else:
        route.abort.assert_awaited_once_with("blockedbyclient")
        route.continue_.assert_not_awaited()
    route.fetch.assert_not_awaited()
    route.fulfill.assert_not_awaited()


def test_worker_run_returns_tracked_final_url_and_blocks_ssrf_url(monkeypatch, tmp_path):
    monkeypatch.setenv("WORKER_SHARED_SECRET", "worker-sec")
    monkeypatch.setenv("PROFILE_LOCK_MODE", "local")
    monkeypatch.setenv("PROFILE_LOCK_WAIT_SECONDS", "1")
    monkeypatch.delenv("K_SERVICE", raising=False)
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

    # Successful direct proxy navigation updates page.url and returns it in both reason and url fields
    main_frame = object()
    installed_routes: list = []
    installed_ws: list = []
    allowed = _make_route("https://example.com/start", frame=main_frame)
    blocked = _make_route("http://127.0.0.1/internal", is_nav=False, frame=main_frame)

    class _FakePage:
        def __init__(self):
            self.main_frame = main_frame
            self.url = "https://example.com/start#step1"

        async def goto(self, _url, **_kw):
            await installed_routes[0](allowed)
            await installed_routes[0](blocked)
            self.url = "https://example.com/portal/cancel"
            return NS(ok=True)

        async def inner_text(self, _selector):
            return "Cancel subscription"

    fake_page = _FakePage()
    fake_ctx = NS(
        route=AsyncMock(side_effect=lambda _pat, fn: installed_routes.append(fn)),
        route_web_socket=AsyncMock(side_effect=lambda _pat, fn: installed_ws.append(fn)),
        request=NS(fetch=AsyncMock(return_value=NS(status=200, headers={}))),
        close=AsyncMock(),
    )
    fake_pw = NS(stop=AsyncMock())
    seen_proxy_urls: list[str | None] = []

    async def _fake_page(uid: str, *, proxy_url: str | None = None):
        assert uid == "u_alice"
        seen_proxy_urls.append(proxy_url)
        return fake_pw, fake_ctx, fake_page

    monkeypatch.setattr(browser_worker, "_page", _fake_page)
    with TestClient(browser_worker.app) as client:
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
    assert seen_proxy_urls and isinstance(seen_proxy_urls[0], str) and seen_proxy_urls[0].startswith("http://127.0.0.1:")
    assert len(installed_ws) == 1
    assert len(installed_routes) == 1
    assert fake_ctx.route.await_args.args[0] == "**/*"
    _assert_proxy_routes(allowed, blocked)
    fake_ctx.request.fetch.assert_not_awaited()
    fake_ctx.close.assert_awaited_once()
    fake_pw.stop.assert_awaited_once()


def test_worker_page_blocks_service_workers(monkeypatch, tmp_path):
    monkeypatch.setattr(browser_worker, "PROFILES", str(tmp_path))
    launch_mock = AsyncMock(return_value=NS(new_page=AsyncMock(return_value=NS())))
    fake_pw = NS(chromium=NS(launch_persistent_context=launch_mock))
    monkeypatch.setattr(browser_worker, "async_playwright", lambda: NS(start=AsyncMock(return_value=fake_pw)))

    proxy_url = "http://127.0.0.1:8999"
    asyncio.run(browser_worker._page("u_sw", proxy_url=proxy_url))
    assert launch_mock.await_args.kwargs["proxy"]["server"] == proxy_url
    launch_mock.assert_awaited_once()
    assert launch_mock.await_args.kwargs.get("service_workers") == "block"
    assert launch_mock.await_args.kwargs.get("args") == list(url_guard.CHROMIUM_SECURITY_ARGS)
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


@pytest.mark.parametrize(
    ("status", "message"),
    [
        (423, "Browser profile is busy; retry shortly."),
        (503, "Browser worker is temporarily unavailable."),
    ],
)
def test_browser_client_returns_worker_errors_without_receipts_or_retries(monkeypatch, status, message):
    monkeypatch.setenv("BROWSER_WORKER_URL", "https://worker.example.com")
    monkeypatch.setenv("WORKER_SHARED_SECRET", "worker-sec")
    monkeypatch.setattr(browser.id_token, "fetch_id_token", lambda _req, _aud: "test-token")
    monkeypatch.setattr(socket, "getaddrinfo", _mock_dns_factory({"example.com": ["93.184.216.34"]}))
    actions: list[str] = []
    receipts: list[tuple] = []

    def _post(url, *, json, **_kw):
        actions.append(json["action"])
        return httpx.Response(
            status,
            request=httpx.Request("POST", url),
            json={"detail": "private worker detail", "outcome": "done"},
        )

    monkeypatch.setattr(httpx, "post", _post)
    monkeypatch.setattr(browser.state, "write_receipt", lambda *args: receipts.append(args))
    tc = NS(state={"user_id": "u_alice"})
    expected = {"outcome": "error", "error": message}
    assert browser.read_page("https://example.com/page", tc) == expected  # type: ignore[arg-type]
    assert browser.fill_form("https://example.com/form", {"City": "Paris"}, "Fill form", tc) == expected  # type: ignore[arg-type]
    assert browser.cancel_in_portal("https://example.com/sub", "Cancel sub", tc) == expected  # type: ignore[arg-type]
    assert actions == ["read", "fill_form", "cancel"]
    assert receipts == []


def test_browser_client_raises_unmapped_worker_error_without_receipt_or_retry(monkeypatch):
    monkeypatch.setenv("BROWSER_WORKER_URL", "https://worker.example.com")
    monkeypatch.setenv("WORKER_SHARED_SECRET", "worker-sec")
    monkeypatch.setattr(browser.id_token, "fetch_id_token", lambda _req, _aud: "test-token")
    actions: list[str] = []
    receipts: list[tuple] = []

    def _post(url, *, json, **_kw):
        actions.append(json["action"])
        return httpx.Response(500, request=httpx.Request("POST", url), json={"outcome": "done"})

    monkeypatch.setattr(httpx, "post", _post)
    monkeypatch.setattr(browser.state, "write_receipt", lambda *args: receipts.append(args))
    tc = NS(state={"user_id": "u_alice"})
    with pytest.raises(httpx.HTTPStatusError) as exc:
        browser.cancel_in_portal("https://93.184.216.34/sub", "Cancel sub", tc)  # type: ignore[arg-type]
    assert exc.value.response.status_code == 500
    assert actions == ["cancel"]
    assert receipts == []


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
            return NS(ok=True)

        fake_page.goto = AsyncMock(side_effect=_goto_evil)
        with pytest.raises(ValueError):
            await comp.navigate("https://example.com/jump")
        fake_page.screenshot.assert_not_awaited()

        # initialize() validates user_id path containment, blocks service workers, and registers ctx.route("**/*", ...)
        route_mock = AsyncMock()
        new_page = NS(
            main_frame=object(),
            url="about:blank",
            title=AsyncMock(return_value="Order"),
            screenshot=AsyncMock(return_value=b"\x89PNG"),
            go_back=AsyncMock(return_value=None),
        )
        allowed = _make_route("https://example.com/cart", frame=new_page.main_frame)
        blocked = _make_route("http://127.0.0.1/internal", is_nav=False, frame=new_page.main_frame)

        async def _goto_checkout(_url, **_kw):
            handler = route_mock.await_args.args[1]
            await handler(allowed)
            await handler(blocked)
            new_page.url = "https://example.com/checkout"
            return NS(ok=True)

        new_page.goto = AsyncMock(side_effect=_goto_checkout)
        fake_ctx = NS(pages=[new_page], route=route_mock, route_web_socket=AsyncMock(), close=AsyncMock())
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
        assert launch_mock.await_args.kwargs.get("args") == list(url_guard.CHROMIUM_SECURITY_ARGS)
        route_mock.assert_awaited_once()
        assert route_mock.await_args.args[0] == "**/*"
        assert callable(route_mock.await_args.args[1])
        fake_ctx.route_web_socket.assert_awaited_once()
        assert launch_mock.await_args.kwargs["proxy"]["server"].startswith("http://127.0.0.1:")
        assert launch_mock.await_args.kwargs["proxy"]["bypass"] == "<-loopback>"

        st = await comp2.navigate("https://example.com/cart")
        _assert_proxy_routes(allowed, blocked)
        new_page.goto.assert_awaited_once_with("https://example.com/cart", wait_until="domcontentloaded", timeout=45000)
        assert st.url == "https://example.com/checkout"
        assert st.screenshot == b"\x89PNG"
        assert comp2.last_url == "https://example.com/checkout"
        assert comp2.checkout_flagged is True

        # Same-document fragments and SPA navigation must use the live URL, not a prior redirect.
        async def _goto_fragment(url, **_kw):
            new_page.url = url
            return None

        new_page.goto = AsyncMock(side_effect=_goto_fragment)
        st_frag = await comp2.navigate("https://example.com/checkout#review")
        assert st_frag.url == "https://example.com/checkout#review"
        assert comp2.last_url == st_frag.url
        assert comp2.checkout_flagged is True
        new_page.url = "https://example.com/search"
        st_spa = await comp2.current_state()
        assert st_spa.url == "https://example.com/search"
        assert comp2.last_url == "https://example.com/search"
        assert comp2.checkout_flagged is False
        new_page.title.return_value = "Review Order"
        assert (await comp2.go_back()).url == "https://example.com/search"
        assert comp2.checkout_flagged is True

        await comp2.close()
        fake_ctx.close.assert_awaited_once()
        fake_pw.stop.assert_awaited_once()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("action", "args", "response"),
    [
        ("navigate", ("https://example.com/start",), NS(ok=False, status=403)),
        ("navigate", ("https://example.com/start",), None),
        ("search", (), NS(ok=False, status=502)),
        ("go_back", (), NS(ok=False, status=404)),
        ("go_forward", (), NS(ok=False, status=500)),
    ],
)
def test_computer_rejected_destination_closes_browser_without_screenshot(monkeypatch, action, args, response):
    monkeypatch.setattr(
        socket, "getaddrinfo", _mock_dns_factory({"example.com": ["93.184.216.34"], "www.google.com": ["93.184.216.35"]})
    )
    navigation = AsyncMock(return_value=response)
    page = NS(
        url="https://example.com/error",
        goto=navigation,
        go_back=navigation,
        go_forward=navigation,
        title=AsyncMock(return_value="Error"),
        screenshot=AsyncMock(return_value=b"\x89PNG"),
    )
    ctx = NS(pages=[page], route=AsyncMock(), route_web_socket=AsyncMock(), close=AsyncMock())
    pw = NS(chromium=NS(launch_persistent_context=AsyncMock(return_value=ctx)), stop=AsyncMock())
    proxy = NS(start=AsyncMock(return_value="http://127.0.0.1:8999"), stop=AsyncMock())
    monkeypatch.setattr(computer, "async_playwright", lambda: NS(start=AsyncMock(return_value=pw)))
    monkeypatch.setattr(url_guard, "DnsPinnedProxy", lambda: proxy)

    async def exercise():
        comp = computer.PlaywrightComputer("u_nav")
        await comp.initialize()
        with pytest.raises(RuntimeError, match="Browser navigation failed"):
            await getattr(comp, action)(*args)
        with pytest.raises(RuntimeError, match="not initialized"):
            await comp.current_state()
        await comp.close()

    asyncio.run(exercise())
    navigation.assert_awaited_once()
    page.screenshot.assert_not_awaited()
    ctx.close.assert_awaited_once()
    pw.stop.assert_awaited_once()
    proxy.stop.assert_awaited_once()
