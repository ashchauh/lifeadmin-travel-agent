"""Acceptance tests for Wave 3 M5 (PR #16): profile locks, WebSocket blocking, DNS-pinned proxy, and mount config."""
import asyncio
import copy
import hashlib
import socket
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from app.harness import url_guard
from app.tools import computer
from worker import browser_worker, security


def _fake_dns_factory(resolver_fn):
    def _fake_getaddrinfo(host, port, *_a, **_kw):
        if isinstance(resolver_fn, dict):
            if host not in resolver_fn:
                raise socket.gaierror(f"Unmapped test host: {host}")
            addrs = resolver_fn[host]
        else:
            addrs = resolver_fn(host, port)
        return [
            (socket.AF_INET6 if ":" in addr else socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, port or 80))
            for addr in addrs
        ]

    return _fake_getaddrinfo


class _FakeSnap:
    def __init__(self, doc_id: str, data: dict | None):
        self.id = doc_id
        self.exists = data is not None
        self._data = copy.deepcopy(data) if data is not None else None

    def to_dict(self):
        return copy.deepcopy(self._data) if self._data is not None else None


class _FakeDocRef:
    def __init__(self, store: dict[str, dict], doc_id: str):
        self._store = store
        self.id = doc_id

    def get(self, transaction=None):
        del transaction
        return _FakeSnap(self.id, self._store.get(self.id))

    def set(self, data: dict, merge: bool = False):
        if merge and self.id in self._store:
            self._store[self.id].update(copy.deepcopy(data))
        else:
            self._store[self.id] = copy.deepcopy(data)

    def delete(self):
        del self._store[self.id]


class _FakeCollection:
    def __init__(self, store: dict[str, dict]):
        self._store = store

    def document(self, doc_id: str) -> _FakeDocRef:
        return _FakeDocRef(self._store, doc_id)


class _FakeTransaction:
    def __init__(self):
        self._read_only = False
        self._id = None
        self._max_attempts = 1
        self._ops: list[tuple[_FakeDocRef, dict | None, bool]] = []

    def _begin(self, retry_id=None):
        del retry_id
        self._id = b"tx-1"
        self._ops = []

    def _rollback(self):
        self._ops = []
        self._id = None

    def _commit(self):
        for ref, fields, merge in self._ops:
            if fields is None:
                ref.delete()
            else:
                ref.set(fields, merge=merge)
        self._ops = []
        self._id = None

    def _clean_up(self):
        self._id = None

    def set(self, ref: _FakeDocRef, fields: dict, merge: bool = False):
        self._ops.append((ref, copy.deepcopy(fields), merge))

    def delete(self, ref: _FakeDocRef):
        self._ops.append((ref, None, False))


class _FakeDb:
    def __init__(self):
        self.collections: dict[str, dict[str, dict]] = {"browser_profile_leases": {}}

    def collection(self, name: str) -> _FakeCollection:
        return _FakeCollection(self.collections.setdefault(name, {}))

    def transaction(self) -> _FakeTransaction:
        return _FakeTransaction()


async def _raw_proxy_request(proxy_url: str, raw_payload: bytes) -> bytes:
    host_port = proxy_url.removeprefix("http://")
    host, port_s = host_port.split(":", 1)
    reader, writer = await asyncio.open_connection(host, int(port_s))
    try:
        writer.write(raw_payload)
        await writer.drain()
        return await asyncio.wait_for(reader.read(), timeout=5)
    finally:
        writer.close()
        await writer.wait_closed()


@pytest.mark.parametrize("mod", [security, url_guard])
def test_dns_pinned_proxy_blocks_dns_rebinding_and_connects_to_pinned_ip(monkeypatch, mod):
    dns_calls = 0

    def resolve(host, _port):
        nonlocal dns_calls
        assert host == "rebind.example.org"
        dns_calls += 1
        return ["93.184.216.34"] if dns_calls == 1 else ["169.254.169.254"]

    monkeypatch.setattr(mod.socket, "getaddrinfo", _fake_dns_factory(resolve))
    connect_calls: list[tuple[str, int]] = []

    async def exercise():
        async def echo_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            req = await reader.read(4096)
            assert req.startswith(b"GET /ok HTTP/1.1\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            await writer.drain()
            writer.close()

        upstream = await asyncio.start_server(echo_handler, host="127.0.0.1", port=0)
        up_port = int(upstream.sockets[0].getsockname()[1])

        async def pinned_connect(ip: str, port: int):
            connect_calls.append((ip, port))
            return await asyncio.open_connection("127.0.0.1", up_port)

        proxy = mod.DnsPinnedProxy(connect_fn=pinned_connect)
        await proxy.start()
        try:
            # 1st HTTP request resolves once to 93.184.216.34 and connects directly to that IP literal.
            resp1 = await _raw_proxy_request(proxy.url, b"GET http://rebind.example.org/ok HTTP/1.1\r\nHost: rebind.example.org\r\n\r\n")
            assert resp1.startswith(b"HTTP/1.1 200 OK") and resp1.endswith(b"\r\n\r\nok")
            assert dns_calls == 1
            assert connect_calls == [("93.184.216.34", 80)]

            # 2nd request (CONNECT) hits rebinding -> 169.254.169.254 -> 403 Forbidden, zero connect_fn call!
            resp2 = await _raw_proxy_request(proxy.url, b"CONNECT rebind.example.org:443 HTTP/1.1\r\nHost: rebind.example.org:443\r\n\r\n")
            assert resp2.startswith(b"HTTP/1.1 403 Forbidden")
            assert dns_calls == 2
            assert connect_calls == [("93.184.216.34", 80)]
        finally:
            await proxy.stop()
            upstream.close()
            await upstream.wait_closed()

    asyncio.run(exercise())


def test_dns_pinned_proxy_preserves_redirects_cookies_and_blocks_upgrade_smuggling(monkeypatch):
    dns_map = {"origin-a.example": ["93.184.216.34"], "origin-b.example": ["93.184.216.35"]}
    monkeypatch.setattr(security.socket, "getaddrinfo", _fake_dns_factory(lambda h, _p: dns_map[h]))
    seen_server_a_cookies: list[str] = []

    async def exercise():
        async def handle_a(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            raw = await reader.read(4096)
            for line in raw.decode("latin-1").splitlines():
                if line.lower().startswith("cookie:"):
                    seen_server_a_cookies.append(line.split(":", 1)[1].strip())
            writer.write(
                b"HTTP/1.1 302 Found\r\nLocation: http://origin-b.example/dest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            await writer.drain()
            writer.close()

        async def handle_b(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            await reader.read(4096)
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin")
            await writer.drain()
            writer.close()

        srv_a = await asyncio.start_server(handle_a, host="127.0.0.1", port=0)
        srv_b = await asyncio.start_server(handle_b, host="127.0.0.1", port=0)
        port_a = int(srv_a.sockets[0].getsockname()[1])
        port_b = int(srv_b.sockets[0].getsockname()[1])

        async def route_connect(ip: str, _port: int):
            target = port_a if ip == "93.184.216.34" else port_b
            return await asyncio.open_connection("127.0.0.1", target)

        async with security.DnsPinnedProxy(connect_fn=route_connect) as proxy:
            # 1. Proxy forwards Cookie and returns raw 302 without swallowing cross-origin redirect.
            async with httpx.AsyncClient(proxy=proxy.url, follow_redirects=False) as hc:
                r1 = await hc.get("http://origin-a.example/start", headers={"Cookie": "sid=keep_me"})
                assert r1.status_code == 302
                assert r1.headers["location"] == "http://origin-b.example/dest"
                r2 = await hc.get(r1.headers["location"])
                assert r2.status_code == 200 and r2.text == "origin"
            assert seen_server_a_cookies == ["sid=keep_me"]

            # 2. Protocol upgrade tunneling & ambiguous framing rejected cleanly.
            r_ws = await _raw_proxy_request(
                proxy.url,
                b"GET http://origin-a.example/ws HTTP/1.1\r\nHost: origin-a.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            assert r_ws.startswith(b"HTTP/1.1 403 Forbidden")

            r_smuggle = await _raw_proxy_request(
                proxy.url,
                b"POST http://origin-a.example/post HTTP/1.1\r\nHost: origin-a.example\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
            )
            assert r_smuggle.startswith(b"HTTP/1.1 400 Bad Request")

        srv_a.close()
        srv_b.close()
        await asyncio.gather(srv_a.wait_closed(), srv_b.wait_closed())

    asyncio.run(exercise())


def test_websocket_guard_and_computer_registration(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_dns_factory({
            "example.com": ["93.184.216.34"],
            "other.com": ["93.184.216.35"],
            "rebind.local": ["127.0.0.1"],
        }),
    )

    async def exercise():
        # Default guard closes ALL WebSockets fail-closed.
        for mod in (security, url_guard):
            guard_all = mod.make_websocket_guard()
            for target_ws in ("ws://127.0.0.1:8080/ws", "ws://169.254.169.254/", "wss://example.com/chat"):
                ws = NS(url=target_ws, close=AsyncMock(), connect_to_server=lambda: (_ for _ in ()).throw(AssertionError("must not connect")))
                await guard_all(ws)
                ws.close.assert_awaited_once()
                assert ws.close.await_args.kwargs.get("code") == 1008

        # Allowlisted public wss host connects, while unapproved/private targets close.
        guard_allow = url_guard.make_websocket_guard(allowed_hosts=frozenset({"example.com"}))
        connected: list[str] = []
        ws_ok = NS(url="wss://example.com/live", close=AsyncMock(), connect_to_server=lambda: connected.append("wss://example.com/live"))
        await guard_allow(ws_ok)
        assert connected == ["wss://example.com/live"]
        ws_ok.close.assert_not_awaited()

        for bad_ws in ("wss://other.com/live", "ws://169.254.169.254/live", "ws://rebind.local/live"):
            ws_bad = NS(url=bad_ws, close=AsyncMock(), connect_to_server=lambda: (_ for _ in ()).throw(AssertionError("must not connect")))
            await guard_allow(ws_bad)
            ws_bad.close.assert_awaited_once()

        # PlaywrightComputer.initialize installs both route_web_socket and route.
        ws_route_mock = AsyncMock()
        route_mock = AsyncMock()
        new_page = NS(main_frame=object(), url="about:blank")
        fake_ctx = NS(pages=[new_page], route=route_mock, route_web_socket=ws_route_mock, close=AsyncMock())
        launch_mock = AsyncMock(return_value=fake_ctx)
        fake_pw = NS(chromium=NS(launch_persistent_context=launch_mock), stop=AsyncMock())
        monkeypatch.setattr(computer, "async_playwright", lambda: NS(start=AsyncMock(return_value=fake_pw)))

        comp = computer.PlaywrightComputer("u_ws")
        await comp.initialize()
        ws_route_mock.assert_awaited_once()
        assert ws_route_mock.await_args.args[0] == "**/*"
        route_mock.assert_awaited_once()
        await comp.close()
        fake_ctx.close.assert_awaited_once()
        fake_pw.stop.assert_awaited_once()

    asyncio.run(exercise())


@pytest.fixture
def worker_env(monkeypatch, tmp_path):
    monkeypatch.setenv("WORKER_SHARED_SECRET", "worker-sec")
    monkeypatch.setenv("PROFILE_LOCK_MODE", "local")
    monkeypatch.setenv("PROFILE_LOCK_WAIT_SECONDS", "30")
    monkeypatch.setattr(browser_worker, "PROFILES", str(tmp_path))
    monkeypatch.setattr(security.socket, "getaddrinfo", _fake_dns_factory({"example.com": ["93.184.216.34"]}))


@pytest.fixture
def worker_client(worker_env):
    with TestClient(browser_worker.app, headers={"X-Worker-Secret": "worker-sec"}) as client:
        yield client


@pytest.fixture
def fake_browser(monkeypatch):
    page = NS(url="https://example.com", goto=AsyncMock(return_value=NS(ok=True)))
    ctx = NS(route=AsyncMock(), route_web_socket=AsyncMock(), close=AsyncMock())
    driver = NS(stop=AsyncMock())
    monkeypatch.setattr(browser_worker, "_page", AsyncMock(return_value=(driver, ctx, page)))
    return NS(page=page, ctx=ctx, driver=driver)


def test_worker_profile_lock_serializes_concurrent_runs(worker_env):
    active_same = 0
    max_same = 0
    entered_first = asyncio.Event()
    release_first = asyncio.Event()

    async def exercise_local():
        attempted_second = asyncio.Event()

        async def _worker(tag: str):
            nonlocal active_same, max_same
            if tag == "second":
                attempted_second.set()
            async with browser_worker._profile_lock("u_same"):
                active_same += 1
                max_same = max(max_same, active_same)
                if tag == "first":
                    entered_first.set()
                    await release_first.wait()
                active_same -= 1

        # A child failure interrupts the parent instead of stranding the event waiter.
        async with asyncio.timeout(5), asyncio.TaskGroup() as group:
            group.create_task(_worker("first"))
            await entered_first.wait()
            second = group.create_task(_worker("second"))
            await attempted_second.wait()
            assert not second.done() and max_same == 1
            release_first.set()
        assert max_same == 1 and active_same == 0

    asyncio.run(exercise_local())


@pytest.fixture
def firestore_leases(worker_env, monkeypatch):
    fake_db = _FakeDb()
    monkeypatch.setattr(browser_worker, "_firestore_db", lambda: fake_db)
    monkeypatch.setenv("PROFILE_LOCK_MODE", "firestore")
    monkeypatch.setenv("PROFILE_LOCK_WAIT_SECONDS", "0")
    return fake_db.collections["browser_profile_leases"]


def test_worker_firestore_lease_uses_hashed_key_and_native_ttl(firestore_leases):
    assert browser_worker._try_acquire_firestore_lease("u_dist", "worker-a", lease_seconds=120) is True

    key = browser_worker._lease_doc_id("u_dist")
    assert key == hashlib.sha256(b"u_dist").hexdigest()
    assert set(firestore_leases) == {key}
    lease = firestore_leases[key]
    assert "user_id" not in lease
    assert lease["lease_owner"] == "worker-a"
    assert isinstance(lease["expires_at"], datetime)
    assert lease["expires_at"].utcoffset() is not None
    assert datetime.fromisoformat(lease["lease_until"]) == lease["expires_at"]


def test_worker_firestore_lease_only_owner_can_delete(firestore_leases):
    key = browser_worker._lease_doc_id("u_dist")
    assert browser_worker._try_acquire_firestore_lease("u_dist", "worker-a", lease_seconds=120) is True
    assert browser_worker._try_acquire_firestore_lease("u_dist", "worker-b", lease_seconds=120) is False

    assert browser_worker._release_firestore_lease("u_dist", "worker-b") is False
    assert firestore_leases[key]["lease_owner"] == "worker-a"
    assert browser_worker._release_firestore_lease("u_dist", "worker-a") is True
    assert key not in firestore_leases


def test_worker_firestore_quarantine_replaces_lease_and_survives_late_release(firestore_leases):
    key = hashlib.sha256(b"u_dist").hexdigest()
    assert browser_worker._try_acquire_firestore_lease("u_dist", "worker-a", lease_seconds=120) is True

    assert browser_worker._quarantine_firestore_lease("u_dist", "worker-a") is True
    qdoc = firestore_leases[key]
    assert qdoc["quarantined"] is True
    assert isinstance(qdoc["quarantined_at"], str) and datetime.fromisoformat(qdoc["quarantined_at"]).tzinfo is not None
    assert qdoc["quarantined_by"] == "worker-a"
    assert "revision" in qdoc
    assert "expires_at" not in qdoc and "lease_owner" not in qdoc and "lease_until" not in qdoc
    assert browser_worker._release_firestore_lease("u_dist", "worker-a") is False
    assert firestore_leases[key] == qdoc


def test_worker_returns_busy_for_active_lease(firestore_leases, worker_client, fake_browser):
    assert browser_worker._try_acquire_firestore_lease("u_dist", "worker-a", lease_seconds=120) is True

    response = worker_client.post(
        "/run", json={"user_id": "u_dist", "action": "read", "url": fake_browser.page.url}
    )

    assert response.status_code == 423
    fake_browser.page.goto.assert_not_awaited()
    assert firestore_leases[browser_worker._lease_doc_id("u_dist")]["lease_owner"] == "worker-a"


def test_worker_reclaims_expired_lease_and_releases_after_navigation_error(firestore_leases, worker_client, fake_browser):
    key = browser_worker._lease_doc_id("u_dist")
    expired = datetime(2020, 1, 1, tzinfo=UTC)
    firestore_leases[key] = {"lease_owner": "worker-a", "lease_until": expired.isoformat(), "expires_at": expired}
    fake_browser.page.goto.side_effect = RuntimeError("goto exploded")

    response = worker_client.post(
        "/run", json={"user_id": "u_dist", "action": "read", "url": fake_browser.page.url}
    )

    assert response.status_code == 200
    assert response.json()["outcome"] == "error"
    fake_browser.page.goto.assert_awaited_once()
    assert key not in firestore_leases
    fake_browser.ctx.close.assert_awaited_once()
    fake_browser.driver.stop.assert_awaited_once()


@pytest.fixture
def playwright_driver(worker_env, monkeypatch):
    driver = NS(chromium=NS(launch_persistent_context=AsyncMock()), stop=AsyncMock())
    monkeypatch.setattr(browser_worker, "async_playwright", lambda: NS(start=AsyncMock(return_value=driver)))
    return driver


def test_worker_page_closes_context_and_driver_when_tab_creation_fails(playwright_driver):
    ctx = NS(new_page=AsyncMock(side_effect=RuntimeError("tab crash")), close=AsyncMock())
    playwright_driver.chromium.launch_persistent_context.return_value = ctx

    with pytest.raises(RuntimeError, match="tab crash"):
        asyncio.run(browser_worker._page("u_err", proxy_url="http://127.0.0.1:9999"))

    ctx.close.assert_awaited_once()
    playwright_driver.stop.assert_awaited_once()


def test_worker_page_stops_driver_when_launch_fails(playwright_driver):
    playwright_driver.chromium.launch_persistent_context.side_effect = RuntimeError("launch fail")

    with pytest.raises(RuntimeError, match="launch fail"):
        asyncio.run(browser_worker._page("u_err2", proxy_url="http://127.0.0.1:9999"))

    playwright_driver.stop.assert_awaited_once()


def test_worker_reads_document_root_for_bodyless_xml(worker_client, fake_browser):
    page = fake_browser.page
    page.url = "https://example.com/doc.xml"
    page.locator = lambda _sel: NS(count=AsyncMock(return_value=0))
    page.inner_text = AsyncMock(side_effect=AssertionError("should not call inner_text on bodyless doc"))
    page.evaluate = AsyncMock(return_value="<notice><amount>$45.00</amount></notice>")

    response = worker_client.post(
        "/run",
        json={"user_id": "u_xml", "action": "read", "url": page.url, "question": "what is the amount?"},
    )

    assert response.status_code == 200
    assert "$45.00" in response.json()["text"]
    page.inner_text.assert_not_awaited()
    page.evaluate.assert_awaited_once()


@pytest.fixture
def bill_page(fake_browser):
    page = fake_browser.page
    page.url = "https://example.com/bill"
    page.locator = lambda _sel: NS(count=AsyncMock(return_value=1))
    filler = "\n".join(f"Noise paragraph line {i} padding text." for i in range(400))
    assert len(filler) > 10000
    page.inner_text = AsyncMock(return_value=f"{filler}\nTotal balance due: $188.50 via PayNow link.\n")
    return page


def test_worker_question_brings_deep_answer_to_front(worker_client, bill_page):
    response = worker_client.post(
        "/run",
        json={"user_id": "u_q", "action": "read", "url": bill_page.url, "question": "what is the balance due?"},
    )

    assert response.status_code == 200
    assert "$188.50" in response.json()["text"][:500]


def test_worker_hands_back_challenge_before_focusing_answer(worker_client, bill_page):
    bill_page.inner_text.return_value += "Verify you are human"

    response = worker_client.post(
        "/run",
        json={"user_id": "u_q", "action": "read", "url": bill_page.url, "question": "balance due"},
    )

    assert response.status_code == 200
    assert response.json()["outcome"] == "needs_human"
    assert "text" not in response.json()


def test_worker_deployment_config():
    repo_root = Path(__file__).resolve().parent.parent
    deploy_sh = (repo_root / "deploy_production.sh").read_text(encoding="utf-8")
    worker_reqs = (repo_root / "worker" / "requirements.txt").read_text(encoding="utf-8")
    worker_df = (repo_root / "worker" / "Dockerfile").read_text(encoding="utf-8")
    assert "mount-options=uid=10001;gid=10001" in deploy_sh
    assert "PROFILE_LOCK_MODE=firestore" in deploy_sh
    assert (
        "gcloud firestore fields ttls update expires_at "
        "--collection-group=browser_profile_leases --enable-ttl"
    ) in " ".join(deploy_sh.replace("\\\n", " ").split())
    assert "google-cloud-firestore==2.34.3" in worker_reqs
    assert "COPY --chown=app:app worker/security.py ./worker/security.py" in (repo_root / "Dockerfile").read_text(encoding="utf-8")
    assert "PROFILE_STAGE_DIR=/tmp/profile-work" in worker_df
    assert "chown 10001:10001 /mnt/profiles /tmp/profile-work" in worker_df
    assert security.DnsPinnedProxy is url_guard.DnsPinnedProxy
    assert "--disable-quic" in security.CHROMIUM_SECURITY_ARGS
