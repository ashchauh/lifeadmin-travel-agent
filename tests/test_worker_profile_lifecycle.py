import asyncio
import gc
import socket
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock

import httpx
import pytest

from app import admin
from app.harness import state
from worker import browser_worker as worker
from worker import security

_PROXY = "http://127.0.0.1:9876"
_URL = "https://93.184.216.34/"


@pytest.fixture
def browser(monkeypatch, tmp_path):
    monkeypatch.setenv("WORKER_SHARED_SECRET", "test-worker")
    monkeypatch.setenv("PROFILE_LOCK_MODE", "local")
    monkeypatch.setenv("PROFILE_LOCK_WAIT_SECONDS", "0.02")
    monkeypatch.setattr(worker, "PROFILES", str(tmp_path))
    monkeypatch.setattr(worker, "_ensure_proxy", AsyncMock(return_value=NS(url=_PROXY)))
    pw = NS(chromium=NS(launch_persistent_context=AsyncMock()), stop=AsyncMock())
    monkeypatch.setattr(worker, "async_playwright", lambda: NS(start=AsyncMock(return_value=pw)))
    return pw


def _context():
    page = NS(url=_URL, goto=AsyncMock(return_value=NS(ok=True, status=200)), inner_text=AsyncMock(return_value="Ready"))
    return NS(new_page=AsyncMock(return_value=page), route=AsyncMock(), route_web_socket=AsyncMock(), close=AsyncMock())


def test_run_holds_profile_through_close_without_blocking_other_users(browser, tmp_path):
    async def exercise():
        closing = asyncio.Event()
        release = asyncio.Event()

        async def hold_close():
            closing.set()
            await release.wait()

        first = _context()
        first.close.side_effect = hold_close
        launch = browser.chromium.launch_persistent_context
        launch.side_effect = [first, _context(), _context()]
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=worker.app),
            base_url="http://worker.test",
            headers={"X-Worker-Secret": "test-worker"},
        ) as client:
            async def read(user_id):
                return await client.post("/run", json={"user_id": user_id, "action": "read", "url": _URL})

            async with asyncio.timeout(3), asyncio.TaskGroup() as tasks:
                initial = tasks.create_task(read("alice"))
                await closing.wait()
                assert (await read("alice")).status_code == 423
                assert (await read("bob")).json()["outcome"] == "done"
                assert [call.args[0] for call in launch.await_args_list] == [
                    str(tmp_path / "alice"), str(tmp_path / "bob")
                ]
                assert launch.await_args.kwargs["proxy"] == {"server": _PROXY, "bypass": "<-loopback>"}
                assert launch.await_args.kwargs["args"] == list(security.CHROMIUM_SECURITY_ARGS)
                release.set()
                assert (await initial).json()["outcome"] == "done"
                assert (await read("alice")).json()["outcome"] == "done"
            assert browser.stop.await_count == 3

    asyncio.run(exercise())


@pytest.mark.parametrize("wait", ["-1", "nan", "inf", "bad"])
def test_invalid_lock_wait_fails_before_launch(browser, monkeypatch, wait):
    monkeypatch.setenv("PROFILE_LOCK_WAIT_SECONDS", wait)
    with pytest.raises(worker.HTTPException) as exc:
        asyncio.run(worker.run({"user_id": "alex", "action": "read", "url": _URL}, "test-worker"))
    assert exc.value.status_code == 500
    browser.chromium.launch_persistent_context.assert_not_awaited()


@pytest.mark.parametrize("cloud_run", [True, False])
def test_default_lock_mode_uses_firestore_only_on_cloud_run(monkeypatch, cloud_run):
    monkeypatch.delenv("PROFILE_LOCK_MODE", raising=False)
    monkeypatch.delenv("K_SERVICE", raising=False)
    if cloud_run:
        monkeypatch.setenv("K_SERVICE", "browser-worker")
    monkeypatch.setenv("PROFILE_LOCK_WAIT_SECONDS", "0")
    claim = Mock(return_value=True)
    release = Mock(return_value=True)
    monkeypatch.setattr(worker, "_try_acquire_firestore_lease", claim)
    monkeypatch.setattr(worker, "_release_firestore_lease", release)

    async def exercise():
        async with asyncio.timeout(3), worker._profile_lock("default"):
            assert worker._get_user_lock("default").locked()

    asyncio.run(exercise())
    if cloud_run:
        claim.assert_called_once()
        release.assert_called_once_with(*claim.call_args.args)
    else:
        claim.assert_not_called()
        release.assert_not_called()


def test_zero_wait_attempts_remote_lease_once_and_discards_unused_locks(monkeypatch):
    monkeypatch.setenv("PROFILE_LOCK_MODE", "firestore")
    monkeypatch.setenv("PROFILE_LOCK_WAIT_SECONDS", "0")
    claim = Mock(side_effect=[True, False])
    release = Mock(return_value=True)
    monkeypatch.setattr(worker, "_try_acquire_firestore_lease", claim)
    monkeypatch.setattr(worker, "_release_firestore_lease", release)

    async def assert_busy(user_id):
        with pytest.raises(worker.HTTPException) as exc:
            async with worker._profile_lock(user_id):
                pytest.fail("must not enter a held profile")
        assert exc.value.status_code == 423

    async def exercise():
        async with asyncio.timeout(3):
            async with worker._profile_lock("first"):
                await assert_busy("first")
            await assert_busy("second")
            # Collect cycles in the timeout tracebacks before checking weak refs.
            gc.collect()
            assert "first" not in worker._USER_LOCKS[asyncio.get_running_loop()]

    asyncio.run(exercise())
    assert [call.args[0] for call in claim.call_args_list] == ["first", "second"]
    release.assert_called_once_with(*claim.call_args_list[0].args)


@pytest.mark.parametrize("cancel", [True, False], ids=["cancelled", "timed-out"])
def test_abandoned_claim_releases_its_own_lease_after_commit(browser, monkeypatch, cancel):
    monkeypatch.setenv("PROFILE_LOCK_MODE", "firestore")
    monkeypatch.setenv("PROFILE_LOCK_WAIT_SECONDS", "1" if cancel else "0.1")

    async def exercise():
        loop = asyncio.get_running_loop()
        started = asyncio.Event()
        allow_commit = threading.Event()
        released = asyncio.Event()

        def gated_claim(*_args):
            loop.call_soon_threadsafe(started.set)
            return allow_commit.wait(timeout=2)

        claim = Mock(side_effect=gated_claim)
        release = Mock(side_effect=lambda *_args: loop.call_soon_threadsafe(released.set))
        monkeypatch.setattr(worker, "_try_acquire_firestore_lease", claim)
        monkeypatch.setattr(worker, "_release_firestore_lease", release)

        async def request():
            try:
                return await worker.run({"user_id": "tess", "action": "read", "url": _URL}, "test-worker")
            except worker.HTTPException as exc:
                return exc.status_code

        async with asyncio.timeout(3), asyncio.TaskGroup() as tasks:
            pending = tasks.create_task(request())
            try:
                await started.wait()
                if cancel:
                    pending.cancel()
                    with pytest.raises(asyncio.CancelledError):
                        await pending
                else:
                    assert await pending == 423
                release.assert_not_called()
            finally:
                allow_commit.set()
            await released.wait()
        claim.assert_called_once()
        release.assert_called_once_with(*claim.call_args.args)

    asyncio.run(exercise())
    browser.chromium.launch_persistent_context.assert_not_awaited()


def test_cancellation_after_commit_before_delivery_releases_once_without_launch(browser, monkeypatch):
    monkeypatch.setenv("PROFILE_LOCK_MODE", "firestore")
    monkeypatch.setenv("PROFILE_LOCK_WAIT_SECONDS", "0")
    claim = Mock(return_value=True)
    release = Mock(return_value=True)
    monkeypatch.setattr(worker, "_try_acquire_firestore_lease", claim)
    monkeypatch.setattr(worker, "_release_firestore_lease", release)
    to_thread = asyncio.to_thread

    async def cancel_delivery(fn, *args):
        # The thread has set its acquired flag, but the waiter has no result yet.
        result = await to_thread(fn, *args)
        if claim.called and not release.called:
            raise asyncio.CancelledError
        return result

    monkeypatch.setattr(asyncio, "to_thread", cancel_delivery)

    async def exercise():
        async with asyncio.timeout(3):
            await worker.run({"user_id": "anne", "action": "read", "url": _URL}, "test-worker")

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(exercise())
    claim.assert_called_once()
    release.assert_called_once_with(*claim.call_args.args)
    browser.chromium.launch_persistent_context.assert_not_awaited()


@pytest.mark.parametrize("lease", [
    {"lease_owner": "another"},
    {"lease_owner": "another", "lease_until": "bad"},
    {"lease_owner": "another", "lease_until": "2000-01-01T00:00:00"},
    {"lease_owner": None, "lease_until": "2000-01-01T00:00:00+00:00"},
    {"lease_owner": "", "lease_until": None},
    {"lease_owner": "another", "lease_until": "1999-12-01T00:00:00+00:00"},
])
def test_malformed_lease_is_never_reclaimed(browser, monkeypatch, lease):
    monkeypatch.setenv("PROFILE_LOCK_MODE", "firestore")
    monkeypatch.setenv("PROFILE_LOCK_WAIT_SECONDS", "0")
    db = Mock()
    snap = db.collection.return_value.document.return_value.get.return_value
    snap.exists = True
    snap.to_dict.return_value = {"expires_at": datetime(2000, 1, 1, tzinfo=UTC), **lease}
    monkeypatch.setattr(worker, "_firestore_db", lambda: db)
    monkeypatch.setattr(worker.firestore, "transactional", lambda fn: fn)

    with pytest.raises(worker.HTTPException) as exc:
        asyncio.run(worker.run({"user_id": "pat", "action": "read", "url": _URL}, "test-worker"))
    assert exc.value.status_code == 503
    db.transaction.return_value.set.assert_not_called()
    browser.chromium.launch_persistent_context.assert_not_awaited()


@pytest.mark.parametrize("text, status, outcome", [
    (RuntimeError(f"broken tab: {_URL}"), 200, "error"),
    ("", 200, "error"),
    ("CAPTCHA", 200, "needs_human"),
    ("Verify you are human", 403, "needs_human"),
    ("Bad Gateway", 502, "error"),
    ("No response", None, "error"),
])
def test_uninspected_blocked_or_failed_page_never_fills_fields(browser, text, status, outcome):
    ctx = _context()
    page = ctx.new_page.return_value
    page.goto.return_value = None if status is None else NS(status=status, ok=status == 200)
    page.inner_text.side_effect = [text]
    page.get_by_label = Mock()
    browser.chromium.launch_persistent_context.return_value = ctx
    req = {"user_id": "kim", "action": "fill_form", "url": _URL, "fields": {"City": "London"}}
    result = asyncio.run(worker.run(req, "test-worker"))
    assert result["outcome"] == outcome
    assert "broken tab" not in result.get("error", "")
    assert _URL not in result.get("error", "")
    page.get_by_label.assert_not_called()
    ctx.close.assert_awaited_once()
    browser.stop.assert_awaited_once()


@pytest.mark.parametrize("final_url, status", [("", 200), (_URL, 502)])
def test_read_requires_successful_navigation_with_a_final_url(browser, final_url, status):
    ctx = _context()
    page = ctx.new_page.return_value
    page.url = final_url
    page.goto.return_value = NS(status=status, ok=status == 200)
    browser.chromium.launch_persistent_context.return_value = ctx
    result = asyncio.run(worker.run({"user_id": "ria", "action": "read", "url": _URL}, "test-worker"))
    assert result["outcome"] == "error"
    assert "text" not in result
    assert "url" not in result


@pytest.fixture
def failed_shutdown(browser, monkeypatch):
    monkeypatch.setenv("PROFILE_LOCK_MODE", "firestore")
    monkeypatch.setenv("PROFILE_LOCK_WAIT_SECONDS", "0")
    monkeypatch.setattr(worker, "_QUARANTINED_PROFILES", set())
    ctx = _context()
    ctx.close.side_effect = RuntimeError("close failed")
    browser.stop.side_effect = RuntimeError("stop failed")
    browser.chromium.launch_persistent_context.return_value = ctx
    return ctx


@pytest.mark.parametrize("fail_new_page", [True, False], ids=["startup", "after-action"])
def test_unconfirmed_shutdown_keeps_lease_and_quarantines_profile(browser, monkeypatch, failed_shutdown, fail_new_page):
    quarantined = False

    def fake_claim(_user_id, _owner_token):
        if quarantined:
            raise worker._ProfileQuarantined
        return True

    def fake_quarantine(_user_id, _owner_token):
        nonlocal quarantined
        quarantined = True
        return True

    claim = Mock(side_effect=fake_claim)
    release = Mock(return_value=True)
    quarantine = Mock(side_effect=fake_quarantine)
    monkeypatch.setattr(worker, "_try_acquire_firestore_lease", claim)
    monkeypatch.setattr(worker, "_release_firestore_lease", release)
    monkeypatch.setattr(worker, "_quarantine_firestore_lease", quarantine)
    ctx = failed_shutdown
    if fail_new_page:
        ctx.new_page.side_effect = RuntimeError("new page failed")
    req = {"user_id": "max", "action": "read", "url": _URL}

    assert asyncio.run(worker.run(req, "test-worker"))["outcome"] == "error"
    with pytest.raises(worker.HTTPException) as exc:
        asyncio.run(worker.run(req, "test-worker"))
    assert exc.value.status_code == 503
    assert claim.call_count == 2
    quarantine.assert_called_once_with(*claim.call_args_list[0].args)
    release.assert_not_called()
    browser.chromium.launch_persistent_context.assert_awaited_once()
    ctx.close.assert_awaited_once()
    browser.stop.assert_awaited_once()


@pytest.fixture
def lease_transaction(monkeypatch):
    db = Mock()
    tx = db.transaction.return_value
    snap = db.collection.return_value.document.return_value.get.return_value
    snap.exists = False

    def replace(_ref, data):
        snap.exists = True
        snap.to_dict.return_value = data.copy()

    tx.set.side_effect = replace
    monkeypatch.setattr(worker, "_firestore_db", lambda: db)
    monkeypatch.setattr(worker.firestore, "transactional", lambda fn: fn)
    return tx


def test_shared_quarantine_survives_original_expiry_and_late_release(
    browser, failed_shutdown, lease_transaction, monkeypatch
):
    req = {"user_id": "casey", "action": "read", "url": _URL}
    assert asyncio.run(worker.run(req, "test-worker"))["outcome"] == "error"
    original, quarantine = lease_transaction.set.call_args_list
    assert original.args[0] is quarantine.args[0]
    qdoc = quarantine.args[1]
    assert qdoc["quarantined"] is True
    assert isinstance(qdoc["quarantined_at"], str) and datetime.fromisoformat(qdoc["quarantined_at"]).tzinfo is not None
    assert qdoc["quarantined_by"] == original.args[1]["lease_owner"]
    assert "revision" in qdoc
    assert "expires_at" not in qdoc
    assert worker._lease_doc_id("casey") not in worker._QUARANTINED_PROFILES

    # A different instance has no local quarantine and observes a later clock.
    monkeypatch.setattr(worker, "_QUARANTINED_PROFILES", set())
    clock = Mock(wraps=datetime)
    clock.now.return_value = original.args[1]["expires_at"] + timedelta(hours=1)
    monkeypatch.setattr(worker, "datetime", clock)
    assert not worker._release_firestore_lease("casey", original.args[1]["lease_owner"])
    with pytest.raises(worker.HTTPException) as exc:
        asyncio.run(worker.run(req, "test-worker"))
    assert exc.value.status_code == 503
    assert "manual reset" in exc.value.detail
    assert lease_transaction.set.call_count == 2
    lease_transaction.delete.assert_not_called()
    browser.chromium.launch_persistent_context.assert_awaited_once()


def test_stale_owner_cannot_quarantine_current_lease(lease_transaction):
    assert worker._try_acquire_firestore_lease("drew", "current")
    assert not worker._quarantine_firestore_lease("drew", "previous")
    lease_transaction.set.assert_called_once()
    lease_transaction.delete.assert_not_called()


@pytest.mark.parametrize("failure", [False, RuntimeError("unreachable"), TimeoutError()])
def test_unconfirmed_shared_quarantine_reports_uncertainty_and_keeps_local_block(
    browser, failed_shutdown, lease_transaction, monkeypatch, failure, caplog
):
    monkeypatch.setattr(worker, "_quarantine_firestore_lease", Mock(side_effect=[failure]))
    req = {"user_id": "jamie", "action": "read", "url": _URL}
    with pytest.raises(worker.HTTPException) as exc:
        asyncio.run(worker.run(req, "test-worker"))
    assert exc.value.status_code == 503
    assert "quarantine unconfirmed" in exc.value.detail
    assert "Shared quarantine unconfirmed" in caplog.text
    with pytest.raises(worker.HTTPException) as blocked:
        asyncio.run(worker.run(req, "test-worker"))
    assert blocked.value.status_code == 503
    assert "manual reset" in blocked.value.detail
    lease_transaction.delete.assert_not_called()
    browser.chromium.launch_persistent_context.assert_awaited_once()


def test_question_focus_includes_deep_single_line_match_in_client_preview(browser):
    ctx = _context()
    browser.chromium.launch_persistent_context.return_value = ctx
    lines = [f"Terminal {i} " + "x" * 300 for i in range(24)]
    lines.extend(["y" * 30000 + " Terminal C-24", "Terminal C-25"])
    ctx.new_page.return_value.inner_text.return_value = "\n".join(lines)
    req = {"user_id": "sam", "action": "read", "url": _URL, "question": "Which terminal? " + "words " * 5000}
    result = asyncio.run(worker.run(req, "test-worker"))
    assert result["outcome"] == "done"
    preview = result["text"][:8000]
    assert "Terminal C-24" in preview
    assert "Terminal C-25" not in preview


def test_browser_deadline_includes_page_creation_and_still_stops_driver(browser, monkeypatch):
    monkeypatch.setattr(worker, "_WORK_SECONDS", 0.1)
    monkeypatch.setattr(worker, "_CLEANUP_SECONDS", 0.05)
    ctx = _context()
    ctx.new_page.side_effect = asyncio.Event().wait
    ctx.close.side_effect = asyncio.Event().wait
    browser.chromium.launch_persistent_context.return_value = ctx

    async def exercise():
        async with asyncio.timeout(3):
            result = await worker.run({"user_id": "lee", "action": "read", "url": _URL}, "test-worker")
            assert result["outcome"] == "error"
            assert not worker._get_user_lock("lee").locked()

    asyncio.run(exercise())
    ctx.close.assert_awaited_once()
    browser.stop.assert_awaited_once()


def test_confirmed_firestore_quarantine_allows_immediate_recovery_on_same_worker(
    browser, monkeypatch
):
    monkeypatch.setenv("PROFILE_LOCK_MODE", "firestore")
    monkeypatch.setenv("PROFILE_LOCK_WAIT_SECONDS", "0")
    monkeypatch.setattr(worker, "_QUARANTINED_PROFILES", set())

    leases: dict[str, dict] = {}

    class _Snap:
        def __init__(self, doc_id: str):
            self.id = doc_id
            self.exists = doc_id in leases
            self._data = dict(leases[doc_id]) if self.exists else None

        def to_dict(self):
            return dict(self._data) if self._data is not None else None

    class _Ref:
        def __init__(self, doc_id: str):
            self.id = doc_id

        def get(self, transaction=None):
            del transaction
            return _Snap(self.id)

        def delete(self):
            leases.pop(self.id, None)

    class _Tx:
        def set(self, ref, data):
            leases[ref.id] = dict(data)

        def delete(self, ref):
            leases.pop(ref.id, None)

    class _Db:
        def collection(self, name):
            assert name == "browser_profile_leases"
            return NS(document=lambda doc_id: _Ref(doc_id))

        def transaction(self):
            return _Tx()

    fake_db = _Db()
    monkeypatch.setattr(worker, "_firestore_db", lambda: fake_db)
    monkeypatch.setattr(worker.firestore, "transactional", lambda fn: fn)
    monkeypatch.setattr(state, "db", lambda: fake_db)

    bad_ctx = _context()
    bad_ctx.close.side_effect = RuntimeError("close failed")
    browser.stop.side_effect = [RuntimeError("stop failed"), None]
    browser.chromium.launch_persistent_context.side_effect = [bad_ctx, _context()]

    req = {"user_id": "rec_user", "action": "read", "url": _URL}
    assert asyncio.run(worker.run(req, "test-worker"))["outcome"] == "error"
    assert worker._lease_doc_id("rec_user") not in worker._QUARANTINED_PROFILES

    with pytest.raises(worker.HTTPException) as blocked:
        asyncio.run(worker.run(req, "test-worker"))
    assert blocked.value.status_code == 503

    admin.main(["unquarantine-profile", "rec_user", "--confirm-writers-stopped"])
    assert asyncio.run(worker.run(req, "test-worker"))["outcome"] == "done"


def test_client_disconnect_cancel_shields_teardown_and_does_not_quarantine(browser, monkeypatch):
    monkeypatch.setenv("PROFILE_LOCK_MODE", "firestore")
    monkeypatch.setenv("PROFILE_LOCK_WAIT_SECONDS", "0")
    monkeypatch.setattr(worker, "_QUARANTINED_PROFILES", set())
    claim = Mock(return_value=True)
    release = Mock(return_value=True)
    quarantine = Mock(return_value=True)
    monkeypatch.setattr(worker, "_try_acquire_firestore_lease", claim)
    monkeypatch.setattr(worker, "_release_firestore_lease", release)
    monkeypatch.setattr(worker, "_quarantine_firestore_lease", quarantine)

    async def exercise():
        closing = asyncio.Event()
        allow_close = asyncio.Event()
        stopped = asyncio.Event()

        async def slow_close():
            closing.set()
            await allow_close.wait()

        async def slow_stop():
            stopped.set()

        ctx = _context()
        ctx.close.side_effect = slow_close
        browser.stop.side_effect = slow_stop
        browser.chromium.launch_persistent_context.return_value = ctx

        task = asyncio.create_task(worker.run({"user_id": "disc", "action": "read", "url": _URL}, "test-worker"))
        await closing.wait()
        task.cancel()
        await asyncio.sleep(0.02)
        assert not task.done()
        allow_close.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert stopped.is_set()
        ctx.close.assert_awaited_once()
        browser.stop.assert_awaited_once()

    asyncio.run(exercise())
    assert worker._lease_doc_id("disc") not in worker._QUARANTINED_PROFILES
    release.assert_called_once_with(*claim.call_args.args)
    quarantine.assert_not_called()


def test_launch_failure_with_successful_driver_stop_does_not_quarantine(browser, monkeypatch):
    monkeypatch.setenv("PROFILE_LOCK_MODE", "firestore")
    monkeypatch.setenv("PROFILE_LOCK_WAIT_SECONDS", "0")
    monkeypatch.setattr(worker, "_QUARANTINED_PROFILES", set())
    claim = Mock(return_value=True)
    release = Mock(return_value=True)
    quarantine = Mock(return_value=True)
    monkeypatch.setattr(worker, "_try_acquire_firestore_lease", claim)
    monkeypatch.setattr(worker, "_release_firestore_lease", release)
    monkeypatch.setattr(worker, "_quarantine_firestore_lease", quarantine)

    browser.chromium.launch_persistent_context.side_effect = RuntimeError("transient launch failure")
    assert asyncio.run(worker.run({"user_id": "lfail", "action": "read", "url": _URL}, "test-worker"))["outcome"] == "error"
    assert worker._lease_doc_id("lfail") not in worker._QUARANTINED_PROFILES
    browser.stop.assert_awaited_once()
    release.assert_called_once_with(*claim.call_args.args)
    quarantine.assert_not_called()


def test_staged_profile_lifecycle_strips_locks_syncs_clean_and_skips_on_quarantine(
    browser, monkeypatch, tmp_path
):
    profiles_root = tmp_path / "persistent"
    stage_root = tmp_path / "stage"
    monkeypatch.setattr(worker, "PROFILES", str(profiles_root))
    monkeypatch.setenv("PROFILE_STAGE_DIR", str(stage_root))
    monkeypatch.setattr(worker, "_QUARANTINED_PROFILES", set())

    user_dir = profiles_root / "stager"
    default_dir = user_dir / "Default"
    default_dir.mkdir(parents=True)
    (default_dir / "Cookies").write_text("old-cookie", encoding="utf-8")
    (default_dir / "KeepMe").write_text("stay", encoding="utf-8")
    (user_dir / "SingletonLock").write_text("stale", encoding="utf-8")
    (user_dir / "LOCK").write_text("stale", encoding="utf-8")
    (default_dir / "SingletonCookie").write_text("stale", encoding="utf-8")
    (default_dir / "EvilLink").symlink_to("/etc/passwd")
    (default_dir / "Cache").mkdir()
    (default_dir / "Cache" / "cached.bin").write_bytes(b"cache")
    sock_path = user_dir / "SingletonSocket"
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(str(sock_path))
    finally:
        sock.close()

    launched_dirs: list[Path] = []

    async def fake_launch(profile_dir, **_kwargs):
        work = Path(profile_dir)
        launched_dirs.append(work)
        assert work.is_relative_to(stage_root)
        assert (work / "Default" / "Cookies").read_text(encoding="utf-8") == "old-cookie"
        assert not (work / "SingletonLock").exists()
        assert not (work / "LOCK").exists()
        assert not (work / "SingletonSocket").exists()
        assert not (work / "Default" / "SingletonCookie").exists()
        assert not (work / "Default" / "EvilLink").is_symlink()
        assert not (work / "Default" / "Cache").exists()

        # Simulate Chromium updating cookies, deleting Cookies, and writing transient lock/cache/symlink.
        (work / "Default" / "Cookies").unlink()
        (work / "Default" / "NewCookie").write_text("fresh-cookie", encoding="utf-8")
        (work / "SingletonLock").write_text("runtime-lock", encoding="utf-8")
        (work / "Default" / "Cache").mkdir(exist_ok=True)
        (work / "Default" / "Cache" / "c.bin").write_bytes(b"123")
        (work / "Default" / "OutLink").symlink_to("/etc/hosts")
        return _context()

    browser.chromium.launch_persistent_context.side_effect = fake_launch
    result = asyncio.run(worker.run({"user_id": "stager", "action": "read", "url": _URL}, "test-worker"))
    assert result["outcome"] == "done"
    assert len(launched_dirs) == 1
    assert list(stage_root.iterdir()) == []
    assert not (default_dir / "Cookies").exists()
    assert (default_dir / "NewCookie").read_text(encoding="utf-8") == "fresh-cookie"
    assert (default_dir / "KeepMe").read_text(encoding="utf-8") == "stay"
    assert not (user_dir / "SingletonLock").exists() or (user_dir / "SingletonLock").read_text(encoding="utf-8") == "stale"
    assert not (default_dir / "OutLink").exists()
    assert (default_dir / "Cache" / "cached.bin").read_bytes() == b"cache"
    assert not (default_dir / "Cache" / "c.bin").exists()

    # On failed close (quarantine), staged edits must NOT be synced back to persistent storage.
    bad_ctx = _context()
    bad_ctx.close.side_effect = RuntimeError("close failed")
    browser.stop.side_effect = RuntimeError("stop failed")

    async def fake_fail_launch(profile_dir, **_kwargs):
        work = Path(profile_dir)
        (work / "Default" / "CorruptWrite").write_text("must-not-sync", encoding="utf-8")
        return bad_ctx

    browser.chromium.launch_persistent_context.side_effect = fake_fail_launch
    assert asyncio.run(worker.run({"user_id": "stager", "action": "read", "url": _URL}, "test-worker"))["outcome"] == "error"
    assert list(stage_root.iterdir()) == []
    assert not (default_dir / "CorruptWrite").exists()


def test_direct_mode_strips_stale_singleton_locks_after_lock_acquire(browser, monkeypatch, tmp_path):
    monkeypatch.delenv("PROFILE_STAGE_DIR", raising=False)
    monkeypatch.delenv("K_SERVICE", raising=False)
    user_dir = tmp_path / "direct_u"
    (user_dir / "Default").mkdir(parents=True)
    (user_dir / "Default" / "Cookies").write_text("keep", encoding="utf-8")
    for lock_path in (
        user_dir / "SingletonLock",
        user_dir / "SingletonCookie",
        user_dir / "LOCK",
        user_dir / "Default" / "SingletonLock",
        user_dir / "Default" / "LOCK",
    ):
        lock_path.write_text("stale", encoding="utf-8")
    (user_dir / "SingletonSocket").symlink_to("/nonexistent-target")

    async def verify_stripped(profile_dir, **_kwargs):
        p = Path(profile_dir)
        assert not (p / "SingletonLock").exists()
        assert not (p / "SingletonSocket").is_symlink()
        assert not (p / "SingletonCookie").exists()
        assert not (p / "LOCK").exists()
        assert not (p / "Default" / "SingletonLock").exists()
        assert not (p / "Default" / "LOCK").exists()
        assert (p / "Default" / "Cookies").read_text(encoding="utf-8") == "keep"
        return _context()

    browser.chromium.launch_persistent_context.side_effect = verify_stripped
    res = asyncio.run(worker.run({"user_id": "direct_u", "action": "read", "url": _URL}, "test-worker"))
    assert res["outcome"] == "done"


def test_extract_page_text_caps_at_500k_chars():
    eval_page = NS(
        locator=lambda _sel: NS(count=AsyncMock(return_value=1)),
        evaluate=AsyncMock(return_value="a" * 600_000),
    )
    fallback_page = NS(
        inner_text=AsyncMock(return_value="b" * 600_000),
    )

    assert len(asyncio.run(worker._extract_page_text(eval_page))) == 500_000
    assert len(asyncio.run(worker._extract_page_text(fallback_page))) == 500_000


def test_simultaneous_cancel_and_close_failure_still_quarantines(browser, monkeypatch):
    monkeypatch.setenv("PROFILE_LOCK_MODE", "firestore")
    monkeypatch.setenv("PROFILE_LOCK_WAIT_SECONDS", "0")
    monkeypatch.setattr(worker, "_QUARANTINED_PROFILES", set())
    claim = Mock(return_value=True)
    release = Mock(return_value=True)
    quarantine = Mock(return_value=True)
    monkeypatch.setattr(worker, "_try_acquire_firestore_lease", claim)
    monkeypatch.setattr(worker, "_release_firestore_lease", release)
    monkeypatch.setattr(worker, "_quarantine_firestore_lease", quarantine)

    async def exercise():
        closing = asyncio.Event()

        async def fail_close_after_yield():
            closing.set()
            await asyncio.sleep(0)
            raise RuntimeError("close failed on cancel tick")

        ctx = _context()
        ctx.close.side_effect = fail_close_after_yield
        browser.stop.side_effect = RuntimeError("stop failed")
        browser.chromium.launch_persistent_context.return_value = ctx

        task = asyncio.create_task(worker.run({"user_id": "race_q", "action": "read", "url": _URL}, "test-worker"))
        await closing.wait()
        task.cancel()
        result = await task
        assert result["outcome"] == "error"

    asyncio.run(exercise())
    quarantine.assert_called_once_with(*claim.call_args.args)
    release.assert_not_called()
