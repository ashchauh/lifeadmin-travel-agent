"""Browser worker: a separate Cloud Run service with Playwright + Chromium. One persistent profile per user
(synced to a per-user GCS bucket), so the user's logins survive. Returns typed outcomes and never works around
CAPTCHAs, OTP prompts, or password resets: those come back as `needs_human`.

Run: uvicorn worker.browser_worker:app --port 9090   (needs `playwright install chromium`)
"""
import asyncio
import hashlib
import logging
import os
import re
import shutil
import stat
import tempfile
import threading
import uuid
import weakref
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, Header, HTTPException
from google.cloud import firestore
from playwright.async_api import Error as PlaywrightError
from playwright.async_api import async_playwright

try:
    from worker import security
except ImportError:
    import security  # type: ignore[import-not-found,no-redef]

log = logging.getLogger(__name__)

PROFILES = os.environ.get("PROFILE_DIR", "/tmp/profiles")
BLOCK = re.compile(
    r"captcha|verify you are human|one-time code|verification code|enter the code|reset your password", re.IGNORECASE
)
_DEFAULT_LEASE_SECONDS = 360
_LOCK_WAIT_ENV = "PROFILE_LOCK_WAIT_SECONDS"
# Include validation, lock acquisition, stage-in and launch. Reserve cleanup steps
# (context, driver, stage-out, lease: 125+15+15+15+10=180s) for client and Cloud Run limits.
_WORK_SECONDS = 125
_CLEANUP_SECONDS = 15
_LEASE_CLEANUP_SECONDS = 10
_MAX_PAGE_TEXT_CHARS = 500_000
_SINGLETON_FILES = frozenset({"SingletonLock", "SingletonSocket", "SingletonCookie", "LOCK"})
_SKIP_SYNC_DIRS = frozenset({"Cache", "Code Cache", "GPUCache", "GrShaderCache", "ShaderCache", "Crashpad"})
_QUESTION_STOPWORDS = frozenset({
    "what", "when", "where", "which", "who", "how", "why",
    "the", "and", "for", "with", "this", "that", "from", "are", "was", "have",
})

_fs_client: Any = None
_QUARANTINED_PROFILES: set[str] = set()
_PROXIES: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, security.DnsPinnedProxy] = weakref.WeakKeyDictionary()
_PROXY_LOCKS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = weakref.WeakKeyDictionary()
_USER_LOCKS: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop, weakref.WeakValueDictionary[str, asyncio.Lock]
] = weakref.WeakKeyDictionary()


def _firestore_db():
    global _fs_client
    if _fs_client is None:
        _fs_client = firestore.Client(project=os.environ.get("GOOGLE_CLOUD_PROJECT"))
    return _fs_client


def _profile_lock_mode() -> Literal["local", "firestore"]:
    raw = os.environ.get("PROFILE_LOCK_MODE", "").strip().lower()
    if raw:
        if raw == "local":
            return "local"
        if raw == "firestore":
            return "firestore"
        raise ValueError(f"Unsupported PROFILE_LOCK_MODE: {raw!r}")
    if os.environ.get("K_SERVICE", "").strip():
        return "firestore"
    return "local"


def _get_user_lock(user_id: str) -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    per_loop = _USER_LOCKS.get(loop)
    if per_loop is None:
        # Only the current holder and waiters need to retain a profile's lock.
        per_loop = weakref.WeakValueDictionary()
        _USER_LOCKS[loop] = per_loop
    lock = per_loop.get(user_id)
    if lock is None:
        lock = asyncio.Lock()
        per_loop[user_id] = lock
    return lock


class _ProfileQuarantined(Exception):
    """A previous writer may still have this profile open."""


def _lease_doc_id(user_id: str) -> str:
    return hashlib.sha256(user_id.encode()).hexdigest()


def _try_acquire_firestore_lease(
    user_id: str,
    owner_token: str,
    *,
    lease_seconds: int = _DEFAULT_LEASE_SECONDS,
) -> bool:
    ref = _firestore_db().collection("browser_profile_leases").document(_lease_doc_id(user_id))

    @firestore.transactional
    def _claim_in_tx(tx) -> bool:
        snap = ref.get(transaction=tx)
        now_dt = datetime.now(UTC)
        if snap.exists:
            doc = snap.to_dict() or {}
            if "quarantined" in doc:
                raise _ProfileQuarantined
            existing_owner = doc.get("lease_owner")
            raw_until = doc.get("lease_until")
            if not isinstance(existing_owner, str) or not existing_owner.strip() or not isinstance(raw_until, str):
                raise ValueError("Invalid profile lease.")
            until_dt = datetime.fromisoformat(raw_until)
            if until_dt.tzinfo is None or until_dt != doc.get("expires_at"):
                raise ValueError("Invalid profile lease expiry.")
            if until_dt > now_dt and existing_owner != owner_token:
                return False
        expires_at = now_dt + timedelta(seconds=lease_seconds)
        tx.set(ref, {
            "lease_owner": owner_token,
            "lease_until": expires_at.isoformat(),
            "expires_at": expires_at,  # Firestore TTL only cleans up abandoned records.
        })
        return True

    return bool(_claim_in_tx(_firestore_db().transaction()))


def _release_firestore_lease(user_id: str, owner_token: str) -> bool:
    ref = _firestore_db().collection("browser_profile_leases").document(_lease_doc_id(user_id))

    @firestore.transactional
    def _release_in_tx(tx) -> bool:
        snap = ref.get(transaction=tx)
        if not snap.exists:
            return False
        doc = snap.to_dict() or {}
        if "quarantined" in doc or doc.get("lease_owner") != owner_token:
            return False
        tx.delete(ref)
        return True

    return bool(_release_in_tx(_firestore_db().transaction()))


def _quarantine_firestore_lease(user_id: str, owner_token: str) -> bool:
    ref = _firestore_db().collection("browser_profile_leases").document(_lease_doc_id(user_id))

    @firestore.transactional
    def _quarantine_in_tx(tx) -> bool:
        snap = ref.get(transaction=tx)
        if not snap.exists:
            return False
        doc = snap.to_dict() or {}
        if "quarantined" in doc or doc.get("lease_owner") != owner_token:
            return False
        # Replace, never merge: neither TTL nor an old owner's late release may
        # clear this marker. Manual reset requires confirming the writer stopped.
        tx.set(
            ref,
            {
                "quarantined": True,
                "quarantined_at": datetime.now(UTC).isoformat(),
                "quarantined_by": owner_token,
                "revision": os.environ.get("K_REVISION", ""),
            },
        )
        return True

    return bool(_quarantine_in_tx(_firestore_db().transaction()))


async def _persist_quarantine(user_id: str, owner_token: str) -> None:
    profile_id = _lease_doc_id(user_id)
    confirmed = False
    try:
        async with asyncio.timeout(_LEASE_CLEANUP_SECONDS):
            confirmed = await asyncio.to_thread(_quarantine_firestore_lease, user_id, owner_token)
        if not confirmed:
            raise RuntimeError("Profile lease ownership unconfirmed.")
        # Firestore is now the single source of truth; allow immediate operator unquarantine
        # without restarting this worker container.
        _QUARANTINED_PROFILES.discard(profile_id)
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Shared profile quarantine unconfirmed; operator action required.") from exc
    finally:
        if not confirmed:
            log.critical("Shared quarantine unconfirmed for profile %s; verify writer shutdown", profile_id)


async def _release_lease(user_id: str, owner_token: str) -> None:
    try:
        async with asyncio.timeout(_LEASE_CLEANUP_SECONDS):
            await asyncio.to_thread(_release_firestore_lease, user_id, owner_token)
    except Exception:
        log.warning("Failed to release browser profile lease", exc_info=True)


async def _claim_lease(user_id: str, owner_token: str) -> bool:
    # Cancelling to_thread cannot stop an in-flight commit. Whichever side
    # observes both cancellation and acquisition owns the compensating release.
    handoff = threading.Lock()
    cancelled = acquired = False

    def claim() -> bool:
        nonlocal acquired
        if not _try_acquire_firestore_lease(user_id, owner_token):
            return False
        with handoff:
            if not cancelled:
                acquired = True
                return True
        try:
            _release_firestore_lease(user_id, owner_token)
        except Exception:
            log.warning("Failed to release late browser profile claim", exc_info=True)
        return False

    try:
        return await asyncio.to_thread(claim)
    except asyncio.CancelledError:
        with handoff:
            cancelled = True
        if acquired:
            await _release_lease(user_id, owner_token)
        raise


@asynccontextmanager
async def _profile_lock(user_id: str):
    try:
        mode = _profile_lock_mode()
    except ValueError as exc:
        raise HTTPException(status_code=500, detail="Invalid PROFILE_LOCK_MODE.") from exc
    raw_wait = os.environ.get(_LOCK_WAIT_ENV, "30.0").strip()
    try:
        max_wait = float(raw_wait)
        if not 0 <= max_wait < float("inf"):
            raise ValueError("Lock wait must be finite and nonnegative.")
    except ValueError as exc:
        raise HTTPException(status_code=500, detail="Invalid PROFILE_LOCK_WAIT_SECONDS.") from exc

    profile_id = _lease_doc_id(user_id)
    owner_token = f"worker-{uuid.uuid4().hex}" if mode == "firestore" else None
    async with AsyncExitStack() as stack:
        try:
            # Zero means a synchronous local acquisition and one remote attempt.
            # Positive waits share a single deadline across both kinds of contention.
            max_wait = min(max_wait, _WORK_SECONDS)
            deadline = asyncio.get_running_loop().time() + (max_wait or _WORK_SECONDS)
            async with asyncio.timeout(max_wait):
                await stack.enter_async_context(_get_user_lock(user_id))
            # Recheck after waiting: the previous writer may have failed to stop.
            if profile_id in _QUARANTINED_PROFILES:
                raise _ProfileQuarantined
            if owner_token:
                async with asyncio.timeout_at(deadline):
                    while not await _claim_lease(user_id, owner_token):
                        if max_wait == 0:
                            raise TimeoutError
                        await asyncio.sleep(0.25)
        except TimeoutError as exc:
            raise HTTPException(status_code=423, detail="Browser profile is busy; retry shortly.") from exc
        except _ProfileQuarantined as exc:
            raise HTTPException(status_code=503, detail="Browser profile quarantined; manual reset required.") from exc
        except Exception as exc:
            log.exception("Failed to acquire browser profile lease")
            raise HTTPException(status_code=503, detail="Browser profile lease store unavailable.") from exc
        try:
            yield
        finally:
            if owner_token:
                if profile_id in _QUARANTINED_PROFILES:
                    await _persist_quarantine(user_id, owner_token)
                else:
                    await _release_lease(user_id, owner_token)


async def _ensure_proxy() -> security.DnsPinnedProxy:
    loop = asyncio.get_running_loop()
    proxy_lock = _PROXY_LOCKS.get(loop)
    if proxy_lock is None:
        proxy_lock = asyncio.Lock()
        _PROXY_LOCKS[loop] = proxy_lock
    async with proxy_lock:
        proxy = _PROXIES.get(loop)
        if proxy is None:
            proxy = security.DnsPinnedProxy()
            await proxy.start()
            _PROXIES[loop] = proxy
        return proxy


async def _stop_proxy() -> None:
    loop = asyncio.get_running_loop()
    proxy = _PROXIES.pop(loop, None)
    if proxy is not None:
        await proxy.stop()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await _ensure_proxy()
    try:
        yield
    finally:
        await _stop_proxy()


app = FastAPI(title="lifeadmin-browser-worker", lifespan=lifespan)


@app.get("/")
def index():
    return {
        "status": "ok",
        "service": "lifeadmin-browser-worker",
        "description": "Headless Chromium Playwright worker for LifeAdmin",
        "endpoints": {"/run": "POST - execute automation task", "/healthz": "GET - health probe"}
    }


@app.get("/healthz")
def healthz():
    return {"ok": True}


def _profile_stage_dir() -> str | None:
    return os.environ.get("PROFILE_STAGE_DIR", "").strip() or (
        "/tmp/profile-work" if os.environ.get("K_SERVICE", "").strip() else None
    )


def _strip_singleton_locks(profile_dir: Path) -> None:
    for base in (profile_dir, profile_dir / "Default"):
        if base.is_symlink() or not base.is_dir():
            continue
        for name in _SINGLETON_FILES:
            target = base / name
            try:
                st = target.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISDIR(st.st_mode):
                target.unlink(missing_ok=True)


def _prepare_direct_profile(profile_dir: Path) -> None:
    profile_dir.mkdir(parents=True, exist_ok=True)
    _strip_singleton_locks(profile_dir)


def _stage_in_profile(src_dir: Path, work_dir: Path) -> None:
    if src_dir.is_symlink():
        raise ValueError("Profile directory must not be a symlink.")
    src_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    def _copy_tree(cur_src: Path, cur_dst: Path) -> None:
        with os.scandir(cur_src) as it:
            for entry in it:
                if entry.is_symlink() or entry.name in _SINGLETON_FILES:
                    continue
                dst_path = cur_dst / entry.name
                if entry.is_dir(follow_symlinks=False):
                    if entry.name in _SKIP_SYNC_DIRS:
                        continue
                    dst_path.mkdir(exist_ok=True)
                    _copy_tree(Path(entry.path), dst_path)
                elif entry.is_file(follow_symlinks=False):
                    shutil.copy2(entry.path, dst_path)

    _copy_tree(src_dir, work_dir)


def _sync_out_profile(work_dir: Path, dst_dir: Path) -> None:
    if dst_dir.is_symlink():
        raise ValueError("Profile destination must not be a symlink.")
    dst_dir.mkdir(parents=True, exist_ok=True)
    kept_rel_files: set[Path] = set()
    kept_rel_dirs: set[Path] = set()

    def _copy_back(cur_src: Path, cur_dst: Path, rel_dir: Path) -> None:
        with os.scandir(cur_src) as it:
            for entry in it:
                if entry.is_symlink() or entry.name in _SINGLETON_FILES:
                    continue
                rel_path = rel_dir / entry.name
                dst_path = cur_dst / entry.name
                if entry.is_dir(follow_symlinks=False):
                    if entry.name in _SKIP_SYNC_DIRS:
                        continue
                    if dst_path.is_symlink() or (dst_path.exists() and not dst_path.is_dir()):
                        dst_path.unlink()
                    dst_path.mkdir(exist_ok=True)
                    kept_rel_dirs.add(rel_path)
                    _copy_back(Path(entry.path), dst_path, rel_path)
                elif entry.is_file(follow_symlinks=False):
                    if dst_path.is_dir() and not dst_path.is_symlink():
                        shutil.rmtree(dst_path)
                    elif dst_path.is_symlink():
                        dst_path.unlink()
                    fd, tmp_name = tempfile.mkstemp(dir=cur_dst, prefix=f".{entry.name}.", suffix=".tmp")
                    tmp_path = Path(tmp_name)
                    try:
                        with os.fdopen(fd, "wb") as tmp_f, open(entry.path, "rb") as src_f:
                            shutil.copyfileobj(src_f, tmp_f)
                        try:
                            shutil.copystat(entry.path, tmp_path)
                        except OSError:
                            pass
                        os.replace(tmp_path, dst_path)
                    except BaseException:
                        tmp_path.unlink(missing_ok=True)
                        raise
                    kept_rel_files.add(rel_path)

    def _prune_deleted(cur_dst: Path, rel_dir: Path) -> None:
        with os.scandir(cur_dst) as it:
            for entry in it:
                if entry.is_symlink() or entry.name in _SINGLETON_FILES:
                    continue
                rel_path = rel_dir / entry.name
                dst_path = Path(entry.path)
                if entry.is_dir(follow_symlinks=False):
                    if entry.name in _SKIP_SYNC_DIRS:
                        continue
                    _prune_deleted(dst_path, rel_path)
                    if rel_path not in kept_rel_dirs:
                        try:
                            dst_path.rmdir()
                        except OSError:
                            pass
                elif entry.is_file(follow_symlinks=False) and rel_path not in kept_rel_files:
                    dst_path.unlink(missing_ok=True)

    _copy_back(work_dir, dst_dir, Path())
    _prune_deleted(dst_dir, Path())


@asynccontextmanager
async def _staged_profile(user_id: str, persistent_dir: Path, stage_dir: str):
    profile_id = _lease_doc_id(user_id)
    stage_root = Path(stage_dir)
    stage_root.mkdir(parents=True, exist_ok=True)
    work_dir = Path(tempfile.mkdtemp(prefix=f"{profile_id[:12]}-", dir=stage_root))
    browser_closed_cleanly = False

    def mark_clean() -> None:
        nonlocal browser_closed_cleanly
        browser_closed_cleanly = True

    try:
        await asyncio.to_thread(_stage_in_profile, persistent_dir, work_dir)
        yield work_dir, mark_clean
    finally:
        try:
            if browser_closed_cleanly and profile_id not in _QUARANTINED_PROFILES:
                try:
                    async with asyncio.timeout(_CLEANUP_SECONDS):
                        await asyncio.to_thread(_sync_out_profile, work_dir, persistent_dir)
                except Exception:
                    log.warning("Failed to sync staged browser profile %s back to persistent storage", profile_id, exc_info=True)
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)


async def _run_shielded_cleanup(coro: Any, timeout_seconds: float) -> bool:
    async def _bounded() -> None:
        async with asyncio.timeout(timeout_seconds):
            await coro

    task = asyncio.create_task(_bounded())
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
    task.result()
    return cancelled


async def _close_browser(user_id: str, p: Any, ctx: Any) -> None:
    closed = False
    cancelled = False
    try:
        if ctx is not None:
            cancelled = await _run_shielded_cleanup(ctx.close(), _CLEANUP_SECONDS)
            closed = True
    finally:
        try:
            cancelled = await _run_shielded_cleanup(p.stop(), _CLEANUP_SECONDS) or cancelled
            if ctx is None:
                closed = True
        except BaseException:
            if not closed:
                # Block local reuse immediately; _profile_lock still owns the
                # lease and will persist the quarantine before unlocking.
                profile_id = _lease_doc_id(user_id)
                _QUARANTINED_PROFILES.add(profile_id)
                log.error("Browser shutdown unconfirmed; profile %s quarantined locally", profile_id)
            raise
    if cancelled:
        raise asyncio.CancelledError


async def _close_browser_and_mark(user_id: str, p: Any, ctx: Any, mark_clean: Any) -> None:
    await _close_browser(user_id, p, ctx)
    mark_clean()


async def _page(user_id: str, *, proxy_url: str, profile_path: str | None = None):
    profile_dir = profile_path if profile_path is not None else security.safe_profile_dir(PROFILES, user_id)
    if not proxy_url or not re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", proxy_url):
        raise ValueError("The browser requires its loopback proxy.")
    p = await async_playwright().start()
    ctx = None
    try:
        ctx = await p.chromium.launch_persistent_context(
            profile_dir,
            headless=True,
            service_workers="block",
            args=list(security.CHROMIUM_SECURITY_ARGS),
            # Remove Chromium's implicit direct path for loopback destinations.
            proxy={"server": proxy_url, "bypass": "<-loopback>"},
        )
        page = await ctx.new_page()
        return p, ctx, page
    except BaseException:
        await _close_browser(user_id, p, ctx)
        raise


def _blocked(text: str) -> bool:
    return bool(BLOCK.search(text or ""))


async def _extract_page_text(page: Any) -> str:
    """Read rendered text or the root text of a loaded, bodyless XML/SVG document."""
    locator_fn = getattr(page, "locator", None)
    has_body = not (callable(locator_fn) and await locator_fn("body").count() == 0)
    text: Any = None
    evaluate_fn = getattr(page, "evaluate", None)
    if callable(evaluate_fn):
        expr = (
            "() => (document.body?.innerText || document.documentElement?.innerText"
            " || document.documentElement?.textContent || '').slice(0, 500000)"
            if has_body
            else "() => (document.documentElement?.innerText"
            " || document.documentElement?.textContent || '').slice(0, 500000)"
        )
        text = await evaluate_fn(expr)
    if not isinstance(text, str):
        if not has_body:
            raise ValueError("Unable to inspect page text.")
        text = await page.inner_text("body")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Unable to inspect page text.")
    return text[:_MAX_PAGE_TEXT_CHARS]


def _focus_text_for_question(text: str, question: object, *, limit: int = 20000) -> str:
    if not isinstance(question, str):
        return text[:limit]
    question = question[:256].strip()
    tokens = [tok for tok in re.findall(r"[a-z0-9]{3,}", question.lower()) if tok not in _QUESTION_STOPWORDS][:12]
    if not tokens:
        return text[:limit]
    pattern = re.compile("|".join(tokens), re.IGNORECASE)
    matches: list[str] = []
    for line in re.finditer(r"[^\r\n]+", text):
        hit = pattern.search(text, line.start(), line.end())
        if not hit:
            continue
        # Keep even the last excerpt inside the client's 8,000-character cut.
        start = max(line.start(), hit.start() - 80)
        excerpt = text[start:min(line.end(), start + 280)].strip()
        if excerpt not in matches:
            matches.append(excerpt)
            if len(matches) == 25:
                break
    if not matches:
        return text[:limit]
    header = f"Question focus ({question}):\n" + "\n".join(matches) + "\n---\n"
    return (header + text[:limit])[:limit]


@app.post("/run")
async def run(req: dict, x_worker_secret: str | None = Header(default=None, alias="X-Worker-Secret")):
    if not security.verify_worker_secret(x_worker_secret):
        raise HTTPException(status_code=401, detail="Unauthorized")

    user_id = req.get("user_id")
    action = req.get("action")
    raw_url = req.get("url")
    if not isinstance(user_id, str) or not isinstance(action, str) or not action.strip() or not isinstance(raw_url, str):
        raise HTTPException(status_code=400, detail="Missing or invalid user_id, action, or url.")

    if action == "fill_form" and not isinstance(req.get("fields"), dict):
        raise HTTPException(status_code=400, detail="fill_form requires a fields mapping.")

    try:
        # Unwind the work timeout first, then close Chromium before unlocking.
        async with AsyncExitStack() as resources, asyncio.timeout(_WORK_SECONDS):
            try:
                persistent_dir = security.safe_profile_dir(PROFILES, user_id)
                validated_url = await asyncio.to_thread(security.validate_public_http_url, raw_url)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Invalid browser profile or URL.") from exc

            await resources.enter_async_context(_profile_lock(user_id))
            stage_dir = _profile_stage_dir()
            if stage_dir is not None:
                work_dir, mark_clean = await resources.enter_async_context(
                    _staged_profile(user_id, Path(persistent_dir), stage_dir)
                )
                proxy = await _ensure_proxy()
                p, ctx, page = await _page(user_id, proxy_url=proxy.url, profile_path=str(work_dir))
                resources.push_async_callback(_close_browser_and_mark, user_id, p, ctx, mark_clean)
            else:
                await asyncio.to_thread(_prepare_direct_profile, Path(persistent_dir))
                proxy = await _ensure_proxy()
                p, ctx, page = await _page(user_id, proxy_url=proxy.url)
                resources.push_async_callback(_close_browser, user_id, p, ctx)
            await ctx.route_web_socket("**/*", security.make_websocket_guard())
            await ctx.route("**/*", security.make_proxy_route_guard())
            response = await page.goto(validated_url, wait_until="domcontentloaded", timeout=45000)
            final_url = await asyncio.to_thread(security.validate_public_http_url, page.url)

            text = await _extract_page_text(page)
            if _blocked(text):
                return {"outcome": "needs_human", "reason": "The site is asking for a CAPTCHA, code, or password step. Hand back to the user.", "url": final_url}
            if response is None or response.ok is not True:
                return {"outcome": "error", "error": "Browser navigation failed."}
            if action == "read":
                focused = _focus_text_for_question(text, req.get("question"), limit=20000)
                return {"outcome": "done", "text": focused, "url": final_url}
            if action == "fill_form":
                for label, value in req["fields"].items():
                    loc = page.get_by_label(label, exact=False)
                    if await loc.count():
                        await loc.first.fill(str(value))
                # Submit is deliberately NOT automatic for forms we have not seen before; return a screenshot-free preview.
                return {"outcome": "filled_not_submitted", "note": "Fields filled; add a per-site submit selector to enable submission.", "url": final_url}
            if action in ("pay", "cancel"):
                return {"outcome": "needs_human", "reason": f"No site-specific {action} flow implemented for {final_url}; implement in flows/ per domain.", "url": final_url}
            return {"outcome": "error", "error": "Unknown browser action."}
    except TimeoutError:
        return {"outcome": "error", "error": "Browser task timed out."}
    except (PlaywrightError, RuntimeError, OSError, ValueError):
        log.warning("Browser action failed", exc_info=True)
        return {"outcome": "error", "error": "Unable to complete the browser action."}
