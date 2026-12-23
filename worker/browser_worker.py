"""Browser worker: a separate Cloud Run service with Playwright + Chromium. One persistent profile per user
(synced to a per-user GCS bucket), so the user's logins survive. Returns typed outcomes and never works around
CAPTCHAs, OTP prompts, or password resets: those come back as `needs_human`.

Run: uvicorn worker.browser_worker:app --port 9090   (needs `playwright install chromium`)
"""
import asyncio
import os
import re

from fastapi import FastAPI, Header, HTTPException
from playwright.async_api import async_playwright

try:
    from worker import security
except ImportError:
    import security  # type: ignore[import-not-found,no-redef]

app = FastAPI(title="lifeadmin-browser-worker")
PROFILES = os.environ.get("PROFILE_DIR", "/tmp/profiles")
BLOCK = re.compile(r"captcha|verify you are human|one-time code|verification code|enter the code|reset your password", re.I)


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


async def _page(user_id: str):
    profile_dir = security.safe_profile_dir(PROFILES, user_id)
    p = await async_playwright().start()
    ctx = await p.chromium.launch_persistent_context(profile_dir, headless=True, service_workers="block")
    return p, ctx, await ctx.new_page()


def _blocked(text: str) -> bool:
    return bool(BLOCK.search(text or ""))


@app.post("/run")
async def run(req: dict, x_worker_secret: str | None = Header(default=None, alias="X-Worker-Secret")):
    if not security.verify_worker_secret(x_worker_secret):
        raise HTTPException(status_code=401, detail="Unauthorized")

    user_id = req.get("user_id")
    action = req.get("action")
    raw_url = req.get("url")
    if not isinstance(user_id, str) or not isinstance(action, str) or not action.strip() or not isinstance(raw_url, str):
        raise HTTPException(status_code=400, detail="Missing or invalid user_id, action, or url.")

    try:
        security.safe_profile_dir(PROFILES, user_id)
        validated_url = await asyncio.to_thread(security.validate_public_http_url, raw_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if action == "fill_form" and not isinstance(req.get("fields"), dict):
        raise HTTPException(status_code=400, detail="fill_form requires a fields mapping.")

    p, ctx, page = await _page(user_id)
    try:
        nav_state = {"req_url": "", "final_url": ""}

        def _record_nav(req_url: str, final_url: str) -> None:
            nav_state["req_url"] = req_url
            nav_state["final_url"] = final_url

        await ctx.route("**/*", security.make_ssrf_route_handler(ctx, page, on_main_nav=_record_nav))
        await page.goto(validated_url, wait_until="domcontentloaded", timeout=45000)
        page_url = page.url or ""
        final_url = (
            nav_state["final_url"]
            if nav_state["req_url"] and page_url.split("#", 1)[0] == nav_state["req_url"].split("#", 1)[0]
            else page_url
        )
        await asyncio.to_thread(security.validate_public_http_url, final_url)
        if page_url != final_url:
            await asyncio.to_thread(security.validate_public_http_url, page_url)

        text = await page.inner_text("body")
        if _blocked(text):
            return {"outcome": "needs_human", "reason": "The site is asking for a CAPTCHA, code, or password step. Hand back to the user.", "url": final_url}
        if action == "read":
            return {"outcome": "done", "text": text[:20000], "url": final_url}
        if action == "fill_form":
            for label, value in req["fields"].items():
                loc = page.get_by_label(label, exact=False)
                if await loc.count():
                    await loc.first.fill(str(value))
            # Submit is deliberately NOT automatic for forms we have not seen before; return a screenshot-free preview.
            return {"outcome": "filled_not_submitted", "note": "Fields filled; add a per-site submit selector to enable submission.", "url": final_url}
        if action in ("pay", "cancel"):
            return {"outcome": "needs_human", "reason": f"No site-specific {action} flow implemented for {final_url}; implement in flows/ per domain.", "url": final_url}
        return {"outcome": "error", "error": f"unknown action {action}"}
    except Exception as e:
        return {"outcome": "error", "error": str(e)}
    finally:
        try:
            await ctx.close()
        finally:
            await p.stop()
