"""Browser worker: a separate Cloud Run service with Playwright + Chromium. One persistent profile per user
(synced to a per-user GCS bucket), so the user's logins survive. Returns typed outcomes and never works around
CAPTCHAs, OTP prompts, or password resets: those come back as `needs_human`.

Run: uvicorn worker.browser_worker:app --port 9090   (needs `playwright install chromium`)
"""
import asyncio
import os
import re

from fastapi import FastAPI
from playwright.async_api import async_playwright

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
    p = await async_playwright().start()
    ctx = await p.chromium.launch_persistent_context(f"{PROFILES}/{user_id}", headless=True)
    return p, ctx, await ctx.new_page()


def _blocked(text: str) -> bool:
    return bool(BLOCK.search(text or ""))


@app.post("/run")
async def run(req: dict):
    user_id, action = req["user_id"], req["action"]
    p, ctx, page = await _page(user_id)
    try:
        await page.goto(req["url"], wait_until="domcontentloaded", timeout=45000)
        text = await page.inner_text("body")
        if _blocked(text):
            return {"outcome": "needs_human", "reason": "The site is asking for a CAPTCHA, code, or password step. Hand back to the user.", "url": page.url}
        if action == "read":
            return {"outcome": "done", "text": text[:20000], "url": page.url}
        if action == "fill_form":
            for label, value in req["fields"].items():
                loc = page.get_by_label(label, exact=False)
                if await loc.count():
                    await loc.first.fill(str(value))
            # Submit is deliberately NOT automatic for forms we have not seen before; return a screenshot-free preview.
            return {"outcome": "filled_not_submitted", "note": "Fields filled; add a per-site submit selector to enable submission.", "url": page.url}
        if action in ("pay", "cancel"):
            return {"outcome": "needs_human", "reason": f"No site-specific {action} flow implemented for {page.url}; implement in flows/ per domain.", "url": page.url}
        return {"outcome": "error", "error": f"unknown action {action}"}
    except Exception as e:
        return {"outcome": "error", "error": str(e)}
    finally:
        await ctx.close(); await p.stop()
