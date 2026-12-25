"""Web actions that need a real browser holding the user's logins: paying a toll from a notice, filling an
intake form, cancelling a subscription in a portal, checking a DMV slot.

The browser runs in a separate Cloud Run job (Playwright + Chromium, one persistent profile per user, cookies
encrypted with CMEK). This module is the client. Reading a page is free; anything that submits money,
credentials, or forms in the user's name is GATED.

The browser worker returns typed outcomes: `done`, `needs_human` (CAPTCHA, OTP prompt, bot wall) or `error`.
It never solves CAPTCHAs, never uses a code from the inbox, and never resets a password.
"""
import ipaddress
import os
import re
import urllib.parse

import httpx
from google.adk.tools import ToolContext
from google.auth.transport import requests as google_auth_requests
from google.oauth2 import id_token

from app.harness import guard, state, url_guard

# Legacy module attribute retained for test monkeypatching; runtime reads BROWSER_WORKER_URL dynamically.
WORKER = ""


def _is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _resolve_worker_url() -> tuple[str, str]:
    """Return (base_url, oidc_audience) for BROWSER_WORKER_URL or ('', '') when unset."""
    raw = (os.environ.get("BROWSER_WORKER_URL") or WORKER).strip().rstrip("/")
    if not raw:
        return "", ""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError("Invalid BROWSER_WORKER_URL: contains control characters.")
    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    sep = raw.find("://")
    if sep == -1:
        raise ValueError("Invalid BROWSER_WORKER_URL: missing '://'.")
    raw_authority = re.split(r"[/?#]", raw[sep + 3 :], maxsplit=1)[0]
    if any(ch.isspace() for ch in raw_authority):
        raise ValueError("Invalid BROWSER_WORKER_URL: whitespace is not allowed in authority.")
    if "\\" in raw_authority or "\\" in parsed.netloc:
        raise ValueError("Invalid BROWSER_WORKER_URL: backslashes are not allowed.")
    if "@" in raw_authority or parsed.username is not None or parsed.password is not None:
        raise ValueError("Invalid BROWSER_WORKER_URL: credentials are not allowed.")
    if parsed.query or parsed.fragment:
        raise ValueError("Invalid BROWSER_WORKER_URL: query and fragment are not allowed.")
    port = parsed.port
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Invalid BROWSER_WORKER_URL port: {port}")
    raw_host = parsed.hostname
    if not raw_host or not raw_host.isascii():
        raise ValueError("Invalid BROWSER_WORKER_URL: missing or non-ASCII hostname.")
    host = raw_host.rstrip(".").lower()
    if not host:
        raise ValueError("Invalid BROWSER_WORKER_URL: missing hostname.")
    formatted_host = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    netloc = f"{formatted_host}:{port}" if port is not None and port != default_port else formatted_host
    normalized_base = urllib.parse.urlunsplit((scheme, netloc, parsed.path.rstrip("/"), "", ""))
    if scheme == "https":
        return normalized_base, f"{scheme}://{netloc}"
    if scheme == "http":
        if os.environ.get("ALLOW_INSECURE_WORKER_HTTP") == "true" and _is_loopback_host(host):
            return normalized_base, ""
        raise ValueError(
            "BROWSER_WORKER_URL must use https:// (set ALLOW_INSECURE_WORKER_HTTP=true only for local loopback)."
        )
    raise ValueError(f"Unsupported BROWSER_WORKER_URL scheme: {parsed.scheme!r}")


def _run(user_id: str, action: str, **kw) -> dict:
    try:
        worker_url, audience = _resolve_worker_url()
    except ValueError as exc:
        return {"outcome": "error", "error": str(exc)}
    if not worker_url:
        return {"outcome": "error", "error": "Browser worker not configured. Tell the user what you would have done."}

    secret = os.environ.get("WORKER_SHARED_SECRET", "")
    if not secret or not secret.strip():
        return {"outcome": "error", "error": "Browser worker shared secret is not configured."}

    if "url" in kw:
        try:
            kw["url"] = url_guard.validate_public_http_url(kw["url"])
        except ValueError as exc:
            return {"outcome": "error", "error": f"Blocked URL: {exc}"}

    headers = {"X-Worker-Secret": secret}
    if audience:
        try:
            token = id_token.fetch_id_token(google_auth_requests.Request(), audience)
        except Exception as exc:  # noqa: BLE001 - fail closed on any OIDC/transport/metadata failure
            return {"outcome": "error", "error": f"Failed to fetch browser worker auth token: {exc}"}
        if not isinstance(token, str) or not token.strip():
            return {"outcome": "error", "error": "Empty OIDC token for browser worker."}
        headers["X-Serverless-Authorization"] = f"Bearer {token}"

    r = httpx.post(
        f"{worker_url}/run",
        json={"user_id": user_id, "action": action, **kw},
        headers=headers,
        timeout=180,
        follow_redirects=False,
    )
    try:
        r.raise_for_status()
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 423:
            return {"outcome": "error", "error": "Browser profile is busy; retry shortly."}
        if exc.response.status_code == 503:
            return {"outcome": "error", "error": "Browser worker is temporarily unavailable."}
        raise
    res = r.json()
    if not isinstance(res, dict):
        return {"outcome": "error", "error": "Invalid response from browser worker."}
    for field in ("url", "reason", "note"):
        val = res.get(field)
        if isinstance(val, str) and val:
            res[field] = guard.wrap(f"browser worker {field}", val[:4000])
    return res


def read_page(url: str, tool_context: ToolContext, question: str = "") -> dict:
    """Open a page in the user's browser profile and return its text (and an answer to `question`). Free.

    Args:
        url: page to open.
        question: optional, e.g. "what is the amount due and the pay link?"
    """
    res = _run(tool_context.state["user_id"], "read", url=url, question=question)
    if res.get("text"):
        res["text"] = guard.wrap(f"web page {url}", res["text"][:8000])
    return res


def fill_form(url: str, fields: dict, summary: str, tool_context: ToolContext) -> dict:
    """Fill and submit a form as the user (intake forms, DMV, insurance claims, waivers). GATED.

    Args:
        url: the form page.
        fields: mapping of field label to value, exactly what will be entered.
        summary: one line for the approval prompt.
    """
    res = _run(tool_context.state["user_id"], "fill_form", url=url, fields=fields)
    if res.get("outcome") == "done":
        state.write_receipt(tool_context.state["user_id"], "form_submitted", {"summary": summary, "url": url})
    return res


def pay_on_site(url: str, amount: float, currency: str, summary: str, tool_context: ToolContext, reference: str = "") -> dict:
    """Pay a bill, toll, or fee on a public payment page. GATED.
    Currently disabled as a stopgap until a supported per-site payment flow is implemented; returns needs_human.

    Args:
        url: payment page.
        amount: exact amount.
        currency: ISO code.
        summary: one line for the approval prompt, e.g. "Pay MassDOT toll notice 4471".
        reference: notice or account number to enter.
    """
    del amount, currency, summary, tool_context, reference
    return {
        "outcome": "needs_human",
        "reason": (
            "Automated on-site virtual-card payments are disabled until a supported per-site payment flow is "
            "implemented. Please complete payment directly on the site."
        ),
        "url": url,
    }


def cancel_in_portal(url: str, summary: str, tool_context: ToolContext, notes: str = "") -> dict:
    """Cancel a subscription or membership inside its portal (Netflix, AAA, gym, Subscribe & Save). GATED.

    Args:
        url: account or subscription page.
        summary: one line, e.g. "Cancel AAA membership renewing 10/03".
        notes: anything to watch for (retention offers to decline, confirmation email to expect).
    """
    res = _run(tool_context.state["user_id"], "cancel", url=url, notes=notes)
    if res.get("outcome") == "done":
        state.write_receipt(tool_context.state["user_id"], "cancellation", {"summary": summary, "url": url})
    return res
