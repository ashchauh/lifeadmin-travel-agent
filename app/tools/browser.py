"""Web actions that need a real browser holding the user's logins: paying a toll from a notice, filling an
intake form, cancelling a subscription in a portal, checking a DMV slot.

The browser runs in a separate Cloud Run job (Playwright + Chromium, one persistent profile per user, cookies
encrypted with CMEK). This module is the client. Reading a page is free; anything that submits money,
credentials, or forms in the user's name is GATED.

The browser worker returns typed outcomes: `done`, `needs_human` (CAPTCHA, OTP prompt, bot wall) or `error`.
It never solves CAPTCHAs, never uses a code from the inbox, and never resets a password.
"""
import os
import httpx
from google.adk.tools import ToolContext

from app.harness import guard, state

WORKER = os.environ.get("BROWSER_WORKER_URL", "")


def _run(user_id: str, action: str, **kw) -> dict:
    if not WORKER:
        return {"outcome": "error", "error": "Browser worker not configured. Tell the user what you would have done."}
    r = httpx.post(f"{WORKER}/run", json={"user_id": user_id, "action": action, **kw}, timeout=180)
    r.raise_for_status()
    return r.json()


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
    """Pay a bill, toll, or fee on a public payment page using a one-time virtual card. GATED.
    Never used inside a bank or card-issuer account.

    Args:
        url: payment page.
        amount: exact amount.
        currency: ISO code.
        summary: one line for the approval prompt, e.g. "Pay MassDOT toll notice 4471".
        reference: notice or account number to enter.
    """
    from app.tools import payments
    card = payments.mint_virtual_card(tool_context.state["user_id"], amount, currency, summary)
    if "error" in card:
        return card
    res = _run(tool_context.state["user_id"], "pay", url=url, amount=amount, reference=reference, card=card)
    if res.get("outcome") == "done":
        state.write_receipt(tool_context.state["user_id"], "payment", {"summary": summary, "amount": amount,
                                                                       "currency": currency, "url": url,
                                                                       "confirmation": res.get("confirmation")})
    return res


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
