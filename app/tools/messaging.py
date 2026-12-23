"""Outbound messaging and calls as the user, via Twilio. All sending is GATED: the user sees the exact
text or call script first. Replies from vendors come back through the WhatsApp webhook and are wrapped
as data by the channel adapter."""
import logging
import os
import urllib.parse

import httpx
from google.adk.tools import ToolContext

from app.harness import state

log = logging.getLogger(__name__)


def _twilio(path: str, data: dict) -> dict:
    sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    if not sid or not token:
        raise RuntimeError("Twilio credentials are not configured.")
    quoted_sid = urllib.parse.quote(sid, safe="")
    r = httpx.post(
        f"https://api.twilio.com/2010-04-01/Accounts/{quoted_sid}/{path}.json",
        data=data,
        auth=(sid, token),
        timeout=20,
    )
    r.raise_for_status()
    return r.json()


def send_whatsapp(recipient: str, text: str, summary: str, tool_context: ToolContext, vendor_tag: str = "") -> dict:
    """Send a WhatsApp message as the user, e.g. to a vendor for quotes. GATED.

    Args:
        recipient: E.164 phone, e.g. "+919876543210".
        text: the exact message.
        summary: one line for the approval prompt, e.g. "Ask Mumbai T-shirt vendor for 40-piece quote".
        vendor_tag: optional label to group a negotiation (e.g. "wedding-merch").
    """
    sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    wa_from = os.environ.get("TWILIO_WHATSAPP_FROM", "").strip()
    if not sid or not token or not wa_from:
        return {"error": "Twilio not configured."}
    res = _twilio("Messages", {"From": wa_from, "To": f"whatsapp:{recipient}", "Body": text})
    uid = tool_context.state["user_id"]
    state.write_receipt(uid, "whatsapp_sent",
                        {"summary": summary, "to": recipient, "sid": res["sid"], "vendor_tag": vendor_tag})
    try:
        state.record_vendor_thread(uid, recipient, vendor_tag=vendor_tag, sid=res["sid"])
    except Exception:
        log.warning("Failed to record vendor_thread after WhatsApp send (sid=%s)", res["sid"], exc_info=True)
    return {"sent": True, "sid": res["sid"]}


def place_call(recipient: str, text: str, summary: str, tool_context: ToolContext, goal: str = "") -> dict:
    """Place an outbound phone call on the user's behalf. The `text` is the opening script the voice agent
    will follow; the voice agent may only ask availability and price and may not agree to pay. GATED.

    Args:
        recipient: E.164 phone.
        text: opening script and the questions to ask, exactly.
        summary: one line for the approval prompt, e.g. "Call Sparkle Cleaning for Saturday availability".
        goal: what a successful call returns, e.g. "available slots and quote".
    """
    sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    voice_from = os.environ.get("TWILIO_VOICE_FROM", "").strip()
    voice_agent_url = os.environ.get("VOICE_AGENT_URL", "").strip()
    public_base_url = os.environ.get("PUBLIC_BASE_URL", "").strip()
    if not sid or not token or not voice_from or not voice_agent_url:
        return {"error": "Voice calling not configured. Give the user the number and a script instead."}
    if not public_base_url:
        return {"error": "PUBLIC_BASE_URL is not configured; cannot register voice status callback."}

    uid = tool_context.state["user_id"]
    parsed_voice = urllib.parse.urlsplit(voice_agent_url)
    extra_query = urllib.parse.urlencode({"user": uid, "goal": goal or ""})
    existing_query = parsed_voice.query.rstrip("&")
    merged_query = f"{existing_query}&{extra_query}" if existing_query else extra_query
    call_url = urllib.parse.urlunsplit(
        (parsed_voice.scheme, parsed_voice.netloc, parsed_voice.path, merged_query, parsed_voice.fragment)
    )

    tid = state.create_task(
        uid,
        "call",
        summary,
        None,
        None,
        {"script": text, "goal": goal, "recipient": recipient},
        status="pending",
    )
    status_callback = f"{public_base_url.rstrip('/')}/voice/status?{urllib.parse.urlencode({'task_id': tid})}"
    try:
        res = _twilio(
            "Calls",
            {
                "From": voice_from,
                "To": recipient,
                "Url": call_url,
                "StatusCallback": status_callback,
            },
        )
        call_sid = res["sid"]
    except Exception:
        try:
            state.close_task(tid, "failed")
        except Exception:
            log.warning("Failed to mark call task %s failed after Twilio error", tid, exc_info=True)
        raise
    try:
        state.activate_call_task(tid, call_sid)
    except Exception:
        log.warning("Failed to activate call task %s with call_sid %s after dial", tid, call_sid, exc_info=True)
    return {"calling": True, "call_sid": call_sid, "task_id": tid,
            "note": "The call result will arrive as a follow-up message when it ends."}


def handoff_script(recipient_name: str, phone: str, script: str) -> dict:
    """When a step needs a human on the phone (e.g. a retention line that requires the account holder),
    give the user the number and the exact words. Free to call.

    Args:
        recipient_name: who they are calling.
        phone: number to dial.
        script: what to say, step by step.
    """
    return {"message_to_user": f"I got as far as I can. Call {recipient_name} at {phone} and say:\n{script}"}
