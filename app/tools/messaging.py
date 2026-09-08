"""Outbound messaging and calls as the user, via Twilio. All sending is GATED: the user sees the exact
text or call script first. Replies from vendors come back through the WhatsApp webhook and are wrapped
as data by the channel adapter."""
import os
import httpx
from google.adk.tools import ToolContext

from app.harness import state

SID = os.environ.get("TWILIO_ACCOUNT_SID", "")
TOKEN = os.environ.get("TWILIO_AUTH_TOKEN", "")
WA_FROM = os.environ.get("TWILIO_WHATSAPP_FROM", "")   # "whatsapp:+1..."
VOICE_FROM = os.environ.get("TWILIO_VOICE_FROM", "")
VOICE_AGENT_URL = os.environ.get("VOICE_AGENT_URL", "")  # webhook that streams audio to Gemini Live


def _twilio(path: str, data: dict) -> dict:
    r = httpx.post(f"https://api.twilio.com/2010-04-01/Accounts/{SID}/{path}.json", data=data, auth=(SID, TOKEN), timeout=20)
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
    if not SID:
        return {"error": "Twilio not configured."}
    res = _twilio("Messages", {"From": WA_FROM, "To": f"whatsapp:{recipient}", "Body": text})
    state.write_receipt(tool_context.state["user_id"], "whatsapp_sent",
                        {"summary": summary, "to": recipient, "sid": res["sid"], "vendor_tag": vendor_tag})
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
    if not SID or not VOICE_AGENT_URL:
        return {"error": "Voice calling not configured. Give the user the number and a script instead."}
    res = _twilio("Calls", {"From": VOICE_FROM, "To": recipient,
                            "Url": f"{VOICE_AGENT_URL}?user={tool_context.state['user_id']}&goal={goal}",
                            "StatusCallback": f"{VOICE_AGENT_URL}/status"})
    tid = state.create_task(tool_context.state["user_id"], "call", summary, None, None,
                            {"call_sid": res["sid"], "script": text, "goal": goal})
    return {"calling": True, "call_sid": res["sid"], "task_id": tid,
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
