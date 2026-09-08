"""Channel adapters: each maps a vendor payload to Inbound and an Outbound to a vendor send call.
The core never imports these. Add a channel by adding one class here."""
import hashlib
import hmac
import logging
import os

import httpx

from app.envelope import Attachment, Inbound, Outbound
from app.harness import state

log = logging.getLogger("channels")


def _resolve_user(channel: str, address: str) -> str | None:
    u = state.find_user_by_address(channel, address)
    return u["user_id"] if u else None


class WhatsApp:
    """Twilio WhatsApp. Also receives vendor replies to messages the agent sent as the user."""
    channel = "whatsapp"

    @staticmethod
    def parse(form: dict) -> Inbound | None:
        frm = form.get("From", "").replace("whatsapp:", "")
        uid = _resolve_user("whatsapp", frm)
        atts = []
        for i in range(int(form.get("NumMedia", 0) or 0)):
            atts.append(Attachment(mime_type=form.get(f"MediaContentType{i}", "image/jpeg"), url=form.get(f"MediaUrl{i}")))
        if uid:
            return Inbound(user_id=uid, channel="whatsapp", channel_address=frm, text=form.get("Body", ""),
                           attachments=atts, external_id=form.get("MessageSid"))
        # Not a user: treat as a vendor reply to an open negotiation. Route to the user who last wrote to this number.
        owner = _owner_of_vendor_thread(frm)
        if owner:
            return Inbound(user_id=owner, channel="whatsapp", channel_address=frm, text=form.get("Body", ""),
                           attachments=atts, external_id=form.get("MessageSid"), sender_verified=False)
        return None

    @staticmethod
    async def send(out: Outbound) -> None:
        sid, tok = os.environ["TWILIO_ACCOUNT_SID"], os.environ["TWILIO_AUTH_TOKEN"]
        async with httpx.AsyncClient(auth=(sid, tok), timeout=15) as c:
            r = await c.post(f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json",
                             data={"From": os.environ["TWILIO_WHATSAPP_FROM"], "To": f"whatsapp:{out.channel_address}", "Body": out.text})
            r.raise_for_status()


def _owner_of_vendor_thread(phone: str) -> str | None:
    try:
        docs = list(state.db().collection("receipts").where("kind", "==", "whatsapp_sent").where("to", "==", phone)
                    .order_by("at", direction="DESCENDING").limit(1).stream())
    except Exception:
        try:
            docs = list(state.db().collection("receipts").where("kind", "==", "whatsapp_sent").where("to", "==", phone).stream())
            docs.sort(key=lambda d: d.to_dict().get("at", ""), reverse=True)
        except Exception:
            docs = []
    return docs[0].to_dict()["user_id"] if docs else None


class IMessage:
    """Managed iMessage vendor (webhook in, REST out). Adjust the two field maps for your provider."""
    channel = "imessage"

    @staticmethod
    def verify(body: bytes, signature: str) -> bool:
        secret = os.environ.get("IMESSAGE_WEBHOOK_SECRET", "")
        return not secret or hmac.compare_digest(hmac.new(secret.encode(), body, hashlib.sha256).hexdigest(), signature or "")

    @staticmethod
    def parse(payload: dict) -> Inbound | None:
        frm = payload.get("from") or payload.get("sender", "")
        uid = _resolve_user("imessage", frm)
        if not uid:
            return None
        atts = [Attachment(mime_type=a.get("mime_type", "image/jpeg"), url=a.get("url")) for a in payload.get("attachments", [])]
        return Inbound(user_id=uid, channel="imessage", channel_address=frm, text=payload.get("text") or payload.get("body", ""),
                       attachments=atts, external_id=payload.get("id"))

    @staticmethod
    async def send(out: Outbound) -> None:
        async with httpx.AsyncClient(timeout=15) as c:
            r = await c.post(os.environ["IMESSAGE_API_URL"], headers={"Authorization": f"Bearer {os.environ['IMESSAGE_API_KEY']}"},
                             json={"to": out.channel_address, "text": out.text})
            r.raise_for_status()


class Email:
    """Inbound via a parse webhook (SendGrid / Postmark / Gmail push); outbound via SendGrid. Forwarded emails are
    the classic injection path, so anything not from the user's own address is marked unverified."""
    channel = "email"

    @staticmethod
    def parse(payload: dict) -> Inbound | None:
        frm = payload.get("from", "").split("<")[-1].rstrip(">").lower()
        uid = _resolve_user("email", frm)
        if not uid:
            return None
        atts = [Attachment(mime_type=a["type"], data_b64=a["content"], filename=a.get("filename")) for a in payload.get("attachments", [])]
        body = payload.get("text") or payload.get("stripped-text") or ""
        return Inbound(user_id=uid, channel="email", channel_address=frm, text=f"{payload.get('subject', '')}\n\n{body}",
                       attachments=atts, thread_id=payload.get("in_reply_to"), external_id=payload.get("message_id"))

    @staticmethod
    async def send(out: Outbound) -> None:
        async with httpx.AsyncClient(timeout=15) as c:
            r = await c.post("https://api.sendgrid.com/v3/mail/send", headers={"Authorization": f"Bearer {os.environ['SENDGRID_API_KEY']}"},
                             json={"personalizations": [{"to": [{"email": out.channel_address}]}],
                                   "from": {"email": os.environ["ASSISTANT_EMAIL"]},
                                   "subject": "Re: your request" if out.kind == "reply" else out.kind.replace("_", " ").title(),
                                   "content": [{"type": "text/plain", "value": out.text}]})
            r.raise_for_status()


class Web:
    """Web and mobile app: authenticated JSON API. Replies are returned in the HTTP response and also pushed."""
    channel = "web"

    @staticmethod
    def parse(payload: dict, user_id: str) -> Inbound:
        atts = [Attachment(**a) for a in payload.get("attachments", [])]
        return Inbound(user_id=user_id, channel=payload.get("channel", "web"), channel_address=user_id,
                       text=payload.get("text", ""), attachments=atts)

    @staticmethod
    async def send(out: Outbound) -> None:
        push = os.environ.get("PUSH_WEBHOOK_URL")
        if push:
            async with httpx.AsyncClient(timeout=10) as c:
                await c.post(push, json=out.model_dump())


ADAPTERS = {"whatsapp": WhatsApp, "imessage": IMessage, "email": Email, "web": Web, "mobile": Web, "sms": WhatsApp}


async def deliver(outs: list[Outbound]) -> None:
    for o in outs:
        try:
            await ADAPTERS[o.channel].send(o)
        except Exception as e:
            log.error("send failed on %s: %s", o.channel, e)
