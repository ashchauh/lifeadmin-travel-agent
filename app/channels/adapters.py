"""Channel adapters: each maps a vendor payload to Inbound and an Outbound to a vendor send call.
The core never imports these. Add a channel by adding one class here."""
import hashlib
import hmac
import logging
import os
from typing import Any, Literal

import httpx

from app.envelope import Attachment, Inbound, Outbound
from app.harness import state

log = logging.getLogger("channels")


def _resolve_user(channel: str, address: str) -> str | None:
    if not isinstance(address, str) or not address.strip():
        return None
    u = state.find_user_by_address(channel, address.strip())
    return u["user_id"] if u else None


_MAX_NUM_MEDIA = 10
_WEB_CHANNELS = frozenset({"web", "mobile"})


class WhatsApp:
    """Twilio WhatsApp. Also receives vendor replies to messages the agent sent as the user."""
    channel = "whatsapp"

    @staticmethod
    def parse(form: dict) -> Inbound | None:
        raw_num = form.get("NumMedia", 0)
        if raw_num is None or raw_num == "":
            num_media = 0
        elif isinstance(raw_num, bool) or not isinstance(raw_num, (int, str)):
            raise ValueError("Invalid NumMedia value.")
        else:
            try:
                num_media = int(raw_num)
            except ValueError as exc:
                raise ValueError("Invalid NumMedia value.") from exc
        if num_media < 0 or num_media > _MAX_NUM_MEDIA:
            raise ValueError(f"NumMedia must be between 0 and {_MAX_NUM_MEDIA}.")

        raw_from = form.get("From") or ""
        frm = raw_from.replace("whatsapp:", "", 1).strip() if isinstance(raw_from, str) else ""
        if not frm:
            return None
        uid = _resolve_user("whatsapp", frm)
        atts = []
        for i in range(num_media):
            atts.append(Attachment(mime_type=form.get(f"MediaContentType{i}") or "image/jpeg", url=form.get(f"MediaUrl{i}")))
        if uid:
            return Inbound(user_id=uid, channel="whatsapp", channel_address=frm, text=form.get("Body", ""),
                           attachments=atts, external_id=form.get("MessageSid"))
        # Not a user: treat as a vendor reply to an open negotiation. Fail closed if multiple users wrote to this number.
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
    if not isinstance(phone, str) or not phone.strip():
        return None
    clean_phone = phone.strip()
    try:
        docs = list(state.db().collection("receipts").where("kind", "==", "whatsapp_sent").where("to", "==", clean_phone)
                    .order_by("at", direction="DESCENDING").limit(20).stream())
    except Exception:
        try:
            docs = list(state.db().collection("receipts").where("kind", "==", "whatsapp_sent").where("to", "==", clean_phone).stream())
            docs.sort(key=lambda d: str((d.to_dict() or {}).get("at") or ""), reverse=True)
            docs = docs[:20]
        except Exception:
            log.warning("Failed to query vendor receipts for %s; failing closed.", clean_phone, exc_info=True)
            docs = []
    owners: set[str] = set()
    for d in docs:
        uid = (d.to_dict() or {}).get("user_id")
        if isinstance(uid, str) and uid.strip():
            owners.add(uid.strip())
    if len(owners) == 1:
        return next(iter(owners))
    if len(owners) > 1:
        log.warning("Ambiguous vendor thread for phone %s across %d users; ignoring reply.", clean_phone, len(owners))
    return None


class IMessage:
    """Managed iMessage vendor (webhook in, REST out). Adjust the two field maps for your provider."""
    channel = "imessage"

    @staticmethod
    def verify(body: bytes, signature: str) -> bool:
        secret = os.environ.get("IMESSAGE_WEBHOOK_SECRET", "").strip()
        if not secret or not isinstance(signature, str) or not signature.strip():
            return False
        expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected.encode("utf-8"), signature.strip().lower().encode("utf-8"))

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
        channel = payload.get("channel", "web")
        if not isinstance(channel, str) or channel not in _WEB_CHANNELS:
            raise ValueError(f"Unsupported channel {channel!r}; expected 'web' or 'mobile'.")
        web_channel: Literal["web", "mobile"] = "mobile" if channel == "mobile" else "web"
        raw_atts = payload.get("attachments", [])
        if raw_atts is None:
            raw_atts = []
        if not isinstance(raw_atts, list) or not all(isinstance(a, dict) for a in raw_atts):
            raise ValueError("attachments must be a list of objects.")
        if len(raw_atts) > _MAX_NUM_MEDIA:
            raise ValueError(f"Too many attachments (max {_MAX_NUM_MEDIA}).")
        raw_text = payload.get("text", "")
        if raw_text is None:
            raw_text = ""
        if not isinstance(raw_text, str):
            raise ValueError("text must be a string.")
        atts = [Attachment(**a) for a in raw_atts]
        return Inbound(user_id=user_id, channel=web_channel, channel_address=user_id,
                       text=raw_text, attachments=atts)

    @staticmethod
    async def send(out: Outbound) -> None:
        push = os.environ.get("PUSH_WEBHOOK_URL")
        if push:
            async with httpx.AsyncClient(timeout=10) as c:
                await c.post(push, json=out.model_dump())


ADAPTERS: dict[str, Any] = {
    "whatsapp": WhatsApp,
    "imessage": IMessage,
    "email": Email,
    "web": Web,
    "mobile": Web,
    "sms": WhatsApp,
}


async def deliver(outs: list[Outbound]) -> None:
    for o in outs:
        try:
            await ADAPTERS[o.channel].send(o)
        except Exception as e:
            log.error("send failed on %s: %s", o.channel, e)
