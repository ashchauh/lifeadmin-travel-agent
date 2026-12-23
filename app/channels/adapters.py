"""Channel adapters: each maps a vendor payload to Inbound and an Outbound to a vendor send call.
The core never imports these. Add a channel by adding one class here."""
import asyncio
import email.utils
import hashlib
import hmac
import json
import logging
import os
import re
import urllib.parse
import weakref
from typing import Any, Literal

import httpx

from app.envelope import Attachment, Inbound, Outbound
from app.harness import state

log = logging.getLogger("channels")

_HTTP_CLIENTS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, httpx.AsyncClient] = weakref.WeakKeyDictionary()
_MAX_NUM_MEDIA = 10
_MAX_EMAIL_ATTACHMENT_B64_LEN = ((10 * 1024 * 1024 + 2) // 3) * 4
_MAX_EMAIL_TOTAL_B64_LEN = 20 * 1024 * 1024
_WEB_CHANNELS = frozenset({"web", "mobile"})
_DKIM_ENTRY_RE = re.compile(r"^\s*@?([A-Za-z0-9.-]+)\s*:\s*([A-Za-z0-9_-]+)\s*$")


def _http_client() -> httpx.AsyncClient:
    """Return a shared httpx.AsyncClient scoped to the active event loop."""
    loop = asyncio.get_running_loop()
    client = _HTTP_CLIENTS.get(loop)
    if client is None or client.is_closed:
        client = httpx.AsyncClient(timeout=15.0)
        _HTTP_CLIENTS[loop] = client
    return client


async def close_http_client() -> None:
    """Close the active event loop's pooled httpx.AsyncClient if present."""
    loop = asyncio.get_running_loop()
    client = _HTTP_CLIENTS.pop(loop, None)
    if client is not None and not client.is_closed:
        await client.aclose()


def _resolve_user(channel: str, address: str) -> str | None:
    if not isinstance(address, str) or not address.strip():
        return None
    u = state.find_user_by_address(channel, address.strip())
    return u["user_id"] if u else None


def _parse_single_email(raw_from: object) -> str | None:
    """Extract and validate a single lowercase email address from a From header."""
    if raw_from is None or raw_from == "":
        return None
    if not isinstance(raw_from, str):
        raise ValueError("Invalid email 'from' field.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_from):
        raise ValueError("Invalid control character in email 'from' field.")
    stripped = raw_from.strip()
    if not stripped:
        return None
    parsed = [(name, addr.strip().lower()) for name, addr in email.utils.getaddresses([stripped]) if addr and addr.strip()]
    if len(parsed) > 1:
        raise ValueError("Multiple sender addresses are not allowed in email 'from' field.")
    if not parsed:
        raise ValueError("Invalid email 'from' address.")
    addr = parsed[0][1]
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in addr):
        raise ValueError("Invalid whitespace in email 'from' address.")
    local, sep, domain = addr.partition("@")
    if not sep or not local or not domain or "@" in domain:
        raise ValueError("Invalid email 'from' address.")
    return addr


def _parse_dkim_verdicts(raw_dkim: object) -> dict[str, str]:
    """Parse SendGrid/Postmark DKIM field (dict or '{@domain : pass}') into domain -> verdict."""
    verdicts: dict[str, str] = {}
    if isinstance(raw_dkim, dict):
        for raw_dom, raw_val in raw_dkim.items():
            if not isinstance(raw_dom, str) or not isinstance(raw_val, str):
                return {}
            dom = raw_dom.strip().lstrip("@").rstrip(".").lower()
            val = raw_val.strip().lower()
            if not dom:
                return {}
            if dom in verdicts and verdicts[dom] != val:
                return {}
            verdicts[dom] = val
        return verdicts
    if isinstance(raw_dkim, str):
        cleaned = raw_dkim.strip()
        if cleaned.startswith("{") and cleaned.endswith("}"):
            cleaned = cleaned[1:-1].strip()
        if not cleaned:
            return {}
        for part in cleaned.split(","):
            m = _DKIM_ENTRY_RE.fullmatch(part)
            if not m:
                return {}
            dom = m.group(1).rstrip(".").lower()
            val = m.group(2).lower()
            if dom in verdicts and verdicts[dom] != val:
                return {}
            verdicts[dom] = val
        return verdicts
    return {}


def _email_sender_verified(frm: str, payload: dict, subject: str) -> bool:
    """Fail closed (False) unless domain, non-forwarded subject, SPF, DKIM, and (when provided) envelope match."""
    raw_domains = os.environ.get("EMAIL_VERIFIED_DOMAINS", "")
    verified_domains = {
        d.strip().lstrip("@").rstrip(".").lower()
        for d in raw_domains.split(",")
        if d.strip()
    }
    if not verified_domains:
        return False

    _, _, sender_domain = frm.partition("@")
    sender_domain = sender_domain.rstrip(".").lower()
    if not sender_domain or sender_domain not in verified_domains:
        return False

    if subject.lstrip().lower().startswith(("fwd:", "fw:")):
        return False

    raw_spf = payload.get("SPF") if "SPF" in payload else payload.get("spf")
    if not isinstance(raw_spf, str) or raw_spf.strip().lower() != "pass":
        return False

    raw_dkim = payload.get("dkim") if "dkim" in payload else payload.get("DKIM")
    dkim_verdicts = _parse_dkim_verdicts(raw_dkim)
    if dkim_verdicts.get(sender_domain) != "pass":
        return False

    if "envelope" in payload and payload["envelope"] is not None:
        env = payload["envelope"]
        if isinstance(env, str):
            try:
                env = json.loads(env)
            except (json.JSONDecodeError, ValueError):
                return False
        if not isinstance(env, dict):
            return False
        try:
            env_from = _parse_single_email(env.get("from"))
        except ValueError:
            return False
        if env_from != frm:
            return False

    return True


def _opt_str(payload: dict, key: str) -> str:
    val = payload.get(key)
    if val is None:
        return ""
    if not isinstance(val, str):
        raise ValueError(f"Email field {key!r} must be a string.")
    return val


def _opt_str_or_none(payload: dict, key: str) -> str | None:
    val = payload.get(key)
    if val is None:
        return None
    if not isinstance(val, str):
        raise ValueError(f"Email field {key!r} must be a string.")
    return val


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
        quoted_sid = urllib.parse.quote(sid.strip(), safe="")
        r = await _http_client().post(
            f"https://api.twilio.com/2010-04-01/Accounts/{quoted_sid}/Messages.json",
            auth=(sid, tok),
            data={"From": os.environ["TWILIO_WHATSAPP_FROM"], "To": f"whatsapp:{out.channel_address}", "Body": out.text},
            timeout=15.0,
        )
        r.raise_for_status()


def _owner_of_vendor_thread(phone: str) -> str | None:
    return state.lookup_vendor_thread_owner(phone)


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
        raw_atts = payload.get("attachments", [])
        if raw_atts is None:
            raw_atts = []
        if not isinstance(raw_atts, list) or not all(isinstance(a, dict) for a in raw_atts):
            raise ValueError("attachments must be a list of objects.")
        if len(raw_atts) > _MAX_NUM_MEDIA:
            raise ValueError(f"Too many attachments (max {_MAX_NUM_MEDIA}).")
        atts = [Attachment(mime_type=a.get("mime_type", "image/jpeg"), url=a.get("url")) for a in raw_atts]
        return Inbound(user_id=uid, channel="imessage", channel_address=frm, text=payload.get("text") or payload.get("body", ""),
                       attachments=atts, external_id=payload.get("id"))

    @staticmethod
    async def send(out: Outbound) -> None:
        r = await _http_client().post(
            os.environ["IMESSAGE_API_URL"],
            headers={"Authorization": f"Bearer {os.environ['IMESSAGE_API_KEY']}"},
            json={"to": out.channel_address, "text": out.text},
            timeout=15.0,
        )
        r.raise_for_status()


class Email:
    """Inbound via a parse webhook (SendGrid / Postmark / Gmail push); outbound via SendGrid. Forwarded emails are
    the classic injection path, so anything not cryptographically verified to an allowed domain is marked unverified."""
    channel = "email"

    @staticmethod
    def parse(payload: dict) -> Inbound | None:
        frm = _parse_single_email(payload.get("from"))
        if not frm:
            return None
        uid = _resolve_user("email", frm)
        if not uid:
            return None

        raw_atts = payload.get("attachments", [])
        if raw_atts in (None, "", "0"):
            raw_atts = []
        if not isinstance(raw_atts, list):
            raise ValueError("Email attachments must be a list.")
        if len(raw_atts) > _MAX_NUM_MEDIA:
            raise ValueError(f"Too many email attachments (max {_MAX_NUM_MEDIA}).")

        atts: list[Attachment] = []
        total_b64_len = 0
        for a in raw_atts:
            if not isinstance(a, dict):
                raise ValueError("Each email attachment must be an object.")
            raw_mime = a.get("type") if "type" in a else a.get("mime_type")
            if not isinstance(raw_mime, str) or not raw_mime.strip():
                raise ValueError("Email attachment missing MIME type.")
            data_b64 = a.get("content") if "content" in a else a.get("data_b64")
            if data_b64 is not None:
                if not isinstance(data_b64, str):
                    raise ValueError("Email attachment content must be a base64 string.")
                if len(data_b64) > _MAX_EMAIL_ATTACHMENT_B64_LEN:
                    raise ValueError("Email attachment exceeds maximum size limit.")
                total_b64_len += len(data_b64)
                if total_b64_len > _MAX_EMAIL_TOTAL_B64_LEN:
                    raise ValueError("Total email attachment payload exceeds limit.")
            att_url = a.get("url")
            if att_url is not None and not isinstance(att_url, str):
                raise ValueError("Email attachment url must be a string.")
            filename = a.get("filename")
            if filename is not None and not isinstance(filename, str):
                raise ValueError("Email attachment filename must be a string.")
            atts.append(Attachment(mime_type=raw_mime.strip(), data_b64=data_b64, url=att_url, filename=filename))

        subject = _opt_str(payload, "subject")
        body = _opt_str(payload, "text") or _opt_str(payload, "stripped-text")
        thread_id = _opt_str_or_none(payload, "in_reply_to")
        external_id = _opt_str_or_none(payload, "message_id")
        sender_verified = _email_sender_verified(frm, payload, subject)

        return Inbound(
            user_id=uid,
            channel="email",
            channel_address=frm,
            text=f"{subject}\n\n{body}",
            attachments=atts,
            thread_id=thread_id,
            external_id=external_id,
            sender_verified=sender_verified,
        )

    @staticmethod
    async def send(out: Outbound) -> None:
        r = await _http_client().post(
            "https://api.sendgrid.com/v3/mail/send",
            headers={"Authorization": f"Bearer {os.environ['SENDGRID_API_KEY']}"},
            json={"personalizations": [{"to": [{"email": out.channel_address}]}],
                  "from": {"email": os.environ["ASSISTANT_EMAIL"]},
                  "subject": "Re: your request" if out.kind == "reply" else out.kind.replace("_", " ").title(),
                  "content": [{"type": "text/plain", "value": out.text}]},
            timeout=15.0,
        )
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
            await _http_client().post(push, json=out.model_dump(), timeout=10.0)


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
