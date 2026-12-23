"""Channel-agnostic message envelope. Every channel adapter produces an Inbound; the core produces Outbound.
The core never knows which channel it is talking to beyond the `channel` label."""
from typing import Literal
from pydantic import BaseModel, Field

Channel = Literal["whatsapp", "imessage", "sms", "email", "web", "mobile", "scheduler"]


class Attachment(BaseModel):
    mime_type: str
    data_b64: str | None = None
    url: str | None = None
    filename: str | None = None


class Inbound(BaseModel):
    user_id: str                     # stable per person across channels
    channel: Channel
    channel_address: str             # phone, email, device token
    text: str = ""
    attachments: list[Attachment] = Field(default_factory=list)
    thread_id: str | None = None
    external_id: str | None = None   # vendor message id, for dedupe
    sender_verified: bool = True     # False for forwarded / third-party content
    wrap_text: bool = True           # False when caller already nonce-wrapped untrusted spans in text


class Outbound(BaseModel):
    user_id: str
    channel: Channel
    channel_address: str
    text: str
    kind: Literal["reply", "approval_request", "receipt", "nudge"] = "reply"
    approval_id: str | None = None
