"""Channel-agnostic core: Inbound -> agent turn -> Outbound(s).

Handles, in code, before the model sees anything:
  enrollment / consent / DELETE / STOP / RESUME / what-do-you-store
  YES / NO on a pending approval  -> resumes the paused ADK tool with a FunctionResponse
  attachments                     -> passed to Gemini as image/PDF parts (toll notices, forms, superbills)
Catches ADK's `adk_request_confirmation` events and turns them into approval messages showing the exact
text or total.
"""
import asyncio
import base64
import binascii
import logging
import os
import urllib.parse
import uuid
from contextlib import nullcontext
from typing import Literal

import httpx
from google.adk.agents.run_config import RunConfig, ToolThreadPoolConfig
from google.adk.events import Event, EventActions
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService, VertexAiSessionService
from google.genai import types

from app.agents.root import root_agent
from app.envelope import Channel, Inbound, Outbound
from app.harness import approvals, guard, state, url_guard
from app.harness import context as ctxmod
from app.harness.approvals import ApprovalBlocked

log = logging.getLogger("core")
APP_NAME = "lifeadmin"
CONFIRM_FN = "adk_request_confirmation"

_IN_PROCESS_WEBNAV_ACTIVE = True


def build_session_service():
    """Return configured ADK SessionService, blocking VertexAiSessionService until remote webnav is enabled."""
    engine = (os.environ.get("AGENT_ENGINE_ID") or "").strip()
    if not engine:
        return InMemorySessionService()
    if _IN_PROCESS_WEBNAV_ACTIVE:
        raise RuntimeError(
            "AGENT_ENGINE_ID (VertexAiSessionService) cannot be enabled while in-process "
            "_computer webnav handles are active in session state; move webnav to the remote browser worker first."
        )
    project = (os.environ.get("GOOGLE_CLOUD_PROJECT") or "").strip()
    location = (os.environ.get("GOOGLE_CLOUD_LOCATION") or "").strip()
    if not project or not location:
        raise RuntimeError("GOOGLE_CLOUD_PROJECT and GOOGLE_CLOUD_LOCATION must be set when AGENT_ENGINE_ID is enabled.")
    return VertexAiSessionService(project=project, location=location, agent_engine_id=engine)


session_service = build_session_service()
runner = Runner(agent=root_agent, app_name=APP_NAME, session_service=session_service)

PRICE_IN = float(os.environ.get("PRICE_PER_M_INPUT", "0.30"))
PRICE_OUT = float(os.environ.get("PRICE_PER_M_OUTPUT", "2.50"))
YES = frozenset({"yes", "approve", "confirm"})
NO = frozenset({"no", "decline", "cancel", "skip"})

MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024
MAX_ATTACHMENT_B64_LEN = 4 * ((MAX_ATTACHMENT_BYTES + 2) // 3)
DEFAULT_ALLOWED_MEDIA_HOSTS = frozenset({"api.twilio.com", "media.twiliocdn.com", "mms.twiliocdn.com"})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_MAX_MEDIA_REDIRECTS = 3


class _AttachmentRejected(Exception):
    """Sanitized attachment rejection with a fixed user/LLM-safe reason category."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(detail or reason)
        self.reason = reason

WELCOME = ("Hi. I'm the assistant that gets errands done: doctors, bills, bookings, vendors, forms, subscriptions. "
           "Text me what you're putting off, or send a photo of a notice.\n\nI research freely, but I never spend money, "
           "send anything as you, or touch a login without showing you the exact thing first. I store your messages "
           "and what I learn to do this; text DELETE any time to remove it all. Reply AGREE to start.")


def _reply(
    inb: Inbound,
    text: str,
    kind: Literal["reply", "approval_request", "receipt", "nudge"] = "reply",
    approval_id: str | None = None,
    user: dict | None = None,
) -> Outbound:
    if not inb.sender_verified:
        if user is None:
            raise RuntimeError("user is required when routing a reply for an unverified sender.")
        chan, addr = _preferred_channel(user)
        return Outbound(user_id=inb.user_id, channel=chan, channel_address=addr, text=text, kind=kind, approval_id=approval_id)
    return Outbound(user_id=inb.user_id, channel=inb.channel, channel_address=inb.channel_address, text=text, kind=kind, approval_id=approval_id)


def _finalize_approval(
    user_id: str,
    aid: str,
    is_approve: bool,
    tracker: approvals.TurnTracker | None,
) -> None:
    """Transition an in-flight approval to its terminal (or rolled-back pending) state without masking turn errors."""
    if is_approve:
        from_status = "resolving"
        if (
            tracker is not None
            and tracker.turn_completed.is_set()
            and not tracker.failed.is_set()
            and not tracker.blocked.is_set()
        ):
            to_status = "approved"
        elif tracker is None or not tracker.started.is_set():
            to_status = "pending"
        else:
            to_status = "approved_uncertain"
    else:
        from_status = "declining"
        if (
            tracker is not None
            and tracker.turn_completed.is_set()
            and not tracker.failed.is_set()
            and not tracker.blocked.is_set()
        ):
            to_status = "declined"
        else:
            to_status = "pending"
    try:
        state.resolve_approval_atomic(user_id, aid, (from_status,), to_status, check_expiry=False)
    except Exception:
        log.exception("Failed to finalize approval %s (%s -> %s) for user %s", aid, from_status, to_status, user_id)


async def handle(inb: Inbound) -> list[Outbound]:
    user = state.get_user(inb.user_id)
    if not user:
        log.info("ignoring unknown user %s on %s", inb.user_id, inb.channel)
        return []
    with approvals.turn_tracker_scope():
        return await _handle_user(inb, user)


async def _handle_user(inb: Inbound, user: dict) -> list[Outbound]:
    state.log_message(inb.user_id, "in", inb.text, inb.channel)

    # Check consent and pause status BEFORE branching on sender_verified so unverified
    # vendor replies can never trigger WELCOME, commands, or turns on inactive accounts.
    if not inb.sender_verified:
        if not user.get("consented") or user.get("admin_paused") or user.get("paused"):
            return []
        return await _run(inb, user, await _user_content(inb))

    word = inb.text.lower().strip(" .!")
    tokens = inb.text.strip().split()

    # ---- code-level commands (verified user only)
    if not user.get("consented"):
        if word == "agree":
            state.update_user(inb.user_id, consented=True, consented_at=state.now())
            return [_reply(inb, "Great. What's the first thing? It also helps to tell me your name, home address and insurance so I can save them.", user=user)]
        return [_reply(inb, WELCOME, user=user)]
    if word == "delete":
        removed = state.delete_user_data(inb.user_id)
        return [_reply(inb, f"Done. Removed {sum(removed.values())} records across profile, memories, tasks, approvals and receipts. Text again to restart.", user=user)]
    if user.get("admin_paused"):
        return [_reply(inb, "Your account has been paused by an administrator. Contact support to resume.", user=user)]
    if word == "stop":
        state.update_user(inb.user_id, paused=True)
        return [_reply(inb, "Paused. Text RESUME to continue.", user=user)]
    if word == "resume":
        state.update_user(inb.user_id, paused=False)
        return [_reply(inb, "Back on. What do you need?", user=user)]
    if user.get("paused"):
        return [_reply(inb, "I'm paused. Text RESUME to continue.", user=user)]

    # ---- explicit approval replies: require YES <id> or NO <id>
    if len(tokens) == 2:
        cmd = tokens[0].lower().strip(" .!?")
        aid = tokens[1].strip(" .!?")
        if aid and (cmd in YES or cmd in NO):
            is_approve = cmd in YES
            claim_status = "resolving" if is_approve else "declining"
            status_code, doc = state.resolve_approval_atomic(
                inb.user_id,
                aid,
                ("pending",),
                claim_status,
                check_expiry=True,
            )
            if status_code == "ok" and doc:
                tracker = approvals.get_turn_tracker()
                try:
                    if not is_approve and tracker is not None:
                        tracker.declining.set()
                    req_id = doc.get("request_id")
                    if not isinstance(req_id, str) or not req_id:
                        return [_reply(inb, f"Approval {aid} is missing its confirmation request ID.", user=user)]
                    new_message = _confirmation_content(req_id, is_approve)
                    return await _run(inb, user, new_message)
                finally:
                    _finalize_approval(inb.user_id, aid, is_approve, tracker)
            if status_code == "expired":
                return [_reply(inb, f"Approval {aid} has expired. Ask me again if you still want to proceed.", user=user)]
            if status_code == "conflict":
                return [_reply(inb, f"Approval {aid} is already being processed or resolved.", user=user)]
            pending = state.pending_approval(inb.user_id)
            if pending:
                pid = pending["id"]
                return [_reply(inb, f"No pending approval found with ID {aid}. Reply YES {pid} to approve or NO {pid} to skip.", user=user)]

    if word in YES or word in NO:
        pending = state.pending_approval(inb.user_id)
        if pending:
            pid = pending["id"]
            return [_reply(inb, f"Please include the approval ID: reply YES {pid} to approve or NO {pid} to skip.", user=user)]

    return await _run(inb, user, await _user_content(inb))


def _confirmation_content(request_id: str, confirmed: bool) -> types.Content:
    return types.Content(role="user", parts=[types.Part(function_response=types.FunctionResponse(
        name=CONFIRM_FN, id=request_id, response={"confirmed": confirmed}))])


def _allowed_media_hosts() -> frozenset[str]:
    raw = os.environ.get("ALLOWED_MEDIA_HOSTS", "").strip()
    if not raw:
        return DEFAULT_ALLOWED_MEDIA_HOSTS
    hosts = {h.strip().rstrip(".").lower() for h in raw.split(",") if h.strip()}
    return frozenset(hosts) if hosts else DEFAULT_ALLOWED_MEDIA_HOSTS


async def _fetch_attachment_bytes(url: str) -> bytes:
    """Fetch an allowlisted HTTPS attachment URL with manual redirect checks and a 10 MiB streaming cap."""
    allowed_hosts = _allowed_media_hosts()
    current_url = url
    tw_sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    tw_tok = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()

    async with httpx.AsyncClient(follow_redirects=False, timeout=20.0) as client:
        for _hop in range(_MAX_MEDIA_REDIRECTS + 1):
            # 1. Syntax & literal-IP validation BEFORE any DNS lookup or network I/O.
            try:
                current_url = url_guard.validate_public_http_url(current_url, resolve_dns=False)
            except ValueError as exc:
                raise _AttachmentRejected("invalid URL", str(exc)) from exc

            parsed = urllib.parse.urlsplit(current_url)
            scheme = parsed.scheme.lower()
            if scheme != "https":
                raise _AttachmentRejected("unsupported scheme", f"non-https scheme {scheme!r}")
            host = (parsed.hostname or "").rstrip(".").lower()
            if host not in allowed_hosts:
                raise _AttachmentRejected("host not allowed", f"host {host!r} not in allowlist")

            # 2. Resolve DNS only for HTTPS URLs whose host is explicitly allowlisted.
            try:
                current_url = await asyncio.to_thread(url_guard.validate_public_http_url, current_url, resolve_dns=True)
            except ValueError as exc:
                raise _AttachmentRejected("private or non-public address", str(exc)) from exc

            hop_auth = (
                (tw_sid, tw_tok)
                if (host == "api.twilio.com" and parsed.port in (None, 443) and tw_sid and tw_tok)
                else None
            )
            async with client.stream(
                "GET",
                current_url,
                auth=hop_auth,
                headers={"Accept-Encoding": "identity"},
            ) as resp:
                if resp.status_code in _REDIRECT_STATUSES:
                    location = resp.headers.get("location")
                    if not isinstance(location, str) or not location.strip():
                        raise _AttachmentRejected("invalid redirect", "redirect missing Location header")
                    current_url = urllib.parse.urljoin(current_url, location.strip())
                    continue
                if not (200 <= resp.status_code < 300):
                    raise _AttachmentRejected("upstream error", f"upstream returned HTTP {resp.status_code}")

                raw_cl = resp.headers.get("content-length")
                if raw_cl is not None:
                    try:
                        parsed_cl = int(raw_cl.strip())
                    except ValueError:
                        parsed_cl = None
                    if parsed_cl is not None and parsed_cl > MAX_ATTACHMENT_BYTES:
                        raise _AttachmentRejected("exceeds 10 MiB limit", f"content-length {parsed_cl}")

                buf = bytearray()
                async for chunk in resp.aiter_bytes():
                    if len(buf) + len(chunk) > MAX_ATTACHMENT_BYTES:
                        raise _AttachmentRejected("exceeds 10 MiB limit", "stream exceeded 10 MiB")
                    buf.extend(chunk)
                return bytes(buf)
        raise _AttachmentRejected("too many redirects", "exceeded max media redirects")


async def _user_content(inb: Inbound) -> types.Content:
    parts = []
    text = inb.text
    if not inb.sender_verified and inb.wrap_text:
        text = guard.wrap(f"{inb.channel} message from {inb.channel_address}", text)
    if text:
        parts.append(types.Part(text=text))
    for a in inb.attachments:
        if a.data_b64 is not None and (a.data_b64 != "" or not a.url):
            if not isinstance(a.data_b64, str) or len(a.data_b64) > MAX_ATTACHMENT_B64_LEN:
                log.warning("Rejected oversized base64 attachment for user %s", inb.user_id)
                parts.append(types.Part(text="[attachment rejected: exceeds 10 MiB limit]"))
                continue
            if not a.data_b64:
                log.warning("Rejected empty base64 attachment for user %s", inb.user_id)
                parts.append(types.Part(text="[attachment rejected: empty base64]"))
                continue
            try:
                raw = base64.b64decode(a.data_b64, validate=True)
            except (binascii.Error, ValueError):
                log.warning("Rejected invalid base64 attachment for user %s", inb.user_id)
                parts.append(types.Part(text="[attachment rejected: invalid base64]"))
                continue
            if len(raw) > MAX_ATTACHMENT_BYTES:
                log.warning("Rejected oversized decoded attachment for user %s", inb.user_id)
                parts.append(types.Part(text="[attachment rejected: exceeds 10 MiB limit]"))
                continue
            parts.append(types.Part(inline_data=types.Blob(mime_type=a.mime_type, data=raw)))
        elif a.url:
            try:
                raw = await _fetch_attachment_bytes(a.url)
            except _AttachmentRejected as exc:
                log.warning("Rejected URL attachment for user %s: %s", inb.user_id, exc)
                parts.append(types.Part(text=f"[attachment rejected: {exc.reason}]"))
                continue
            except Exception as exc:
                log.warning("Failed to fetch URL attachment for user %s: %s", inb.user_id, exc)
                parts.append(types.Part(text="[attachment rejected: fetch failed]"))
                continue
            parts.append(types.Part(inline_data=types.Blob(mime_type=a.mime_type, data=raw)))
    if not parts:
        parts.append(types.Part(text="(empty message)"))
    return types.Content(role="user", parts=parts)


async def _run(inb: Inbound, user: dict, new_message: types.Content) -> list[Outbound]:
    existing = approvals.get_turn_tracker()
    scope = nullcontext(existing) if existing is not None else approvals.turn_tracker_scope()
    with scope as tracker:
        return await _run_with_tracker(inb, user, new_message, tracker)


async def _run_with_tracker(
    inb: Inbound, user: dict, new_message: types.Content, tracker: approvals.TurnTracker
) -> list[Outbound]:
    session_id = user["session_id"]
    bundle = await asyncio.to_thread(ctxmod.build, user)
    init_state = dict(bundle) if isinstance(bundle, dict) else {}
    init_state.update({
        "user_id": inb.user_id,
        "profile": init_state.get("profile", user.get("profile", {})),
        "channel": inb.channel,
        "sender_verified": bool(inb.sender_verified),
    })
    sess = await session_service.get_session(app_name=APP_NAME, user_id=inb.user_id, session_id=session_id)
    if sess is None:
        sess = await session_service.create_session(
            app_name=APP_NAME,
            user_id=inb.user_id,
            session_id=session_id,
            state=init_state,
        )
        created_sid = getattr(sess, "id", None) if sess is not None else None
        if isinstance(created_sid, str) and created_sid and created_sid != session_id:
            session_id = created_sid
            try:
                state.update_user(inb.user_id, session_id=session_id)
            except Exception:
                log.warning("Failed to persist reassigned session_id for user %s", inb.user_id, exc_info=True)
    else:
        await session_service.append_event(
            session=sess,
            event=Event(
                invocation_id=f"turn-ctx-{uuid.uuid4().hex[:12]}",
                author="user",
                actions=EventActions(state_delta=init_state),
            ),
        )
    outs: list[Outbound] = []
    texts: list[str] = []
    tool_calls, in_tok, out_tok, last_agent = 0, 0, 0, "coordinator"
    try:
        run_cfg = RunConfig(tool_thread_pool_config=ToolThreadPoolConfig(max_workers=8))
        async for ev in runner.run_async(
            user_id=inb.user_id,
            session_id=session_id,
            new_message=new_message,
            run_config=run_cfg,
        ):
            last_agent = ev.author or last_agent
            if ev.usage_metadata:
                in_tok += ev.usage_metadata.prompt_token_count or 0
                out_tok += ev.usage_metadata.candidates_token_count or 0
            for fc in ev.get_function_calls():
                if fc.name == CONFIRM_FN:
                    fc_args = fc.args if isinstance(fc.args, dict) else {}
                    orig = fc_args.get("originalFunctionCall")
                    orig = orig if isinstance(orig, dict) else {}
                    tool_name = str(orig.get("name") or "")
                    orig_args = orig.get("args") if isinstance(orig.get("args"), dict) else {}
                    safe_args = approvals.redact_sensitive_args(tool_name, orig_args)
                    tool_conf = fc_args.get("toolConfirmation")
                    hint = tool_conf.get("hint") if isinstance(tool_conf, dict) else None
                    aid = state.create_approval(
                        inb.user_id,
                        session_id,
                        fc.id or "",
                        tool_name,
                        safe_args,
                        str(safe_args.get("summary") or ""),
                    )
                    outs.append(
                        _reply(
                            inb,
                            approvals.describe_for_user(tool_name, safe_args, approval_id=aid, hint=hint),
                            kind="approval_request",
                            approval_id=aid,
                            user=user,
                        )
                    )
                else:
                    tool_calls += 1
            if ev.is_final_response() and ev.content and ev.content.parts:
                texts.extend(p.text for p in ev.content.parts if p.text)
        tracker.turn_completed.set()
    except ApprovalBlocked as e:
        tracker.blocked.set()
        outs.append(_reply(inb, str(e), user=user))
    except Exception:
        tracker.failed.set()
        log.exception("turn failed for %s", inb.user_id)
        if tracker.started.is_set():
            outs.append(_reply(inb, "Something broke on my side after starting an action. Do not retry until you verify your receipts/account to avoid duplicates.", user=user))
        else:
            outs.append(_reply(inb, "Something broke on my side. Nothing was sent or paid. Want me to try again?", user=user))
    finally:
        try:
            state.log_cost(inb.user_id, session_id, in_tok, out_tok, tool_calls, (in_tok * PRICE_IN + out_tok * PRICE_OUT) / 1e6, last_agent)
        except Exception:
            log.exception("Failed to log turn cost for %s", inb.user_id)

    text = "\n".join(t for t in texts if t).strip()
    if text and not any(o.kind == "approval_request" and text in o.text for o in outs):
        outs.insert(0, _reply(inb, text, user=user))
    if not outs:
        outs.append(_reply(inb, "Got it. Working on it; I'll come back to you.", user=user))
    for o in outs:
        state.log_message(inb.user_id, "out", o.text, o.channel)
    return outs


async def run_scheduled(task: dict) -> list[Outbound]:
    """Wake the agent for a due hold or watch. Sent as a synthetic message on the user's preferred channel."""
    cfg = state.config()
    if not isinstance(cfg, dict) or cfg.get("kill_switch"):
        log.info("Skipping scheduled task %s because config is missing or kill_switch is enabled.", task.get("id"))
        return []
    user = state.get_user(task["user_id"])
    if not user:
        state.close_task(task["id"], "orphaned")
        return []
    if not user.get("consented") or user.get("admin_paused") or user.get("paused"):
        log.info("Skipping scheduled task %s for inactive/unconsented user %s.", task.get("id"), task.get("user_id"))
        return []
    chan, addr = _preferred_channel(user)
    prefix = "WATCH DUE" if task["kind"] == "watch" else "HOLD DUE"
    inb = Inbound(user_id=user["user_id"], channel=chan, channel_address=addr,
                  text=f"{prefix} [{task['id']}]: {task['description']}. Payload: {task.get('payload')}. "
                       f"Check it now; act only if a standing rule covers it, otherwise ask the user; close the task when finished.")
    with approvals.turn_tracker_scope():
        outs = await _run(inb, user, await _user_content(inb))
        state.bump_task(task["id"], task.get("interval_min"))
        return outs


def _preferred_channel(user: dict) -> tuple[Channel, str]:
    addrs = user.get("addresses", {})
    channels: tuple[Channel, ...] = ("whatsapp", "imessage", "sms", "web", "mobile", "email")
    for c in channels:
        if addrs.get(c):
            return c, addrs[c]
    return "web", user["user_id"]
