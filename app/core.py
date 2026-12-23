"""Channel-agnostic core: Inbound -> agent turn -> Outbound(s).

Handles, in code, before the model sees anything:
  enrollment / consent / DELETE / STOP / RESUME / what-do-you-store
  YES / NO on a pending approval  -> resumes the paused ADK tool with a FunctionResponse
  attachments                     -> passed to Gemini as image/PDF parts (toll notices, forms, superbills)
Catches ADK's `adk_request_confirmation` events and turns them into approval messages showing the exact
text or total.
"""
import base64
import logging
import os
import uuid
from contextlib import nullcontext

from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService, VertexAiSessionService
from google.genai import types

from app.agents.root import root_agent
from app.envelope import Channel, Inbound, Outbound
from app.harness import approvals, guard, state
from app.harness import context as ctxmod
from app.harness.approvals import ApprovalBlocked

log = logging.getLogger("core")
APP_NAME = "lifeadmin"
CONFIRM_FN = "adk_request_confirmation"

_engine = os.environ.get("AGENT_ENGINE_ID")
session_service = (VertexAiSessionService(project=os.environ["GOOGLE_CLOUD_PROJECT"], location=os.environ["GOOGLE_CLOUD_LOCATION"],
                                          agent_engine_id=_engine) if _engine else InMemorySessionService())
runner = Runner(agent=root_agent, app_name=APP_NAME, session_service=session_service)

PRICE_IN = float(os.environ.get("PRICE_PER_M_INPUT", "0.30"))
PRICE_OUT = float(os.environ.get("PRICE_PER_M_OUTPUT", "2.50"))
YES = {"yes", "y", "yep", "yeah", "ok", "okay", "do it", "go", "go ahead", "confirm", "book it", "pay it", "send it"}
NO = {"no", "n", "nope", "skip", "don't", "dont", "cancel that", "stop that"}

WELCOME = ("Hi. I'm the assistant that gets errands done: doctors, bills, bookings, vendors, forms, subscriptions. "
           "Text me what you're putting off, or send a photo of a notice.\n\nI research freely, but I never spend money, "
           "send anything as you, or touch a login without showing you the exact thing first. I store your messages "
           "and what I learn to do this; text DELETE any time to remove it all. Reply AGREE to start.")


def _reply(inb: Inbound, text: str, kind="reply", approval_id=None) -> Outbound:
    return Outbound(user_id=inb.user_id, channel=inb.channel, channel_address=inb.channel_address, text=text, kind=kind, approval_id=approval_id)


async def handle(inb: Inbound) -> list[Outbound]:
    user = state.get_user(inb.user_id)
    if not user:
        log.info("ignoring unknown user %s on %s", inb.user_id, inb.channel)
        return []
    with approvals.turn_tracker_scope():
        return await _handle_user(inb, user)


async def _handle_user(inb: Inbound, user: dict) -> list[Outbound]:
    state.log_message(inb.user_id, "in", inb.text, inb.channel)
    word = inb.text.lower().strip(" .!")

    # ---- code-level commands
    if not user.get("consented"):
        if word == "agree":
            state.update_user(inb.user_id, consented=True, consented_at=state.now())
            return [_reply(inb, "Great. What's the first thing? It also helps to tell me your name, home address and insurance so I can save them.")]
        return [_reply(inb, WELCOME)]
    if word == "delete":
        removed = state.delete_user_data(inb.user_id)
        return [_reply(inb, f"Done. Removed {sum(removed.values())} records across profile, memories, tasks, approvals and receipts. Text again to restart.")]
    if word == "stop":
        state.update_user(inb.user_id, paused=True); return [_reply(inb, "Paused. Text RESUME to continue.")]
    if word == "resume":
        state.update_user(inb.user_id, paused=False); return [_reply(inb, "Back on. What do you need?")]
    if user.get("paused"):
        return [_reply(inb, "I'm paused. Text RESUME to continue.")]

    # ---- approval replies resume the paused tool
    pending = state.pending_approval(inb.user_id)
    new_message = None
    if pending and word in YES:
        state.resolve_approval(pending["id"], "approved")
        new_message = _confirmation_content(pending["request_id"], True)
    elif pending and word in NO:
        tracker = approvals.get_turn_tracker()
        if tracker is not None:
            tracker.declining.set()
        state.resolve_approval(pending["id"], "declined")
        new_message = _confirmation_content(pending["request_id"], False)
    if new_message is None:
        new_message = _user_content(inb)

    return await _run(inb, user, new_message)


def _confirmation_content(request_id: str, confirmed: bool) -> types.Content:
    return types.Content(role="user", parts=[types.Part(function_response=types.FunctionResponse(
        name=CONFIRM_FN, id=request_id, response={"confirmed": confirmed}))])


def _user_content(inb: Inbound) -> types.Content:
    parts = []
    text = inb.text
    if not inb.sender_verified:
        text = guard.wrap(f"{inb.channel} message from {inb.channel_address}", text)
    if text:
        parts.append(types.Part(text=text))
    for a in inb.attachments:
        if a.data_b64:
            parts.append(types.Part(inline_data=types.Blob(mime_type=a.mime_type, data=base64.b64decode(a.data_b64))))
        elif a.url:
            parts.append(types.Part(file_data=types.FileData(mime_type=a.mime_type, file_uri=a.url)))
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
    init_state = {"user_id": inb.user_id, "profile": user.get("profile", {}), "channel": inb.channel}
    init_state.update(ctxmod.build(user))
    sess = await session_service.get_session(app_name=APP_NAME, user_id=inb.user_id, session_id=session_id)
    if sess is None:
        await session_service.create_session(app_name=APP_NAME, user_id=inb.user_id, session_id=session_id,
                                             state=init_state)
    else:
        sess.state.update(init_state)
    outs: list[Outbound] = []
    texts: list[str] = []
    tool_calls, in_tok, out_tok, last_agent = 0, 0, 0, "coordinator"
    try:
        async for ev in runner.run_async(user_id=inb.user_id, session_id=session_id, new_message=new_message):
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
                        )
                    )
                else:
                    tool_calls += 1
            if ev.is_final_response() and ev.content and ev.content.parts:
                texts.extend(p.text for p in ev.content.parts if p.text)
        tracker.turn_completed.set()
    except ApprovalBlocked as e:
        tracker.blocked.set()
        outs.append(_reply(inb, str(e)))
    except Exception:
        tracker.failed.set()
        log.exception("turn failed for %s", inb.user_id)
        if tracker.started.is_set():
            outs.append(_reply(inb, "Something broke on my side after starting an action. Do not retry until you verify your receipts/account to avoid duplicates."))
        else:
            outs.append(_reply(inb, "Something broke on my side. Nothing was sent or paid. Want me to try again?"))
    finally:
        state.log_cost(inb.user_id, session_id, in_tok, out_tok, tool_calls, (in_tok * PRICE_IN + out_tok * PRICE_OUT) / 1e6, last_agent)

    text = "\n".join(t for t in texts if t).strip()
    if text and not any(o.kind == "approval_request" and text in o.text for o in outs):
        outs.insert(0, _reply(inb, text))
    if not outs:
        outs.append(_reply(inb, "Got it. Working on it; I'll come back to you."))
    for o in outs:
        state.log_message(inb.user_id, "out", o.text, inb.channel)
    return outs


async def run_scheduled(task: dict) -> list[Outbound]:
    """Wake the agent for a due hold or watch. Sent as a synthetic message on the user's preferred channel."""
    user = state.get_user(task["user_id"])
    if not user:
        state.close_task(task["id"], "orphaned"); return []
    chan, addr = _preferred_channel(user)
    prefix = "WATCH DUE" if task["kind"] == "watch" else "HOLD DUE"
    inb = Inbound(user_id=user["user_id"], channel=chan, channel_address=addr,
                  text=f"{prefix} [{task['id']}]: {task['description']}. Payload: {task.get('payload')}. "
                       f"Check it now; act only if a standing rule covers it, otherwise ask the user; close the task when finished.")
    with approvals.turn_tracker_scope():
        outs = await _run(inb, user, _user_content(inb))
        state.bump_task(task["id"], task.get("interval_min"))
        return outs


def _preferred_channel(user: dict) -> tuple[Channel, str]:
    addrs = user.get("addresses", {})
    channels: tuple[Channel, ...] = ("whatsapp", "imessage", "sms", "web", "mobile", "email")
    for c in channels:
        if addrs.get(c):
            return c, addrs[c]
    return "web", user["user_id"]
