"""HTTP surface: one webhook per channel, an authenticated API for web/mobile, a scheduler tick, and ops."""
import asyncio
from contextlib import asynccontextmanager
import json
import logging
import os
import uuid

from dotenv import load_dotenv

load_dotenv()

from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request, Response
from google.auth import exceptions as google_auth_exceptions
import httpx
from pydantic import ValidationError

from app import auth, core
from app.channels import adapters
from app.envelope import Inbound
from app.harness import guard, state, tasks_queue

logging.basicConfig(level=logging.INFO)
log = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        yield
    finally:
        try:
            await adapters.close_http_client()
        finally:
            await tasks_queue.close_http_client()


app = FastAPI(title="lifeadmin", lifespan=lifespan)

_SCHEDULER_MAX_CONCURRENCY = 5
_SCHEDULER_LEASE_SECONDS = 300

_VOICE_TERMINAL_STATUS = {
    "completed": "done",
    "no-answer": "no-answer",
    "busy": "busy",
    "failed": "failed",
}


async def _process(inb: Inbound) -> None:
    outs = await core.handle(inb)
    await adapters.deliver(outs)


async def _dispatch(inb: Inbound, bg: BackgroundTasks) -> None:
    try:
        mode = tasks_queue.dispatch_mode()
    except ValueError as exc:
        log.error("Invalid async dispatch configuration: %s", exc)
        raise HTTPException(status_code=500, detail="Invalid async dispatch configuration.") from exc
    if mode == "inline":
        bg.add_task(_process, inb)
        return
    try:
        await tasks_queue.enqueue_inbound(inb)
    except (ValueError, RuntimeError, httpx.HTTPError, google_auth_exceptions.GoogleAuthError) as exc:
        log.exception("Failed to enqueue inbound task for channel=%s", inb.channel)
        raise HTTPException(status_code=503, detail="Unable to enqueue webhook task.") from exc


async def _parse_string_form(
    request: Request,
    *,
    allow_multipart: bool = True,
) -> tuple[list[tuple[str, str]], dict[str, str]]:
    """Parse form fields, closing FormData handles and rejecting multipart file uploads with HTTP 400."""
    if not allow_multipart:
        ctype = request.headers.get("content-type", "").lower()
        if "multipart/form-data" in ctype:
            raise HTTPException(status_code=400, detail="Multipart file uploads are not supported.")
    try:
        form = await request.form()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid form payload.") from exc
    try:
        items: list[tuple[str, str]] = []
        as_dict: dict[str, str] = {}
        for k, v in form.multi_items():
            if not isinstance(v, str):
                raise HTTPException(status_code=400, detail="Multipart file uploads are not supported.")
            items.append((k, v))
            as_dict[k] = v
        return items, as_dict
    finally:
        await form.close()


def _parse_json_bytes_as_dict(raw: bytes) -> dict:
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload.") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="JSON body must be an object.")
    return payload


async def _parse_json_dict(request: Request) -> dict:
    return _parse_json_bytes_as_dict(await request.body())


@app.post("/webhook/whatsapp")
async def whatsapp(
    request: Request,
    bg: BackgroundTasks,
    x_twilio_signature: str = Header(default=""),
):
    url = auth.require_twilio_precheck(request, x_twilio_signature)
    items, form_dict = await _parse_string_form(request, allow_multipart=False)
    if not auth.verify_twilio_signature(url, items, x_twilio_signature):
        raise HTTPException(status_code=401, detail="Invalid Twilio signature.")
    try:
        inb = adapters.WhatsApp.parse(form_dict)
    except (ValueError, ValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if inb:
        await _dispatch(inb, bg)
    return Response(content="<Response></Response>", media_type="application/xml")


@app.post("/webhook/imessage")
async def imessage(request: Request, bg: BackgroundTasks, x_signature: str = Header(default="")):
    if not os.environ.get("IMESSAGE_WEBHOOK_SECRET", "").strip() or not x_signature.strip():
        raise HTTPException(status_code=401, detail="Missing or unconfigured iMessage signature.")
    body = await request.body()
    if not adapters.IMessage.verify(body, x_signature):
        raise HTTPException(status_code=401, detail="Invalid iMessage signature.")
    payload = _parse_json_bytes_as_dict(body)
    try:
        inb = adapters.IMessage.parse(payload)
    except (ValueError, ValidationError, TypeError, AttributeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if inb:
        await _dispatch(inb, bg)
    return Response(status_code=202)


@app.post("/webhook/email")
async def email(
    request: Request,
    bg: BackgroundTasks,
    authorization: str = Header(default=""),
):
    auth.verify_email_webhook(authorization)
    ctype = request.headers.get("content-type", "").lower()
    if "form" in ctype:
        _items, payload_form = await _parse_string_form(request)
        payload: dict = payload_form
    else:
        payload = await _parse_json_dict(request)
    try:
        inb = adapters.Email.parse(payload)
    except (ValueError, ValidationError, KeyError, TypeError, AttributeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if inb:
        await _dispatch(inb, bg)
    return Response(status_code=202)


@app.post("/api/message")
async def api_message(
    request: Request,
    authorization: str = Header(default=""),
):
    """Web and mobile apps. Synchronous: returns the replies in the response body."""
    claims = auth.verify_google_oidc(authorization)
    user = state.find_user_by_oidc_sub(claims["sub"])
    if not user or not isinstance(user.get("user_id"), str) or not user["user_id"].strip():
        raise HTTPException(status_code=403, detail="User account is not linked to this identity.")
    payload = await _parse_json_dict(request)
    try:
        inb = adapters.Web.parse(payload, user["user_id"])
    except (ValueError, ValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    outs = await core.handle(inb)
    return {"replies": [o.model_dump() for o in outs]}


@app.post("/scheduler/tick")
async def scheduler_tick(
    x_api_key: str = Header(default=""),
    authorization: str = Header(default=""),
):
    """Cloud Scheduler hits this every 5 minutes. Runs leased due holds and watches concurrently."""
    auth.verify_scheduler_auth(x_api_key, authorization)
    owner_token = f"tick-{uuid.uuid4().hex[:12]}"
    leased = state.lease_due_tasks(owner_token, lease_seconds=_SCHEDULER_LEASE_SECONDS)
    if not leased:
        return {"ran": 0, "failed": 0}

    sem = asyncio.Semaphore(_SCHEDULER_MAX_CONCURRENCY)

    async def _run_one(task: dict) -> bool:
        async with sem:
            try:
                outs = await core.run_scheduled(task)
                await adapters.deliver(outs)
                return True
            except Exception:
                log.exception("Scheduled task %s failed", task.get("id"))
                return False
            finally:
                tid = task.get("id")
                if isinstance(tid, str) and tid:
                    try:
                        state.release_task_lease(tid, owner_token)
                    except Exception:
                        log.warning("Failed to release lease for task %s", tid, exc_info=True)

    results = await asyncio.gather(*(_run_one(t) for t in leased))
    ran = sum(1 for ok in results if ok)
    failed = len(results) - ran
    return {"ran": ran, "failed": failed}


@app.post("/voice/status")
async def voice_status(
    request: Request,
    bg: BackgroundTasks,
    x_twilio_signature: str = Header(default=""),
):
    """Twilio call status + the voice agent's transcript summary come back here and wake the agent."""
    url = auth.require_twilio_precheck(request, x_twilio_signature)
    items, form_dict = await _parse_string_form(request, allow_multipart=False)
    if not auth.verify_twilio_signature(url, items, x_twilio_signature):
        raise HTTPException(status_code=401, detail="Invalid Twilio signature.")
    call_sid = (form_dict.get("CallSid") or "").strip()
    if not call_sid:
        raise HTTPException(status_code=400, detail="Missing CallSid.")
    raw_status = (form_dict.get("CallStatus") or "").strip()
    terminal_status = _VOICE_TERMINAL_STATUS.get(raw_status)
    if terminal_status:
        raw_task_id = request.query_params.get("task_id")
        task_id = raw_task_id.strip() if isinstance(raw_task_id, str) and raw_task_id.strip() else None
        t = state.claim_call_task(call_sid, terminal_status, task_id=task_id)
        if t:
            uid = t.get("user_id")
            user = state.get_user(uid) if isinstance(uid, str) and uid.strip() else None
            if not user:
                state.close_task(t["id"], "orphaned")
                return Response(status_code=200)
            chan, addr = core._preferred_channel(user)
            raw_result = form_dict.get("Result") or form_dict.get("Summary") or "no summary"
            wrapped_result = guard.wrap(f"voice call {call_sid}", raw_result)
            inb = Inbound(
                user_id=t["user_id"],
                channel=chan,
                channel_address=addr,
                text=(
                    f"CALL ENDED [{t['id']}] status={raw_status} result={wrapped_result}. "
                    "Report to the user and close the task."
                ),
                external_id=f"voice:{t['id']}:{call_sid}",
                sender_verified=False,
                wrap_text=False,
            )
            await _dispatch(inb, bg)
    return Response(status_code=200)


@app.post("/tasks/process")
async def process_task(
    request: Request,
    x_api_key: str = Header(default=""),
    authorization: str = Header(default=""),
):
    """Cloud Tasks target endpoint processing queued Inbound turns."""
    auth.verify_tasks_auth(x_api_key, authorization)
    payload = await _parse_json_dict(request)
    try:
        inb = Inbound.model_validate(payload)
    except (ValueError, ValidationError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid Inbound payload: {exc}") from exc
    await _process(inb)
    return {"ok": True}


@app.get("/")
def index():
    return {
        "status": "ok",
        "service": "lifeadmin-core",
        "version": "2.0.0",
        "adk": "ADK 2.x",
        "endpoints": {
            "/api/message": "POST - web/mobile chat turn",
            "/webhook/whatsapp": "POST - Twilio webhook",
            "/webhook/imessage": "POST - iMessage webhook",
            "/webhook/email": "POST - SendGrid webhook",
            "/tasks/process": "POST - Cloud Tasks inbound worker",
            "/scheduler/tick": "POST - background holds and watches",
            "/healthz": "GET - health probe"
        }
    }


@app.get("/healthz")
def healthz():
    return {"ok": True}
