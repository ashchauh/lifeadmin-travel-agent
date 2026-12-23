"""HTTP surface: one webhook per channel, an authenticated API for web/mobile, a scheduler tick, and ops."""
import logging
import os

from dotenv import load_dotenv
load_dotenv()

from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request, Response

from app import core
from app.channels import adapters
from app.envelope import Inbound
from app.harness import state

logging.basicConfig(level=logging.INFO)
app = FastAPI(title="lifeadmin")
API_KEY = os.environ.get("INTERNAL_API_KEY", "")


async def _process(inb: Inbound) -> None:
    outs = await core.handle(inb)
    await adapters.deliver(outs)


@app.post("/webhook/whatsapp")
async def whatsapp(request: Request, bg: BackgroundTasks):
    try:
        inb = adapters.WhatsApp.parse(dict(await request.form()))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if inb:
        bg.add_task(_process, inb)
    return Response(content="<Response></Response>", media_type="application/xml")


@app.post("/webhook/imessage")
async def imessage(request: Request, bg: BackgroundTasks, x_signature: str = Header(default="")):
    body = await request.body()
    if not adapters.IMessage.verify(body, x_signature):
        raise HTTPException(401)
    inb = adapters.IMessage.parse(await request.json())
    if inb:
        bg.add_task(_process, inb)
    return Response(status_code=202)


@app.post("/webhook/email")
async def email(request: Request, bg: BackgroundTasks):
    ctype = request.headers.get("content-type", "")
    payload = dict(await request.form()) if "form" in ctype else await request.json()
    inb = adapters.Email.parse(payload)
    if inb:
        bg.add_task(_process, inb)
    return Response(status_code=202)


@app.post("/api/message")
async def api_message(request: Request, x_user_id: str = Header(...), x_api_key: str = Header(default="")):
    """Web and mobile apps. Synchronous: returns the replies in the response body."""
    if API_KEY and x_api_key != API_KEY:
        raise HTTPException(401)
    try:
        inb = adapters.Web.parse(await request.json(), x_user_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    outs = await core.handle(inb)
    return {"replies": [o.model_dump() for o in outs]}


@app.post("/scheduler/tick")
async def scheduler_tick(x_api_key: str = Header(default="")):
    """Cloud Scheduler hits this every 5 minutes. Runs due holds and watches."""
    if API_KEY and x_api_key != API_KEY:
        raise HTTPException(401)
    ran = 0
    for t in state.due_tasks():
        outs = await core.run_scheduled(t)
        await adapters.deliver(outs)
        ran += 1
    return {"ran": ran}


@app.post("/voice/status")
async def voice_status(request: Request, bg: BackgroundTasks):
    """Twilio call status + the voice agent's transcript summary come back here and wake the agent."""
    form = dict(await request.form())
    if form.get("CallStatus") in ("completed", "no-answer", "busy", "failed"):
        docs = list(state.db().collection("tasks").where("kind", "==", "call").where("payload.call_sid", "==", form.get("CallSid")).limit(1).stream())
        if docs:
            t = docs[0].to_dict()
            user = state.get_user(t["user_id"])
            chan, addr = core._preferred_channel(user)
            inb = Inbound(user_id=t["user_id"], channel=chan, channel_address=addr,
                          text=f"CALL ENDED [{t['id']}] status={form.get('CallStatus')} result={form.get('Result', form.get('Summary', 'no summary'))}. Report to the user and close the task.")
            bg.add_task(_process, inb)
            state.close_task(t["id"], "done")
    return Response(status_code=200)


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
            "/scheduler/tick": "POST - background holds and watches",
            "/healthz": "GET - health probe"
        }
    }


@app.get("/healthz")
def healthz():
    return {"ok": True}
