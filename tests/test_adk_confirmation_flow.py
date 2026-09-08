"""End-to-end check of the approval mechanics on ADK 2 with a scripted model (no Gemini, no Firestore):
1. model calls a gated tool -> ADK pauses and emits adk_request_confirmation -> core turns it into an approval
2. user says YES -> core resumes with a FunctionResponse -> tool actually runs -> model replies with a receipt
"""
import asyncio
from types import SimpleNamespace as NS

import pytest
from google.adk.agents import LlmAgent
from google.adk.models import BaseLlm, LlmResponse
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.adk.tools import ToolContext
from google.genai import types

from app import core
from app.envelope import Inbound
from app.harness import approvals
from app.harness.approvals import gated_tool

CALLS = []


def pay_toll(amount: float, currency: str, summary: str, tool_context: ToolContext) -> dict:
    """Pay a toll. GATED."""
    CALLS.append(amount)
    return {"paid": True, "confirmation": "TX-1"}


class ScriptedLlm(BaseLlm):
    """Turn 1: call pay_toll. Any later turn where the tool result is present: say a receipt."""
    async def generate_content_async(self, llm_request, stream=False):
        history = llm_request.contents
        tool_ran = any(p.function_response and p.function_response.name == "pay_toll" and (p.function_response.response or {}).get("paid")
                       for c in history for p in (c.parts or []))
        if tool_ran:
            yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text="Paid $12.50. Confirmation TX-1.")]))
        elif any(p.function_call and p.function_call.name == "pay_toll" for c in history for p in (c.parts or [])):
            yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text="Waiting for your approval.")]))
        else:
            yield LlmResponse(content=types.Content(role="model", parts=[types.Part(function_call=types.FunctionCall(
                name="pay_toll", args={"amount": 12.5, "currency": "USD", "summary": "Pay MassDOT toll 4471"}))]))


@pytest.fixture
def harness(monkeypatch):
    approvals_created = []
    f = NS(cfg={"kill_switch": False}, user={"user_id": "u1", "daily_cap": 500.0, "paused": False, "consented": True,
                                             "session_id": "s1", "profile": {}}, spent=0.0, pending=None)
    for mod in (approvals.state, core.state):
        monkeypatch.setattr(mod, "config", lambda: f.cfg, raising=False)
        monkeypatch.setattr(mod, "get_user", lambda u: f.user, raising=False)
        monkeypatch.setattr(mod, "spent_today", lambda u: f.spent, raising=False)
    monkeypatch.setattr(core.state, "log_message", lambda *a: None)
    monkeypatch.setattr(core.state, "log_cost", lambda *a, **k: None)
    monkeypatch.setattr(core.state, "pending_approval", lambda u: f.pending)
    monkeypatch.setattr(core.state, "resolve_approval", lambda a, s: None)

    def create_approval(user_id, session_id, request_id, tool, args, summary):
        approvals_created.append({"request_id": request_id, "tool": tool, "args": args}); return "ap1"
    monkeypatch.setattr(core.state, "create_approval", create_approval)

    agent = LlmAgent(name="t", model=ScriptedLlm(model="scripted"), instruction="x", tools=[gated_tool(pay_toll, "pay")])
    svc = InMemorySessionService()
    monkeypatch.setattr(core, "session_service", svc)
    monkeypatch.setattr(core, "runner", Runner(agent=agent, app_name=core.APP_NAME, session_service=svc))
    f.approvals = approvals_created
    return f


def test_gated_tool_pauses_then_runs_after_yes(harness):
    CALLS.clear()
    inb = Inbound(user_id="u1", channel="web", channel_address="u1", text="pay this toll")
    outs = asyncio.run(core.handle(inb))
    # 1. paused: nothing paid, approval message shows exact total
    assert CALLS == []
    req = [o for o in outs if o.kind == "approval_request"]
    assert req and "Total: 12.5 USD" in req[0].text and "Pay MassDOT toll 4471" in req[0].text
    assert harness.approvals[0]["tool"] == "pay_toll"

    # 2. YES resumes the exact paused call
    harness.pending = {"id": "ap1", "request_id": harness.approvals[0]["request_id"]}
    outs2 = asyncio.run(core.handle(Inbound(user_id="u1", channel="web", channel_address="u1", text="yes")))
    assert CALLS == [12.5]
    assert any("TX-1" in o.text for o in outs2)


def test_standing_rule_skips_pause(harness):
    CALLS.clear()
    harness.user["session_id"] = "s2"
    # seed session state with a standing rule covering "pay" up to $50
    async def seed():
        await core.session_service.create_session(app_name=core.APP_NAME, user_id="u1", session_id="s2",
                                                  state={"user_id": "u1", "standing_rules": [{"action": "pay", "max_amount": 50}]})
    asyncio.run(seed())
    outs = asyncio.run(core.handle(Inbound(user_id="u1", channel="web", channel_address="u1", text="pay toll")))
    assert CALLS == [12.5] and not [o for o in outs if o.kind == "approval_request"]
