"""End-to-end check of the approval mechanics on ADK 2 with a scripted model (no Gemini, no Firestore):
1. model calls a gated tool -> ADK pauses and emits adk_request_confirmation -> core turns it into an approval
2. user says YES -> core resumes with a FunctionResponse -> tool actually runs -> model replies with a receipt
3. user says NO even under kill_switch=True -> ADK rejects cleanly without raising ApprovalBlocked
"""
import asyncio
from decimal import Decimal
from types import SimpleNamespace as NS

import pytest
from google.adk.agents import LlmAgent
from google.adk.models import BaseLlm, LlmResponse
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.adk.tools import FunctionTool, ToolContext
from google.genai import types

from app import core
from app.envelope import Inbound
from app.harness import approvals
from app.harness.approvals import ApprovalBlocked, gated_tool

CALLS: list[float] = []


def pay_toll(amount: float, currency: str, summary: str, tool_context: ToolContext) -> dict:
    """Pay a toll. GATED."""
    del currency, summary, tool_context
    CALLS.append(amount)
    return {"paid": True, "confirmation": "TX-1"}


class ScriptedLlm(BaseLlm):
    """Turn 1: call pay_toll. Any later turn where the tool result is present: say a receipt or declined."""

    async def generate_content_async(self, llm_request, stream=False):
        del stream
        history = llm_request.contents
        tool_responses = [
            p.function_response
            for c in history
            for p in (c.parts or [])
            if p.function_response and p.function_response.name == "pay_toll"
        ]
        if any((fr.response or {}).get("paid") for fr in tool_responses):
            yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text="Paid $12.50. Confirmation TX-1.")]))
        elif tool_responses:
            yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text="Skipped paying the toll.")]))
        elif any(p.function_call and p.function_call.name == "pay_toll" for c in history for p in (c.parts or [])):
            yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text="Waiting for your approval.")]))
        else:
            yield LlmResponse(
                content=types.Content(
                    role="model",
                    parts=[
                        types.Part(
                            function_call=types.FunctionCall(
                                name="pay_toll",
                                args={"amount": 12.5, "currency": "USD", "summary": "Pay MassDOT toll 4471"},
                            )
                        )
                    ],
                )
            )


@pytest.fixture
def harness(monkeypatch):
    approvals_created: list[dict] = []
    spend_ops: list[tuple] = []
    f = NS(
        cfg={"kill_switch": False},
        user={
            "user_id": "u1",
            "daily_cap": 500.0,
            "paused": False,
            "admin_paused": False,
            "consented": True,
            "session_id": "s1",
            "profile": {},
        },
        spent=Decimal(0),
        rules=[],
        pending=None,
        approval_docs={},
        approval_transitions=[],
        spend_ops=spend_ops,
    )
    for mod in (approvals.state, core.state):
        monkeypatch.setattr(mod, "config", lambda: f.cfg, raising=False)
        monkeypatch.setattr(mod, "get_user", lambda _u: f.user, raising=False)
        monkeypatch.setattr(mod, "spent_today", lambda _u: float(f.spent), raising=False)
        monkeypatch.setattr(mod, "get_daily_spend_usd", lambda _u: f.spent, raising=False)
        monkeypatch.setattr(mod, "standing_rules", lambda _u: list(f.rules), raising=False)
        monkeypatch.setattr(
            mod,
            "reserve_spend",
            lambda uid, amt, cap, rid, **_kw: (spend_ops.append(("reserve", uid, amt, cap, rid)) or True),
            raising=False,
        )
        monkeypatch.setattr(
            mod,
            "commit_spend",
            lambda uid, rid, **_kw: (spend_ops.append(("commit", uid, rid)) or True),
            raising=False,
        )
        monkeypatch.setattr(
            mod,
            "release_spend",
            lambda uid, rid, **_kw: (spend_ops.append(("release", uid, rid)) or True),
            raising=False,
        )
    monkeypatch.setattr(core.state, "log_message", lambda *_a: None)
    monkeypatch.setattr(core.state, "log_cost", lambda *_a, **_k: None)
    monkeypatch.setattr(core.state, "pending_approval", lambda _u: f.pending)
    monkeypatch.setattr(core.state, "resolve_approval", lambda _a, _s: None)

    def resolve_approval_atomic(user_id, aid, from_statuses, to_status, *, check_expiry=True, ttl_minutes=30):
        del check_expiry, ttl_minutes
        doc = f.approval_docs.get(aid)
        if not doc or doc.get("user_id") != user_id:
            return "not_found", None
        if doc.get("status") not in set(from_statuses):
            return "conflict", dict(doc)
        doc["status"] = to_status
        f.approval_transitions.append((aid, tuple(from_statuses), to_status))
        return "ok", dict(doc)

    monkeypatch.setattr(core.state, "resolve_approval_atomic", resolve_approval_atomic)

    def create_approval(user_id, session_id, request_id, tool, args, summary):
        del session_id, summary
        aid = f"ap{len(approvals_created) + 1}"
        approvals_created.append({"id": aid, "request_id": request_id, "tool": tool, "args": args})
        f.approval_docs[aid] = {"id": aid, "user_id": user_id, "request_id": request_id, "status": "pending"}
        f.pending = f.approval_docs[aid]
        return aid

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
    # 1. paused: nothing paid, approval message shows Approval ID and exact total
    assert CALLS == []
    assert harness.spend_ops == []
    req = [o for o in outs if o.kind == "approval_request"]
    assert req and "Approval ID: ap1" in req[0].text and "Total: 12.5 USD" in req[0].text and "Pay MassDOT toll 4471" in req[0].text
    assert harness.approvals[0]["tool"] == "pay_toll"

    # 2. YES <id> resumes the exact paused call, reserves then commits spend once
    outs2 = asyncio.run(core.handle(Inbound(user_id="u1", channel="web", channel_address="u1", text="yes ap1")))
    assert CALLS == [12.5]
    assert [op[0] for op in harness.spend_ops] == ["reserve", "commit"]
    assert harness.approval_docs["ap1"]["status"] == "approved"
    assert any("TX-1" in o.text for o in outs2)


def test_standing_rule_skips_pause(harness):
    CALLS.clear()
    harness.user["session_id"] = "s2"
    harness.rules = [{"action": "pay_toll", "max_amount": 50}]
    outs = asyncio.run(core.handle(Inbound(user_id="u1", channel="web", channel_address="u1", text="pay toll")))
    assert CALLS == [12.5] and not [o for o in outs if o.kind == "approval_request"]
    assert [op[0] for op in harness.spend_ops] == ["reserve", "commit"]


def test_no_decline_succeeds_under_kill_switch_in_runner_and_wrapper_rechecks(harness):
    CALLS.clear()
    harness.user["session_id"] = "s3"
    outs = asyncio.run(core.handle(Inbound(user_id="u1", channel="web", channel_address="u1", text="pay this toll")))
    assert any(o.kind == "approval_request" for o in outs)
    assert CALLS == []
    assert harness.approvals and harness.approvals[0]["tool"] == "pay_toll"

    # Turn on kill_switch after pause, then resume with confirmed=False via Runner with tracker.declining set
    harness.cfg["kill_switch"] = True
    outs_no = asyncio.run(core.handle(Inbound(user_id="u1", channel="web", channel_address="u1", text="no ap1")))
    assert CALLS == []
    assert harness.spend_ops == []
    assert harness.approval_docs["ap1"]["status"] == "declined"
    assert any("Skipped" in o.text for o in outs_no)
    assert not any("paused right now" in o.text.lower() for o in outs_no)

    # Now pause a fresh session, flip kill_switch=True, and resume with confirmed=True -> must block with ApprovalBlocked
    harness.cfg["kill_switch"] = False
    harness.user["session_id"] = "s4"
    asyncio.run(core.handle(Inbound(user_id="u1", channel="web", channel_address="u1", text="pay this toll")))
    aid_2 = harness.approvals[-1]["id"]
    harness.cfg["kill_switch"] = True
    outs_yes = asyncio.run(core.handle(Inbound(user_id="u1", channel="web", channel_address="u1", text=f"yes {aid_2}")))
    assert CALLS == []
    assert harness.approval_docs[aid_2]["status"] == "pending"
    assert any("paused" in o.text.lower() for o in outs_yes)

    # Also verify wrapper directly blocks if invoked under kill_switch without going through needs_confirmation
    t_pay = gated_tool(pay_toll, "pay")
    with pytest.raises(ApprovalBlocked):
        t_pay.func(amount=12.5, currency="USD", summary="toll", tool_context=NS(state={"user_id": "u1"}))
    assert CALLS == []


def test_core_redacts_pan_before_create_approval_and_forwards_hint(harness, monkeypatch):
    def type_text_at(x: int, y: int, text: str, tool_context: ToolContext) -> dict:
        del x, y, text
        tool_context.request_confirmation(hint="Checkout payment input")
        tool_context.actions.skip_summarization = True
        return {"error": "needs confirmation"}

    class _PanLlm(BaseLlm):
        async def generate_content_async(self, llm_request, stream=False):
            del stream
            already_called = any(
                p.function_call and p.function_call.name == "type_text_at"
                for c in llm_request.contents
                for p in (c.parts or [])
            )
            if already_called:
                yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text="Waiting for approval.")]))
                return
            yield LlmResponse(
                content=types.Content(
                    role="model",
                    parts=[
                        types.Part(
                            function_call=types.FunctionCall(
                                name="type_text_at",
                                args={"x": 50, "y": 60, "text": "4111 1111 1111 1111"},
                            )
                        )
                    ],
                )
            )

    agent = LlmAgent(name="pan", model=_PanLlm(model="scripted"), instruction="x", tools=[FunctionTool(type_text_at)])
    svc = InMemorySessionService()
    monkeypatch.setattr(core, "session_service", svc)
    monkeypatch.setattr(core, "runner", Runner(agent=agent, app_name=core.APP_NAME, session_service=svc))

    outs = asyncio.run(core.handle(Inbound(user_id="u1", channel="web", channel_address="u1", text="enter card")))
    assert len(harness.approvals) == 1
    assert harness.approvals[0]["args"]["text"] == "****-****-****-1111"
    assert "4111 1111 1111 1111" not in str(harness.approvals[0])
    req = [o for o in outs if o.kind == "approval_request"]
    assert req and "Approval ID: ap1" in req[0].text and "Checkout payment input" in req[0].text
    assert "4111 1111 1111 1111" not in req[0].text
