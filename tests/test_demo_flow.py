"""A scripted rehearsal of the exact demo: 'book me a commute from Boston to New York.'

Uses a fake LLM (no Gemini call) and a fake Duffel client (no network) so we can prove, right now, that:
  1. the coordinator asks a clarifying question when the date/time is missing
  2. it searches and presents options succinctly
  3. picking one triggers request_approval with the EXACT offer and total
  4. nothing books until YES
  5. YES resumes the paused tool and it actually calls book_flight
  6. a receipt comes back

This does not prove Gemini's own phrasing or Duffel's real inventory — those need live credentials. It
proves the harness around them is wired correctly.
"""
import asyncio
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
from app.harness.approvals import gated_tool

BOOKED = []


def search_flights(origin: str, destination: str, depart_date: str) -> dict:
    """Search flights. Free."""
    return {"offers": [
        {"offer_id": "off_A", "airline": "JetBlue", "legs": [f"{origin}->{destination} 7:05am"], "total": "184.40", "currency": "USD"},
        {"offer_id": "off_B", "airline": "Delta", "legs": [f"{origin}->{destination} 9:15am"], "total": "221.00", "currency": "USD"},
        {"offer_id": "off_C", "airline": "American", "legs": [f"{origin}->{destination} 1:40pm"], "total": "199.50", "currency": "USD"},
    ]}


def book_flight(offer_id: str, total: str, currency: str, summary: str, tool_context: ToolContext) -> dict:
    """Book a flight. GATED."""
    BOOKED.append((offer_id, total))
    return {"order_id": "ORD-9F21", "pnr": "K7QXNP", "summary": summary, "total": total, "currency": currency}


class ScriptedTravelAgent(BaseLlm):
    """Mimics the real coordinator+travel playbook against a fixed script, turn by turn, keyed off what
    the user actually said and what has happened in the session so far."""

    async def generate_content_async(self, llm_request, stream=False):
        history = llm_request.contents
        user_texts = [p.text for c in history if c.role == "user" for p in (c.parts or []) if p.text]
        last_user = user_texts[-1] if user_texts else ""
        tool_ran = any(p.function_response and p.function_response.name == "book_flight" for c in history for p in (c.parts or []))

        if tool_ran:
            yield LlmResponse(content=types.Content(role="model", parts=[types.Part(
                text="Booked. JetBlue BOS to JFK, 7:05am Thu. Confirmation K7QXNP. Want it on your calendar?")]))
            return
        if any(p.function_call and p.function_call.name == "book_flight" for c in history for p in (c.parts or [])):
            yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text="Waiting for your approval.")]))
            return
        if "thursday" not in last_user.lower() and "search" not in [t for c in history for p in (c.parts or []) if p.function_call for t in [p.function_call.name]]:
            if not any(p.function_response and p.function_response.name == "search_flights" for c in history for p in (c.parts or [])):
                yield LlmResponse(content=types.Content(role="model", parts=[types.Part(
                    text="Sure — what day are you headed to New York, and do you want a one-way or a same-day return?")]))
                return
        if any(p.function_response and p.function_response.name == "search_flights" for c in history for p in (c.parts or [])):
            if last_user.strip().upper() in ("A", "B", "C") or "jetblue" in last_user.lower():
                yield LlmResponse(content=types.Content(role="model", parts=[types.Part(function_call=types.FunctionCall(
                    name="book_flight", args={"offer_id": "off_A", "total": "184.40", "currency": "USD",
                                              "summary": "JetBlue BOS-JFK Thu 7:05am"}))]))
                return
            yield LlmResponse(content=types.Content(role="model", parts=[types.Part(
                text="A) JetBlue 7:05am $184.40\nB) Delta 9:15am $221.00\nC) American 1:40pm $199.50\nWhich one?")]))
            return
        yield LlmResponse(content=types.Content(role="model", parts=[types.Part(function_call=types.FunctionCall(
            name="search_flights", args={"origin": "BOS", "destination": "JFK", "depart_date": "2026-09-10"}))]))


@pytest.fixture
def demo(monkeypatch):
    f = NS(user={"user_id": "demo", "consented": True, "paused": False, "session_id": "demo-s1", "profile": {},
                "daily_cap": 500.0},
          pending=None, approvals=[], approval_docs={})
    monkeypatch.setattr(core.state, "get_user", lambda u: f.user)
    monkeypatch.setattr(core.state, "log_message", lambda *a: None)
    monkeypatch.setattr(core.state, "log_cost", lambda *a, **k: None)
    monkeypatch.setattr(core.state, "update_user", lambda u, **k: f.user.update(k))
    monkeypatch.setattr(core.state, "pending_approval", lambda u: f.pending)
    monkeypatch.setattr(core.state, "resolve_approval", lambda a, s: None)

    def resolve_approval_atomic(user_id, aid, from_statuses, to_status, *, check_expiry=True, ttl_minutes=30):
        del check_expiry, ttl_minutes
        doc = f.approval_docs.get(aid)
        if not doc or doc.get("user_id") != user_id:
            return "not_found", None
        if doc.get("status") not in set(from_statuses):
            return "conflict", dict(doc)
        doc["status"] = to_status
        return "ok", dict(doc)

    monkeypatch.setattr(core.state, "resolve_approval_atomic", resolve_approval_atomic)
    monkeypatch.setattr(core.state, "config", lambda: {"kill_switch": False})
    monkeypatch.setattr(core.state, "spent_today", lambda u: 0.0)
    monkeypatch.setattr(core.state, "get_daily_spend_usd", lambda u: 0.0)
    monkeypatch.setattr(core.state, "standing_rules", lambda u: [])
    monkeypatch.setattr(core.state, "reserve_spend", lambda *a, **k: True)
    monkeypatch.setattr(core.state, "commit_spend", lambda *a, **k: True)
    monkeypatch.setattr(core.state, "release_spend", lambda *a, **k: True)

    def create_approval(user_id, session_id, request_id, tool, args, summary):
        del session_id, summary
        f.approvals.append({"request_id": request_id, "tool": tool, "args": args})
        f.approval_docs["ap1"] = {"id": "ap1", "user_id": user_id, "request_id": request_id, "status": "pending"}
        f.pending = f.approval_docs["ap1"]
        return "ap1"
    monkeypatch.setattr(core.state, "create_approval", create_approval)

    agent = LlmAgent(name="coordinator", model=ScriptedTravelAgent(model="scripted"), instruction="x",
                     tools=[FunctionTool(search_flights), gated_tool(book_flight, "book")])
    svc = InMemorySessionService()
    monkeypatch.setattr(core, "session_service", svc)
    monkeypatch.setattr(core, "runner", Runner(agent=agent, app_name=core.APP_NAME, session_service=svc))
    return f


def say(text):
    return asyncio.run(core.handle(Inbound(user_id="demo", channel="web", channel_address="demo", text=text)))


def test_full_demo_rehearsal(demo, capsys):
    BOOKED.clear()
    transcript = []

    def log(who, text):
        transcript.append(f"{who}: {text}")

    log("YOU", "book me a commute from Boston to New York")
    r1 = say("book me a commute from Boston to New York")
    log("AGENT", r1[0].text)
    assert "what day" in r1[0].text.lower()
    assert BOOKED == []  # nothing searched or booked yet — this is the clarifying question

    log("YOU", "Thursday, one way is fine")
    r2 = say("Thursday, one way is fine")
    log("AGENT", r2[0].text)
    assert "JetBlue" in r2[0].text and "Delta" in r2[0].text and "$184.40" in r2[0].text
    assert BOOKED == []  # options shown, nothing booked

    log("YOU", "A")
    r3 = say("A")
    log("AGENT", r3[0].text)
    req = [o for o in r3 if o.kind == "approval_request"]
    assert req, "expected a pause for approval before booking"
    assert "Total: 184.40 USD" in req[0].text and "JetBlue BOS-JFK" in req[0].text
    assert BOOKED == [], "must not book before the user says yes"

    log("YOU", "yes ap1")
    r4 = say("yes ap1")
    log("AGENT", r4[0].text)
    assert BOOKED == [("off_A", "184.40")], "book_flight must run exactly once, with the approved offer and total"
    assert demo.approval_docs["ap1"]["status"] == "approved"
    assert "K7QXNP" in r4[0].text

    with capsys.disabled():
        print("\n----- DEMO REHEARSAL TRANSCRIPT -----")
        for line in transcript:
            print(line)
        print("--------------------------------------\n")
