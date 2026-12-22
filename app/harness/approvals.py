"""The three approval levels, implemented on ADK 2's native tool confirmation.

FREE        read, research, draft, compare              -> plain FunctionTool
STANDING    approve once, then the rule applies         -> gated(kind) returns False when a standing rule matches
EVERY_TIME  money, sending as the user, credentials     -> gated(kind) returns True, ADK pauses the run,
                                                            the gateway shows the exact text/total, the user
                                                            answers, the gateway resumes with a FunctionResponse.

The model can never grant an approval. The only thing that flips a paused tool to "confirmed" is a
FunctionResponse the gateway builds after a human reply.
"""
import functools
import inspect
import os
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Callable

from google.adk.tools import FunctionTool, ToolContext

from app.harness import state

MONEY_KINDS = {"pay", "book", "buy", "subscribe"}
SEND_KINDS = {"send_as_user", "call_as_user"}
CREDENTIAL_KINDS = {"login", "credential"}
GATED = MONEY_KINDS | SEND_KINDS | CREDENTIAL_KINDS

GATED_TOOL_ACTIONS: MappingProxyType[str, str] = MappingProxyType({
    "send_email": "send_as_user",
    "send_whatsapp": "send_as_user",
    "place_call": "call_as_user",
    "create_calendar_event": "send_as_user",
    "fill_form": "send_as_user",
    "pay_on_site": "pay",
    "cancel_in_portal": "send_as_user",
    "book_flight": "book",
    "book_ground_travel": "book",
    "book_hotel": "book",
})


@dataclass
class TurnTracker:
    """Mutable thread-safe flags shared across ADK copied contexts and child tasks for one turn."""

    started: threading.Event = field(default_factory=threading.Event)
    failed: threading.Event = field(default_factory=threading.Event)
    blocked: threading.Event = field(default_factory=threading.Event)
    declining: threading.Event = field(default_factory=threading.Event)
    turn_completed: threading.Event = field(default_factory=threading.Event)


_turn_tracker: ContextVar[TurnTracker | None] = ContextVar("_turn_tracker", default=None)


def start_turn_tracker() -> TurnTracker:
    tracker = TurnTracker()
    _turn_tracker.set(tracker)
    return tracker


@contextmanager
def turn_tracker_scope() -> Iterator[TurnTracker]:
    """Bind a fresh TurnTracker for the duration of a turn and always reset on exit."""
    tracker = TurnTracker()
    token = _turn_tracker.set(tracker)
    try:
        yield tracker
    finally:
        _turn_tracker.reset(token)


def get_turn_tracker() -> TurnTracker | None:
    return _turn_tracker.get()


def mark_side_effect_started() -> None:
    tracker = _turn_tracker.get()
    if tracker is not None:
        tracker.started.set()


class ApprovalBlocked(Exception):
    """Raised inside the gate when policy forbids the action outright (kill switch, cap, paused)."""


def _matches_standing_rule(rules: list[dict], kind: str, args: dict) -> bool:
    action = args.get("action_label") or kind
    amount = float(args.get("amount") or args.get("total") or 0)
    for r in rules:
        if r["action"] != action:
            continue
        if r.get("max_amount") is not None and amount > float(r["max_amount"]):
            continue
        return True
    return False


def gated(kind: str) -> Callable[..., bool]:
    """Returns the require_confirmation callable for a tool of the given kind."""
    assert kind in GATED, f"unknown gated kind {kind}"

    def needs_confirmation(tool_context: ToolContext, **args) -> bool:
        user_id = tool_context.state.get("user_id")
        if state.config().get("kill_switch"):
            raise ApprovalBlocked("Actions are paused right now.")
        user = state.get_user(user_id) or {}
        if user.get("paused"):
            raise ApprovalBlocked("Your account is paused.")
        if kind in MONEY_KINDS:
            amount = float(args.get("amount") or args.get("total") or 0)
            cap = float(user.get("daily_cap", 0))
            if state.spent_today(user_id) + amount > cap:
                raise ApprovalBlocked(f"That would exceed your daily limit of ${cap:,.0f}.")
        if kind in CREDENTIAL_KINDS:
            return True  # never covered by a standing rule
        rules = tool_context.state.get("standing_rules") or []
        return not _matches_standing_rule(rules, kind, args)

    return needs_confirmation


def gated_tool(func, kind: str) -> FunctionTool:
    """Wrap a function as a gated ADK tool. The function's args should include the fields the user
    needs to see: `summary` (always), `amount`/`total` and `currency` for money, `recipient` and `text`
    for sending as the user."""
    gate = gated(kind)
    if inspect.iscoroutinefunction(func):
        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            mark_side_effect_started()
            return await func(*args, **kwargs)
    else:
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            mark_side_effect_started()
            return func(*args, **kwargs)
    wrapper._lifeadmin_kind = kind  # type: ignore[attr-defined]
    return FunctionTool(wrapper, require_confirmation=gate)


COMPUTER_ACTIONS = {"click_at", "type_text_at", "key_combination", "drag_and_drop"}


def describe_for_user(tool_name: str, args: dict) -> str:
    """Build the exact text the user sees before approving. Never summarise money or outbound text."""
    if tool_name in COMPUTER_ACTIONS:
        return _describe_computer_action(tool_name, args)
    lines = [args.get("summary") or tool_name.replace("_", " ")]
    if "total" in args or "amount" in args:
        amt = args.get("total") or args.get("amount")
        lines.append(f"Total: {amt} {args.get('currency', 'USD')}")
    if "recipient" in args:
        lines.append(f"To: {args['recipient']}")
    if "text" in args:
        lines.append("Message, exactly as it will be sent:\n" + str(args["text"]))
    lines.append("Reply YES to approve or NO to skip.")
    return "\n".join(lines)


def _describe_computer_action(tool_name: str, args: dict) -> str:
    """Computer-use calls carry x/y/text, not a summary or total. Show what will actually happen and,
    when the model supplied one, its own safety explanation; the checkout backstop's hint is separately
    surfaced by ADK as the confirmation hint and shown by the channel layer alongside this text."""
    what = {"click_at": "Click at the highlighted spot on the page", "type_text_at": f"Type: {args.get('text', '')}",
            "key_combination": f"Press {'+'.join(args.get('keys', []))}", "drag_and_drop": "Drag an item on the page"
            }.get(tool_name, tool_name)
    explanation = (args.get("safety_decision") or {}).get("explanation")
    lines = [what]
    if explanation:
        lines.append(f"Why this needs approval: {explanation}")
    lines.append("This looks like a checkout, payment, or final submission step. Reply YES to continue or NO to stop here.")
    return "\n".join(lines)


def build_receipt(user_id: str, kind: str, args: dict, result: dict) -> None:
    state.write_receipt(user_id, kind, {"summary": args.get("summary"), "amount": args.get("total") or args.get("amount"),
                                        "currency": args.get("currency"), "result": result})
