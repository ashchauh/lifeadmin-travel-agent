"""The three approval levels, implemented on ADK 2's native tool confirmation.

FREE        read, research, draft, compare              -> plain FunctionTool
STANDING    approve once, then the rule applies         -> gated(kind) returns False when a standing rule matches
EVERY_TIME  money, sending as the user, credentials     -> gated(kind) returns True, ADK pauses the run,
                                                            the gateway shows the exact text/total, the user
                                                            answers, the gateway resumes with a FunctionResponse.

The model can never grant an approval. The only thing that flips a paused tool to "confirmed" is a
FunctionResponse the gateway builds after a human reply.
"""
import copy
import functools
import inspect
import json
import logging
import os
import re
import threading
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from decimal import ROUND_CEILING, Decimal, InvalidOperation, Overflow
from types import MappingProxyType
from typing import Any

from google.adk.tools import FunctionTool, ToolContext

from app.harness import state

log = logging.getLogger(__name__)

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

_CURRENCY_RE = re.compile(r"[A-Z]{3}")
_PAN_RE = re.compile(r"(?<!\d)(?:\d[ -]?){11,}\d(?!\d)")
_MAX_USD_AMOUNT = Decimal("1e12")
_MIN_USD_EXPONENT = -18
_MAX_DECIMAL_STR_LEN = 64
_FX_QUANTIZE_UNIT = Decimal("0.000000000001")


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


def _parse_non_negative_decimal(value: Any, label: str) -> Decimal:
    if isinstance(value, bool) or value is None:
        raise ApprovalBlocked(f"Invalid {label}.")
    raw_str = value.strip() if isinstance(value, str) else str(value)
    if not raw_str or len(raw_str) > _MAX_DECIMAL_STR_LEN:
        raise ApprovalBlocked(f"Invalid {label}.")
    try:
        dec = Decimal(raw_str)
    except (InvalidOperation, ValueError) as exc:
        raise ApprovalBlocked(f"Invalid {label}.") from exc
    if not dec.is_finite() or dec < 0 or dec > _MAX_USD_AMOUNT:
        raise ApprovalBlocked(f"Invalid {label}.")
    exp = dec.as_tuple().exponent
    if not isinstance(exp, int) or exp < _MIN_USD_EXPONENT:
        raise ApprovalBlocked(f"Invalid {label}.")
    return Decimal(0) if dec == 0 else dec


def _extract_amount(args: dict[str, Any]) -> Decimal:
    """Extract a validated non-negative Decimal amount, failing closed when missing or conflicting."""
    raw_amount = args.get("amount")
    raw_total = args.get("total")
    has_amount = raw_amount is not None
    has_total = raw_total is not None
    if has_amount and has_total:
        amt = _parse_non_negative_decimal(raw_amount, "amount")
        tot = _parse_non_negative_decimal(raw_total, "total")
        if amt != tot:
            raise ApprovalBlocked("Conflicting amount and total values.")
        return amt
    if has_amount:
        return _parse_non_negative_decimal(raw_amount, "amount")
    if has_total:
        return _parse_non_negative_decimal(raw_total, "total")
    raise ApprovalBlocked("Missing spend amount.")


def _to_usd(amount: Decimal, currency: Any) -> Decimal:
    """Convert amount to USD via optional FX_RATES_TO_USD JSON map, failing closed on unknown currencies."""
    if currency is None or currency == "":
        curr = "USD"
    elif isinstance(currency, str):
        curr = currency.strip().upper()
    else:
        raise ApprovalBlocked("Invalid currency code.")
    if not _CURRENCY_RE.fullmatch(curr):
        raise ApprovalBlocked(f"Invalid currency code: {currency!r}.")
    if curr == "USD":
        return amount
    raw_fx = os.environ.get("FX_RATES_TO_USD", "").strip()
    if not raw_fx:
        raise ApprovalBlocked(f"Cannot verify daily limit for {curr} without FX_RATES_TO_USD.")
    try:
        parsed_fx = json.loads(raw_fx)
    except ValueError as exc:
        raise ApprovalBlocked("Invalid FX_RATES_TO_USD configuration.") from exc
    if not isinstance(parsed_fx, dict):
        raise ApprovalBlocked("Invalid FX_RATES_TO_USD configuration.")
    normalized_fx = {str(k).strip().upper(): v for k, v in parsed_fx.items()}
    if curr not in normalized_fx:
        raise ApprovalBlocked(f"No USD exchange rate configured for {curr}.")
    rate = _parse_non_negative_decimal(normalized_fx[curr], f"FX rate for {curr}")
    if rate <= 0:
        raise ApprovalBlocked(f"Invalid USD exchange rate for {curr}.")
    try:
        usd = amount * rate
        if not usd.is_finite() or usd > _MAX_USD_AMOUNT:
            raise ApprovalBlocked("Converted spend amount exceeds supported range.")
        exp = usd.as_tuple().exponent
        if isinstance(exp, int) and exp < -12:
            usd = usd.quantize(_FX_QUANTIZE_UNIT, rounding=ROUND_CEILING)
    except (InvalidOperation, Overflow) as exc:
        raise ApprovalBlocked("Converted spend amount exceeds supported range.") from exc
    return Decimal(0) if usd == 0 else usd


def _check_policy(user_id: Any) -> dict[str, Any]:
    """Fail-closed policy check for global kill switch and user/admin pause flags."""
    try:
        cfg = state.config()
    except Exception as exc:
        raise ApprovalBlocked("Unable to verify safety policy; actions are paused right now.") from exc
    if not isinstance(cfg, dict):
        raise ApprovalBlocked("Unable to verify safety policy; actions are paused right now.")
    if cfg.get("kill_switch"):
        raise ApprovalBlocked("Actions are paused right now.")
    if not isinstance(user_id, str) or not user_id.strip():
        raise ApprovalBlocked("Missing user identity; actions are paused.")
    try:
        user = state.get_user(user_id)
    except Exception as exc:
        raise ApprovalBlocked("Unable to verify account status; actions are paused right now.") from exc
    if not isinstance(user, dict):
        raise ApprovalBlocked("Account not found; actions are paused.")
    if user.get("admin_paused"):
        raise ApprovalBlocked("Your account has been paused by an administrator.")
    if user.get("paused"):
        raise ApprovalBlocked("Your account is paused.")
    return user


def _daily_cap_usd(user: dict[str, Any]) -> Decimal:
    raw_cap = user.get("daily_cap")
    if raw_cap is None:
        raise ApprovalBlocked("Daily spend limit is not configured.")
    return _parse_non_negative_decimal(raw_cap, "daily limit")


def _matches_standing_rule(
    rules: list[dict],
    kind: str,
    args: dict[str, Any],
    action_label: str | None = None,
) -> bool:
    if kind in CREDENTIAL_KINDS:
        return False
    target_action = action_label if action_label is not None else args.get("action_label")
    if not isinstance(target_action, str) or not target_action.strip():
        return False
    amount_usd = _to_usd(_extract_amount(args), args.get("currency")) if kind in MONEY_KINDS else Decimal(0)
    for r in rules:
        if not isinstance(r, dict) or r.get("active") is False:
            continue
        if r.get("action") != target_action:
            continue
        if kind in MONEY_KINDS:
            raw_max = r.get("max_amount")
            if raw_max is None:
                continue
            try:
                rule_cap = _parse_non_negative_decimal(raw_max, "standing rule max_amount")
            except ApprovalBlocked:
                continue
            if rule_cap <= 0 or amount_usd > rule_cap:
                continue
        return True
    return False


def gated(kind: str, action_label: str | None = None) -> Callable[..., bool]:
    """Returns the require_confirmation callable for a tool of the given kind."""
    if kind not in GATED:
        raise ValueError(f"unknown gated kind {kind!r}")

    def needs_confirmation(tool_context: ToolContext, **args) -> bool:
        tracker = get_turn_tracker()
        if tracker is not None and tracker.declining.is_set():
            return True
        user_id = tool_context.state.get("user_id")
        user = _check_policy(user_id)
        if kind in MONEY_KINDS:
            amount_usd = _to_usd(_extract_amount(args), args.get("currency"))
            cap_usd = _daily_cap_usd(user)
            try:
                spent_raw = state.get_daily_spend_usd(user_id)
            except Exception as exc:
                raise ApprovalBlocked("Unable to verify daily spend limit right now.") from exc
            spent_usd = _parse_non_negative_decimal(spent_raw, "daily spend")
            try:
                projected = spent_usd + amount_usd
            except (InvalidOperation, Overflow) as exc:
                raise ApprovalBlocked("Daily spend calculation overflow.") from exc
            if projected > cap_usd:
                raise ApprovalBlocked(f"That would exceed your daily limit of ${cap_usd:,.0f}.")
        if kind in CREDENTIAL_KINDS:
            return True  # never covered by a standing rule
        try:
            rules = state.standing_rules(user_id)
        except Exception as exc:
            raise ApprovalBlocked("Unable to verify standing rules right now.") from exc
        if not isinstance(rules, list):
            return True
        return not _matches_standing_rule(rules, kind, args, action_label=action_label)

    return needs_confirmation


def policy_only_confirmation() -> Callable[..., bool]:
    """Always require explicit user confirmation unless blocked by global/account policy (never auto-approved)."""

    def _always_confirm(tool_context: ToolContext, **args) -> bool:
        del args
        tracker = get_turn_tracker()
        if tracker is not None and tracker.declining.is_set():
            return True
        _check_policy(tool_context.state.get("user_id"))
        return True

    return _always_confirm


def _extract_bound_args(sig: inspect.Signature, args: tuple, kwargs: dict) -> dict[str, Any]:
    bound = sig.bind_partial(*args, **kwargs)
    bound.apply_defaults()
    return dict(bound.arguments)


def track_side_effect(func: Callable[..., Any]) -> Callable[..., Any]:
    """Wrap a non-money confirmed tool to re-check policy/decline and mark side effects started on execution."""
    sig = inspect.signature(func)
    if inspect.iscoroutinefunction(func):

        @functools.wraps(func)
        async def async_wrapper(*args, **kwargs):
            tracker = get_turn_tracker()
            if tracker is not None and tracker.declining.is_set():
                raise ApprovalBlocked("This action was declined.")
            bound_args = _extract_bound_args(sig, args, kwargs)
            tc = bound_args.get("tool_context")
            uid = tc.state.get("user_id") if tc is not None else None
            _check_policy(uid)
            mark_side_effect_started()
            return await func(*args, **kwargs)

        return async_wrapper

    @functools.wraps(func)
    def sync_wrapper(*args, **kwargs):
        tracker = get_turn_tracker()
        if tracker is not None and tracker.declining.is_set():
            raise ApprovalBlocked("This action was declined.")
        bound_args = _extract_bound_args(sig, args, kwargs)
        tc = bound_args.get("tool_context")
        uid = tc.state.get("user_id") if tc is not None else None
        _check_policy(uid)
        mark_side_effect_started()
        return func(*args, **kwargs)

    return sync_wrapper


def _should_release_spend(res: Any) -> bool:
    if not isinstance(res, dict):
        return False
    if res.get("simulation_mode") is True:
        return True
    status = res.get("status")
    if status == "pending_reconciliation":
        return False
    if status == "failed":
        return res.get("refunded") is True or not res.get("payment_intent")
    if status in {"error", "unsupported"}:
        return True
    if res.get("outcome") in {"needs_human", "error"}:
        return True
    return "error" in res and not res.get("payment_intent")


def _reserve_for_execution(kind: str, bound_args: dict[str, Any]) -> tuple[str, str | None, str | None]:
    tracker = get_turn_tracker()
    if tracker is not None and tracker.declining.is_set():
        raise ApprovalBlocked("This action was declined.")
    tc = bound_args.get("tool_context")
    uid = tc.state.get("user_id") if tc is not None else None
    user = _check_policy(uid)
    if not isinstance(uid, str):
        raise ApprovalBlocked("Missing user identity; actions are paused.")
    if kind not in MONEY_KINDS:
        return uid, None, None
    amount_usd = _to_usd(_extract_amount(bound_args), bound_args.get("currency"))
    cap_usd = _daily_cap_usd(user)
    spend_day = state.utc_day()
    rid = uuid.uuid4().hex
    try:
        reserved = state.reserve_spend(uid, amount_usd, cap_usd, rid, day=spend_day)
    except Exception as exc:
        raise ApprovalBlocked("Unable to reserve daily spend limit right now.") from exc
    if not reserved:
        raise ApprovalBlocked(f"That would exceed your daily limit of ${cap_usd:,.0f}.")
    return uid, rid, spend_day


def _finalize_spend(uid: str, rid: str | None, spend_day: str | None, res: Any) -> None:
    if rid is None:
        return
    if _should_release_spend(res):
        try:
            state.release_spend(uid, rid, day=spend_day)
        except Exception:
            log.exception("Failed to release spend reservation %s for user %s", rid, uid)
    else:
        try:
            state.commit_spend(uid, rid, day=spend_day)
        except Exception:
            log.exception("Failed to commit spend reservation %s for user %s; leaving reserved", rid, uid)


def _release_spend_on_error(uid: str, rid: str | None, spend_day: str | None) -> None:
    if rid is None:
        return
    try:
        state.release_spend(uid, rid, day=spend_day)
    except Exception:
        log.exception("Failed to release spend reservation %s for user %s after tool error", rid, uid)


def gated_tool(func: Callable[..., Any], kind: str, action_label: str | None = None) -> FunctionTool:
    """Wrap a function as a gated ADK tool with policy re-check, spend reservation, and side-effect tracking."""
    resolved_label = action_label if action_label is not None else getattr(func, "__name__", "")
    gate = gated(kind, action_label=resolved_label)
    sig = inspect.signature(func)
    if inspect.iscoroutinefunction(func):

        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            bound_args = _extract_bound_args(sig, args, kwargs)
            uid, rid, spend_day = _reserve_for_execution(kind, bound_args)
            mark_side_effect_started()
            try:
                res = await func(*args, **kwargs)
            except Exception:
                _release_spend_on_error(uid, rid, spend_day)
                raise
            _finalize_spend(uid, rid, spend_day, res)
            return res

    else:

        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            bound_args = _extract_bound_args(sig, args, kwargs)
            uid, rid, spend_day = _reserve_for_execution(kind, bound_args)
            mark_side_effect_started()
            try:
                res = func(*args, **kwargs)
            except Exception:
                _release_spend_on_error(uid, rid, spend_day)
                raise
            _finalize_spend(uid, rid, spend_day, res)
            return res

    wrapper._lifeadmin_kind = kind  # type: ignore[attr-defined]
    return FunctionTool(wrapper, require_confirmation=gate)


COMPUTER_ACTIONS = {
    "click_at",
    "type_text_at",
    "key_combination",
    "drag_and_drop",
    "click",
    "type",
    "press_key",
    "hotkey",
    "double_click",
    "triple_click",
    "right_click",
    "middle_click",
    "mouse_down",
    "mouse_up",
    "key_down",
    "key_up",
    "hover_at",
    "move",
    "navigate",
    "go_back",
    "go_forward",
    "search",
}


def _mask_pan_match(match: re.Match[str]) -> str:
    digits = re.sub(r"\D", "", match.group(0))
    if len(digits) >= 12:
        return f"****-****-****-{digits[-4:]}"
    return match.group(0)


def mask_pan_text(text: str) -> str:
    """Mask 12+ digit payment card sequences while preserving trailing 4 digits."""
    return _PAN_RE.sub(_mask_pan_match, text)


def redact_sensitive_args(tool_name: str, args: dict[str, Any] | None) -> dict[str, Any]:
    """Return a deep copy of tool args with PAN-like sequences redacted for computer typing tools."""
    if not isinstance(args, dict):
        return {}
    redacted = copy.deepcopy(args)
    if tool_name in ("type_text_at", "type") and isinstance(redacted.get("text"), str):
        redacted["text"] = mask_pan_text(redacted["text"])
    return redacted


_EXTRA_APPROVAL_FIELDS: tuple[tuple[str, str], ...] = (
    ("subject", "Subject"),
    ("url", "URL"),
    ("fields", "Form fields"),
    ("reference", "Reference"),
    ("notes", "Notes"),
    ("title", "Title"),
    ("start_iso", "Start"),
    ("end_iso", "End"),
    ("location", "Location"),
    ("attendees", "Attendees"),
    ("offer_id", "Offer ID"),
    ("rate_id", "Rate ID"),
    ("option_id", "Option ID"),
    ("operator", "Operator"),
    ("goal", "Goal"),
    ("action_label", "Action"),
    ("condition", "Condition"),
)


def describe_for_user(
    tool_name: str,
    args: dict[str, Any] | None,
    *,
    approval_id: str | None = None,
    hint: str | None = None,
) -> str:
    """Build the exact text the user sees before approving. Never summarise money or outbound text."""
    safe_args = redact_sensitive_args(tool_name, args)
    if tool_name in COMPUTER_ACTIONS:
        return _describe_computer_action(tool_name, safe_args, approval_id=approval_id, hint=hint)
    lines = [str(safe_args.get("summary") or tool_name.replace("_", " "))]
    if approval_id:
        lines.append(f"Approval ID: {approval_id}")
    if hint:
        lines.append(f"Note: {hint}")
    amt = safe_args["total"] if safe_args.get("total") is not None else safe_args.get("amount")
    if amt is not None:
        curr = safe_args.get("currency") or "USD"
        lines.append(f"Total: {amt} {curr}")
    if safe_args.get("recipient") is not None and str(safe_args["recipient"]):
        lines.append(f"To: {safe_args['recipient']}")
    for key, label in _EXTRA_APPROVAL_FIELDS:
        val = safe_args.get(key)
        if val is None or val == "" or val == {} or val == []:
            continue
        rendered = json.dumps(val, sort_keys=True) if isinstance(val, (dict, list)) else str(val)
        lines.append(f"{label}: {rendered}")
    if safe_args.get("max_amount") is not None:
        lines.append(f"Max amount: {safe_args['max_amount']} USD")
    if safe_args.get("text") is not None:
        lines.append("Message, exactly as it will be sent:\n" + str(safe_args["text"]))
    id_part = approval_id if approval_id else "<id>"
    lines.append(f"Reply YES {id_part} to approve or NO {id_part} to skip.")
    return "\n".join(lines)


def _describe_computer_action(
    tool_name: str,
    args: dict[str, Any] | None,
    *,
    approval_id: str | None = None,
    hint: str | None = None,
) -> str:
    """Computer-use calls carry x/y/text/url/keys, not a summary or total. Show what will actually happen."""
    args = redact_sensitive_args(tool_name, args)
    has_xy = args.get("x") is not None and args.get("y") is not None
    coords = f" at ({args['x']}, {args['y']})" if has_xy else ""
    raw_keys = args.get("keys")
    if isinstance(raw_keys, list):
        keys_str = "+".join(str(k) for k in raw_keys if k is not None and str(k))
    elif raw_keys is not None:
        keys_str = str(raw_keys)
    else:
        raw_key = args.get("key")
        keys_str = "" if raw_key is None else str(raw_key)

    drag_start_x = args.get("x") if args.get("x") is not None else args.get("start_x")
    drag_start_y = args.get("y") if args.get("y") is not None else args.get("start_y")
    drag_start = f" at ({drag_start_x}, {drag_start_y})" if drag_start_x is not None and drag_start_y is not None else ""
    drag_end_x = args.get("destination_x") if args.get("destination_x") is not None else args.get("end_x")
    drag_end_y = args.get("destination_y") if args.get("destination_y") is not None else args.get("end_y")
    has_dest = drag_end_x is not None and drag_end_y is not None
    drag_desc = (
        f"Drag{drag_start} to ({drag_end_x}, {drag_end_y})"
        if has_dest
        else f"Drag an item{drag_start or ' on the page'}"
    )
    text_val = "" if args.get("text") is None else str(args["text"])
    raw_url = args.get("url")
    url_val = "" if raw_url is None else str(raw_url).strip()
    what_map = {
        "click_at": f"Click{coords or ' at the highlighted spot on the page'}",
        "click": f"Click{coords or ' on the page'}",
        "double_click": f"Double-click{coords or ' on the page'}",
        "triple_click": f"Triple-click{coords or ' on the page'}",
        "right_click": f"Right-click{coords or ' on the page'}",
        "middle_click": f"Middle-click{coords or ' on the page'}",
        "mouse_down": f"Press mouse button down{coords or ' on the page'}",
        "mouse_up": f"Release mouse button{coords or ' on the page'}",
        "hover_at": f"Hover pointer{coords or ' on the page'}",
        "move": f"Move pointer{coords or ' on the page'}",
        "type_text_at": f"Type: {text_val}",
        "type": f"Type: {text_val}",
        "key_combination": f"Press {keys_str}" if keys_str else "Press a key",
        "hotkey": f"Press {keys_str}" if keys_str else "Press a key",
        "press_key": f"Press {keys_str}" if keys_str else "Press a key",
        "key_down": f"Hold key {keys_str}" if keys_str else "Hold key down",
        "key_up": f"Release key {keys_str}" if keys_str else "Release key",
        "drag_and_drop": drag_desc,
        "navigate": f"Navigate to {url_val}" if url_val else "Navigate to a URL",
        "go_back": "Navigate back",
        "go_forward": "Navigate forward",
        "search": f"Search: {args['query']}" if args.get("query") else "Open search page",
    }
    what = what_map.get(tool_name, tool_name.replace("_", " ").capitalize())
    lines = [what]
    if approval_id:
        lines.append(f"Approval ID: {approval_id}")
    if tool_name in ("type_text_at", "type") and has_xy:
        lines.append(f"Coordinates: ({args['x']}, {args['y']})")
    if tool_name != "navigate" and args.get("url"):
        lines.append(f"URL: {args['url']}")
    explanation = (args.get("safety_decision") or {}).get("explanation") if isinstance(args.get("safety_decision"), dict) else None
    if explanation:
        lines.append(f"Why this needs approval: {explanation}")
    if hint and hint != explanation:
        lines.append(f"Note: {hint}")
    id_part = approval_id if approval_id else "<id>"
    lines.append(
        f"This looks like a checkout, payment, or final submission step. Reply YES {id_part} to continue or NO {id_part} to stop here."
    )
    return "\n".join(lines)
