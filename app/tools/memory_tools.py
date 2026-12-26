"""Profile, household, memories and standing rules. Saving is free (it is the user's own data); the user can
list and delete everything."""
import math
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from google.adk.tools import ToolContext

from app.harness import approvals, state


def save_profile(tool_context: ToolContext, given_name: str = "", family_name: str = "", born_on: str = "", gender: str = "",
                 email: str = "", phone: str = "", home_address: str = "", home_lat: float = 0, home_lon: float = 0,
                 timezone: str = "", home_airport: str = "", insurance: str = "", notes: str = "") -> dict:
    """Save facts the user stated about themselves. Only pass fields the user actually gave. Geocode the home
    address first (places.geocode) and pass home_lat/home_lon/timezone so weather and nearby search work.

    Args:
        given_name, family_name: as on ID. born_on: YYYY-MM-DD. gender: m/f. email, phone: E.164.
        home_address: street address. home_lat, home_lon: from geocode. timezone: IANA name.
        home_airport: IATA. insurance: e.g. "Delta Dental PPO, member 1234". notes: anything else.
    """
    fields = {k: v for k, v in locals().items() if k != "tool_context" and v}
    if "timezone" in fields:
        tz = str(fields["timezone"]).strip()
        if not tz:
            return {"error": f"Invalid IANA timezone: {timezone!r}. Expected a valid IANA zone such as 'America/New_York'."}
        try:
            ZoneInfo(tz)
        except (ZoneInfoNotFoundError, ValueError):
            return {"error": f"Invalid IANA timezone: {timezone!r}. Expected a valid IANA zone such as 'America/New_York'."}
        fields["timezone"] = tz
    if not fields:
        return {"saved": []}
    state.update_profile(tool_context.state["user_id"], **fields)
    tool_context.state["profile"] = {**tool_context.state.get("profile", {}), **fields}
    return {"saved": list(fields)}


def save_household(tool_context: ToolContext, relation: str, name: str, contact: str = "", notes: str = "") -> dict:
    """Remember a household member (partner, child, pet) so tasks can loop them in or book for them.

    Args:
        relation: e.g. "wife", "son", "cat".
        name: their name.
        contact: email or phone if the user wants them looped in.
        notes: e.g. "age 7", "allergic to penicillin".
    """
    uid = tool_context.state["user_id"]
    hh = {**(state.get_user(uid) or {}).get("household", {}), relation: {"name": name, "contact": contact, "notes": notes}}
    state.update_user(uid, household=hh)
    tool_context.state["household"] = hh
    return {"saved": relation}


def remember(tool_context: ToolContext, text: str, category: str = "preference") -> dict:
    """Store a durable fact or preference the user expressed ("prefers morning appointments", "hates middle seats").

    Args:
        text: the fact, one sentence.
        category: preference | fact | vendor | account.
    """
    mid = state.add_memory(tool_context.state["user_id"], text, source="conversation", category=category)
    return {"remembered": mid}


def set_standing_rule(
    tool_context: ToolContext,
    action_label: str,
    condition: str,
    max_amount: float | None = None,
) -> dict:
    """Create a standing approval: the user approves once, and matching actions run without asking again.
    Only call this when the user explicitly says "always" or "from now on". Repeat the rule back verbatim.
    Note: `condition` text is advisory context for the assistant and is not code-enforced.

    Args:
        action_label: an exact gated tool name from approvals.GATED_TOOL_ACTIONS (e.g. "book_flight", "send_whatsapp").
        condition: advisory description of when it applies (not code-enforced).
        max_amount: cap per action in USD; required and > 0 for money-spending tools.
    """
    if not isinstance(action_label, str) or action_label not in approvals.GATED_TOOL_ACTIONS:
        allowed = ", ".join(sorted(approvals.GATED_TOOL_ACTIONS))
        return {"error": f"Invalid action_label {action_label!r}. Allowed gated tools: {allowed}."}

    kind = approvals.GATED_TOOL_ACTIONS[action_label]
    stored_cap: float | None
    if max_amount is None:
        stored_cap = None
    elif isinstance(max_amount, bool) or not isinstance(max_amount, (int, float)) or not math.isfinite(max_amount) or max_amount < 0:
        return {"error": "max_amount must be a finite non-negative number."}
    else:
        stored_cap = float(max_amount)

    if kind in approvals.MONEY_KINDS and (stored_cap is None or stored_cap <= 0):
        return {"error": f"Money action {action_label!r} requires a positive max_amount cap in USD."}

    uid = tool_context.state["user_id"]
    rid = state.add_standing_rule(uid, action_label, condition, stored_cap)
    tool_context.state["standing_rules"] = state.standing_rules(uid)
    cap_note = f", up to ${stored_cap:g} USD" if stored_cap is not None else ""
    return {
        "rule_id": rid,
        "message_to_user": (
            f"Standing rule saved ({rid}): {action_label} ({condition}){cap_note}. "
            "Note: the condition text is advisory only and is not code-enforced; "
            f"use cancel_standing_rule with rule ID {rid} or say 'cancel rule' any time."
        ),
    }


def cancel_standing_rule(tool_context: ToolContext, rule_id: str) -> dict:
    """Cancel an active standing approval rule owned by the current user.

    Args:
        rule_id: standing rule ID returned by set_standing_rule or what_do_you_know.
    """
    uid = tool_context.state.get("user_id")
    if not isinstance(uid, str) or not uid.strip():
        return {"error": "Missing user identity."}
    if not isinstance(rule_id, str) or not rule_id.strip() or "/" in rule_id or rule_id.strip() in (".", ".."):
        return {"error": "Invalid rule_id."}
    clean_id = rule_id.strip()
    if not state.deactivate_standing_rule(uid, clean_id):
        return {"error": "Standing rule not found or not authorized."}
    tool_context.state["standing_rules"] = state.standing_rules(uid)
    return {"cancelled": clean_id, "message_to_user": f"Standing rule {clean_id} cancelled."}


def what_do_you_know(tool_context: ToolContext) -> dict:
    """Answer 'what do you store about me' accurately."""
    uid = tool_context.state["user_id"]
    u = state.get_user(uid) or {}
    return {"profile": u.get("profile"), "household": u.get("household"), "memories": state.list_memories(uid),
            "standing_rules": state.standing_rules(uid), "open_tasks": state.open_tasks(uid),
            "connected_sources": [k for k in ("google_oauth",) if u.get(k)]}


def forget_source(tool_context: ToolContext, source: str) -> dict:
    """Delete everything learned from one source (e.g. "gmail", "conversation"). Disconnect and delete are one act.

    Args:
        source: the source label.
    """
    uid = tool_context.state["user_id"]
    n = state.delete_memories_by_source(uid, source)
    if source == "gmail":
        state.update_user(uid, google_oauth=None)
    return {"deleted": n, "source": source}
