"""Profile, household, memories and standing rules. Saving is free (it is the user's own data); the user can
list and delete everything."""
from google.adk.tools import ToolContext

from app.harness import state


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


def set_standing_rule(tool_context: ToolContext, action_label: str, condition: str, max_amount: float = 0) -> dict:
    """Create a standing approval: the user approves once, and matching actions run without asking again.
    Only call this when the user explicitly says "always" or "from now on". Repeat the rule back verbatim.

    Args:
        action_label: the gated action label, e.g. "book_padel_court", "reorder_minoxidil", "pay_toll".
        condition: when it applies, e.g. "when a slot opens Tue/Thu evenings".
        max_amount: cap per action in USD; 0 means no money involved.
    """
    rid = state.add_standing_rule(tool_context.state["user_id"], action_label, condition, max_amount or None)
    tool_context.state["standing_rules"] = state.standing_rules(tool_context.state["user_id"])
    return {"rule_id": rid, "message_to_user": f"Standing rule saved: {action_label} {condition}" + (f", up to ${max_amount}" if max_amount else "") + ". Say 'cancel rule' any time."}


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
