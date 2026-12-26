"""Per-turn context bundle: who the user is, what is open, and the world around them (time, weather,
location). Built once per turn in core.py and persisted via session state_delta."""
import asyncio
import logging
from datetime import datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from google.adk.agents.callback_context import CallbackContext

from app.harness import state
from app.tools import weather as wx

log = logging.getLogger("context")


def build(user: dict) -> dict:
    profile = user.get("profile") or {}
    raw_tz = profile.get("timezone")
    tz = "America/New_York"
    zone = ZoneInfo(tz)
    if isinstance(raw_tz, str) and raw_tz.strip():
        candidate = raw_tz.strip()
        try:
            zone = ZoneInfo(candidate)
            tz = candidate
        except (ZoneInfoNotFoundError, ValueError, KeyError, TypeError):
            log.warning("Invalid profile timezone %r for user %s; falling back to %s", raw_tz, user.get("user_id"), tz)
    elif raw_tz is not None and raw_tz != "":
        log.warning("Invalid profile timezone %r for user %s; falling back to %s", raw_tz, user.get("user_id"), tz)
    local_now = datetime.now(zone)
    bundle = {
        "user_id": user["user_id"], "name": user.get("name"), "profile": profile,
        "household": user.get("household", {}),
        "local_time": local_now.strftime("%A %Y-%m-%d %H:%M"), "timezone": tz,
        "standing_rules": [],
        "open_tasks": [],
        "memories": [],
    }
    try:
        bundle["standing_rules"] = state.standing_rules(user["user_id"])
        bundle["open_tasks"] = [{"id": t["id"], "kind": t["kind"], "description": t["description"]} for t in state.open_tasks(user["user_id"])]
        bundle["memories"] = [m["text"] for m in state.list_memories(user["user_id"], 30)]
    except Exception as e:
        log.warning("state query in context.build failed: %s", e)
    lat, lon = profile.get("home_lat"), profile.get("home_lon")
    if lat and lon:
        try:
            bundle["weather"] = wx.current_and_next_days(lat, lon, days=3)
        except Exception as e:  # never block a turn on weather
            log.warning("weather failed: %s", e)
    return bundle


async def load_into_state(callback_context: CallbackContext) -> None:
    """Fallback callback if context bundle was not pre-loaded in session state."""
    if callback_context.state.get("local_time"):
        return
    user_id = callback_context.state.get("user_id")
    if not user_id:
        return
    user = await asyncio.to_thread(state.get_user, user_id)
    if user:
        callback_context.state.update(await asyncio.to_thread(build, user))


def render(bundle: dict) -> str:
    """Compact text version injected into the instruction."""
    parts = [f"User: {bundle.get('name') or bundle.get('user_id')}. Local time: {bundle.get('local_time')} ({bundle.get('timezone')})."]
    p = bundle.get("profile", {})
    if p:
        parts.append("Profile: " + ", ".join(f"{k}={v}" for k, v in p.items() if k not in ("home_lat", "home_lon")))
    if bundle.get("household"):
        parts.append("Household: " + ", ".join(f"{k}={v}" for k, v in bundle["household"].items()))
    if bundle.get("weather"):
        parts.append("Weather at home: " + bundle["weather"]["summary"])
    if bundle.get("standing_rules"):
        parts.append("Standing rules: " + "; ".join(f"{r['action']} when {r['condition']}" + (f" up to ${r['max_amount']}" if r.get("max_amount") else "") for r in bundle["standing_rules"]))
    if bundle.get("open_tasks"):
        parts.append("Open tasks: " + "; ".join(f"[{t['id']}] {t['description']}" for t in bundle["open_tasks"]))
    if bundle.get("memories"):
        parts.append("Things you know about them: " + " | ".join(bundle["memories"][:15]))
    return "\n".join(parts)
