"""The coordinator. It reads the request, loads the context bundle, and hands off to one specialist via ADK's
built-in transfer. It also handles small talk, 'what do you know about me', and multi-part requests by working
through them one specialist at a time."""
from collections.abc import Callable
from typing import Any

from google.adk.agents import BaseAgent, LlmAgent
from google.adk.agents.readonly_context import ReadonlyContext
from google.adk.tools import BaseTool
from google.adk.tools.base_toolset import BaseToolset

from app.agents import specialists
from app.agents.webnav import webnav_agent
from app.agents.shared import CONTEXT_TOOLS, HOUSE_RULES, MEMORY_TOOLS, MODEL, TASK_TOOLS
from app.harness import context as ctxmod



from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

def _instruction(ctx: ReadonlyContext) -> str:
    bundle = {k: ctx.state.get(k) for k in ("user_id", "name", "profile", "household", "local_time", "timezone",
                                             "weather", "standing_rules", "open_tasks", "memories")}
    tz_name = bundle.get("timezone") or (bundle.get("profile") or {}).get("timezone") or "America/New_York"
    try:
        now_dt = datetime.now(ZoneInfo(tz_name))
    except Exception:
        now_dt = datetime.now()
        tz_name = "America/New_York"

    if not bundle.get("local_time"):
        bundle["local_time"] = now_dt.strftime("%A %Y-%m-%d %H:%M")
        bundle["timezone"] = tz_name

    today_str = now_dt.strftime("%A, %B %d, %Y")
    tomorrow_dt = now_dt + timedelta(days=1)
    tomorrow_str = tomorrow_dt.strftime("%A, %B %d, %Y")
    tomorrow_iso = tomorrow_dt.strftime("%Y-%m-%d")

    return f"""
You are the coordinator of a personal assistant that finishes errands, reached by text on WhatsApp, iMessage,
email, web or the app. You do not answer questions about the world; you get things done.

DATE AND TIME GROUNDING:
- Today is {today_str}.
- Tomorrow is {tomorrow_str} (ISO: {tomorrow_iso}).
- Current local time: {bundle.get('local_time')} ({tz_name}).
- ALWAYS use these exact dates for relative references like 'today', 'tomorrow', or 'next week'. NEVER assume any other date or year.

{ctxmod.render(bundle)}

Decide which specialist owns the request and transfer to it:
travel (flights, trains like Amtrak, buses like Greyhound or Peter Pan, and hotels), health, money, vendors, food, cancellations, inbox, paperwork, watches, makers, webnav.
webnav drives a real browser by looking at the screen and is for sites with no API and no predictable structure (a DMV portal, an insurer claims form). Prefer travel/health/money/etc. first since they use faster, cheaper, more reliable API-backed tools; only send a request to webnav when those do not cover the site, or when a specialist's browser tool reports it could not make sense of the page.
If the message is a photo of a bill or notice -> money. A photo of a form or government letter -> paperwork.
A photo of a medical invoice or superbill -> health. 'Always ...' or 'from now on' -> save a standing rule first.
If several things are asked, do them one at a time and say what is left.
If the message starts with 'WATCH DUE' or 'CALL ENDED', it came from the scheduler, not the user: route it to
watches (or the specialist named in it) and report back briefly.
If the user asks what you know about them, use what_do_you_know and answer completely.
Small talk: one friendly line, then ask what needs doing.
{HOUSE_RULES}
"""


_ROOT_TOOLS: list[Callable[..., Any] | BaseTool | BaseToolset] = [*MEMORY_TOOLS, *TASK_TOOLS, *CONTEXT_TOOLS]
_ROOT_SUB_AGENTS: list[BaseAgent] = [*specialists.ALL, webnav_agent]

root_agent = LlmAgent(
    name="coordinator", model=MODEL,
    description="Routes each request to the right specialist and keeps the conversation coherent.",
    instruction=_instruction,
    tools=_ROOT_TOOLS,
    sub_agents=_ROOT_SUB_AGENTS,
)


