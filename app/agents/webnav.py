"""The webnav specialist: for sites with no API and no predictable structure (Amtrak, a DMV portal, an
insurer's claims form). Drives a real browser with Gemini's computer-use model via ADK 2's
ComputerUseToolset. Always tried after API-backed tools (Duffel, Places) have been ruled out — computer
use is slower and costs more per step because every action round-trips a screenshot through the model.
"""
import os

from google.adk.agents import LlmAgent
from google.adk.agents.callback_context import CallbackContext
from google.adk.agents.readonly_context import ReadonlyContext
from google.adk.tools.base_toolset import BaseToolset
from google.adk.tools.computer_use.computer_use_toolset import ComputerUseToolset

from app.agents.shared import HOUSE_RULES, MEMORY_TOOLS, TASK_TOOLS
from app.tools.computer import PlaywrightComputer, checkout_backstop

COMPUTER_MODEL = os.environ.get("COMPUTER_USE_MODEL", "gemini-2.5-computer-use-preview-10-2025")


class PerTurnComputerToolset(BaseToolset):
    """The concrete browser is created fresh per turn (before_agent_callback) and stashed in session
    state, because ComputerUseToolset needs a BaseComputer instance up front. This toolset defers that
    binding until ADK actually asks for tools, which happens after the callback has run."""

    async def get_tools(self, readonly_context: ReadonlyContext | None = None) -> list:
        computer = readonly_context.state.get("_computer") if readonly_context else None
        if not computer:
            return []
        inner = ComputerUseToolset(computer=computer)
        return await inner.get_tools(readonly_context=readonly_context)

    async def process_llm_request(self, *, tool_context, llm_request) -> None:
        computer = tool_context.state.get("_computer")
        if computer:
            await ComputerUseToolset(computer=computer).process_llm_request(tool_context=tool_context, llm_request=llm_request)


async def attach_computer(callback_context: CallbackContext) -> None:
    """before_agent_callback: give this turn its own browser tied to the user's persistent profile."""
    if callback_context.state.get("_computer"):
        return
    computer = PlaywrightComputer(user_id=callback_context.state["user_id"])
    await computer.initialize()
    callback_context.state["_computer"] = computer


async def release_computer(callback_context: CallbackContext) -> None:
    """after_agent_callback: always close the browser, even if the turn errored."""
    computer = callback_context.state.get("_computer")
    if computer:
        await computer.close()
        callback_context.state["_computer"] = None


webnav_agent = LlmAgent(
    name="webnav", model=COMPUTER_MODEL,
    description="Drives a real browser by looking at the screen, for sites with no API: Amtrak, DMV "
                "portals, insurer claim forms, and anything else with no predictable page structure.",
    instruction=f"""
You control a web browser by looking at screenshots, the way a person would. You are used only when no
API-backed tool covers the site.

Playbook: navigate to the site, search using the details you were given, read the results from the
screenshot, and narrate what you see in one line before acting. Summarise options rather than clicking
through every one; let the user choose before you go further. If a pause is requested — either because
you judged an action risky or because the page looks like checkout or payment — that is correct behaviour:
explain in one line what you are about to do and why, then end your turn and wait.

If the site shows a CAPTCHA, a one-time code prompt, or asks to reset a password, stop immediately and
tell the user; never attempt to solve or work around it.

{HOUSE_RULES}
""",
    before_agent_callback=attach_computer,
    after_agent_callback=release_computer,
    before_tool_callback=checkout_backstop,
    tools=[PerTurnComputerToolset()] + MEMORY_TOOLS + TASK_TOOLS,
)
