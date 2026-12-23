"""The webnav specialist: for sites with no API and no predictable structure (Amtrak, a DMV portal, an
insurer's claims form). Drives a real browser with Gemini's computer-use model via ADK 2's
ComputerUseToolset. Always tried after API-backed tools (Duffel, Places) have been ruled out — computer
use is slower and costs more per step because every action round-trips a screenshot through the model.
"""
import logging
import os
from typing import Any, Literal

from google.adk.agents import LlmAgent
from google.adk.agents.callback_context import CallbackContext
from google.adk.agents.readonly_context import ReadonlyContext
from google.adk.tools.base_toolset import BaseToolset
from google.adk.tools.computer_use.base_computer import (
    BaseComputer,
    ComputerEnvironment,
    ComputerState,
)
from google.adk.tools.computer_use.computer_use_toolset import ComputerUseToolset

from app.agents.shared import HOUSE_RULES, MEMORY_TOOLS, TASK_TOOLS
from app.harness import approvals
from app.harness.approvals import ApprovalBlocked
from app.tools.computer import (
    VIEWPORT,
    PlaywrightComputer,
    check_webnav_policy,
    make_checkout_backstop,
    wrap_serialized_computer_tool,
)

log = logging.getLogger(__name__)
COMPUTER_MODEL = os.environ.get("COMPUTER_USE_MODEL", "gemini-3.8-flash")


class _DeclineStubComputer(BaseComputer):
    """Minimal no-op BaseComputer attached during a decline resume so Chromium is never launched."""

    last_url = ""
    checkout_flagged = True

    async def initialize(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def screen_size(self) -> tuple[int, int]:
        return VIEWPORT

    async def environment(self) -> ComputerEnvironment:
        return ComputerEnvironment.ENVIRONMENT_BROWSER

    def _reject(self) -> ComputerState:
        raise ApprovalBlocked("This browser action was declined.")

    async def open_web_browser(self) -> ComputerState:
        return self._reject()

    async def click_at(self, x: int, y: int) -> ComputerState:
        del x, y
        return self._reject()

    async def hover_at(self, x: int, y: int) -> ComputerState:
        del x, y
        return self._reject()

    async def type_text_at(
        self, x: int, y: int, text: str, press_enter: bool = True, clear_before_typing: bool = True
    ) -> ComputerState:
        del x, y, text, press_enter, clear_before_typing
        return self._reject()

    async def scroll_document(self, direction: Literal["up", "down", "left", "right"]) -> ComputerState:
        del direction
        return self._reject()

    async def scroll_at(
        self, x: int, y: int, direction: Literal["up", "down", "left", "right"], magnitude: int
    ) -> ComputerState:
        del x, y, direction, magnitude
        return self._reject()

    async def wait(self, seconds: int) -> ComputerState:
        del seconds
        return self._reject()

    async def go_back(self) -> ComputerState:
        return self._reject()

    async def go_forward(self) -> ComputerState:
        return self._reject()

    async def search(self) -> ComputerState:
        return self._reject()

    async def navigate(self, url: str) -> ComputerState:
        del url
        return self._reject()

    async def key_combination(self, keys: list[str]) -> ComputerState:
        del keys
        return self._reject()

    async def drag_and_drop(self, x: int, y: int, destination_x: int, destination_y: int) -> ComputerState:
        del x, y, destination_x, destination_y
        return self._reject()

    async def current_state(self) -> ComputerState:
        return self._reject()


class PerTurnComputerToolset(BaseToolset):
    """The concrete browser is created fresh per turn (before_agent_callback) and stashed in session
    state, because ComputerUseToolset needs a BaseComputer instance up front. This toolset defers that
    binding until ADK actually asks for tools, which happens after the callback has run."""

    async def get_tools(self, readonly_context: ReadonlyContext | None = None) -> list:
        computer = readonly_context.state.get("_computer") if readonly_context else None
        if not computer:
            return []
        inner = ComputerUseToolset(computer=computer)
        tools = await inner.get_tools(readonly_context=readonly_context)
        return [wrap_serialized_computer_tool(t, computer) for t in tools]

    async def process_llm_request(self, *, tool_context, llm_request) -> None:
        computer = tool_context.state.get("_computer")
        if computer:
            before_tools = dict(llm_request.tools_dict)
            inner = ComputerUseToolset(computer=computer)
            try:
                await inner.process_llm_request(tool_context=tool_context, llm_request=llm_request)
            finally:
                for name, tool in list(llm_request.tools_dict.items()):
                    if before_tools.get(name) is not tool:
                        llm_request.tools_dict[name] = wrap_serialized_computer_tool(tool, computer)


async def attach_computer(callback_context: CallbackContext) -> None:
    """before_agent_callback: give this turn its own browser tied to the user's persistent profile."""
    existing = callback_context.state.get("_computer")
    tracker = approvals.get_turn_tracker()
    if tracker is not None and tracker.declining.is_set():
        if not isinstance(existing, _DeclineStubComputer):
            if existing is not None:
                try:
                    await existing.close()
                except Exception:
                    log.warning("Failed to close stale browser before attaching decline stub", exc_info=True)
            callback_context.state["_computer"] = _DeclineStubComputer()
        return
    check_webnav_policy(callback_context.state.get("user_id"))
    if existing is not None and not isinstance(existing, _DeclineStubComputer):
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


_WEBNAV_TOOLS: list[Any] = [PerTurnComputerToolset(), *MEMORY_TOOLS, *TASK_TOOLS]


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
    before_tool_callback=make_checkout_backstop(
        frozenset({"transfer_to_agent", *(t.name for t in MEMORY_TOOLS + TASK_TOOLS)})
    ),
    tools=_WEBNAV_TOOLS,
)
