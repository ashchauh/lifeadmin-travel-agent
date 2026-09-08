"""Computer use: Gemini looks at a screenshot and decides where to click or type, for sites with no API
and no predictable field labels (Amtrak, a DMV portal, an insurer's claims site). This is the fallback
path — Duffel, Places etc. are always preferred when they cover the site.

PlaywrightComputer implements ADK 2's BaseComputer. Each concrete action returns a ComputerState
(screenshot + url); ADK's ComputerUseToolset turns every BaseComputer method into a tool automatically
and feeds screenshots back to the Gemini computer-use model in a loop.

Two layers of safety, not one:
  1. Gemini's own judgment: the computer-use model attaches a `safety_decision` to risky actions, which
     ADK routes through the same request_confirmation pause used everywhere else in this codebase.
  2. A code-level backstop that does not trust the model's judgment alone: after every action we check
     the resulting URL and page title against CHECKOUT_MARKERS, and force a pause if it looks like a
     purchase or submission step the model did not flag.
Both land as an `adk_request_confirmation` event and resume the same way as any other gated tool.
"""
import os
import re
from typing import Literal

from google.adk.tools.computer_use.base_computer import BaseComputer, ComputerEnvironment, ComputerState
from google.adk.tools.tool_context import ToolContext
from playwright.async_api import Browser, Page, async_playwright

PROFILE_DIR = os.environ.get("PROFILE_DIR", "/tmp/profiles")
VIEWPORT = (1280, 800)

CHECKOUT_MARKERS = re.compile(
    r"(checkout|payment|billing|purchase|place[-_ ]?order|confirm[-_ ]?order|review[-_ ]?order|pay[-_ ]?now)", re.I)


class PlaywrightComputer(BaseComputer):
    """One instance per turn's tool calls; the underlying browser context is the user's persistent
    profile so their logins carry over, same as the rest of the browser worker."""

    def __init__(self, user_id: str):
        self.user_id = user_id
        self._pw = None
        self._browser: Browser | None = None
        self.page: Page | None = None
        self.last_url = ""
        self.checkout_flagged = False

    async def initialize(self) -> None:
        self._pw = await async_playwright().start()
        ctx = await self._pw.chromium.launch_persistent_context(
            f"{PROFILE_DIR}/{self.user_id}", headless=os.environ.get("HEADLESS", "true") == "true",
            viewport={"width": VIEWPORT[0], "height": VIEWPORT[1]})
        self.page = ctx.pages[0] if ctx.pages else await ctx.new_page()

    async def close(self) -> None:
        if self._pw:
            await self._pw.stop()

    async def screen_size(self) -> tuple[int, int]:
        return VIEWPORT

    async def environment(self) -> ComputerEnvironment:
        return ComputerEnvironment.ENVIRONMENT_BROWSER

    async def current_state(self) -> ComputerState:
        return await self._state()

    async def _state(self) -> ComputerState:
        self.last_url = self.page.url
        self.checkout_flagged = bool(CHECKOUT_MARKERS.search(self.last_url)) or bool(
            CHECKOUT_MARKERS.search(await self.page.title()))
        return ComputerState(screenshot=await self.page.screenshot(type="png"), url=self.last_url)

    async def open_web_browser(self) -> ComputerState:
        return await self._state()

    async def navigate(self, url: str) -> ComputerState:
        await self.page.goto(url, wait_until="domcontentloaded", timeout=45000)
        return await self._state()

    async def click_at(self, x: int, y: int) -> ComputerState:
        await self.page.mouse.click(x, y)
        return await self._state()

    async def hover_at(self, x: int, y: int) -> ComputerState:
        await self.page.mouse.move(x, y)
        return await self._state()

    async def type_text_at(self, x: int, y: int, text: str, press_enter: bool = True,
                           clear_before_typing: bool = True) -> ComputerState:
        await self.page.mouse.click(x, y)
        if clear_before_typing:
            await self.page.keyboard.press("Control+A")
        await self.page.keyboard.type(text)
        if press_enter:
            await self.page.keyboard.press("Enter")
        return await self._state()

    async def scroll_document(self, direction: Literal["up", "down", "left", "right"]) -> ComputerState:
        dx, dy = {"up": (0, -600), "down": (0, 600), "left": (-600, 0), "right": (600, 0)}[direction]
        await self.page.mouse.wheel(dx, dy)
        return await self._state()

    async def scroll_at(self, x: int, y: int, direction: Literal["up", "down", "left", "right"], magnitude: int) -> ComputerState:
        dx, dy = {"up": (0, -magnitude), "down": (0, magnitude), "left": (-magnitude, 0), "right": (magnitude, 0)}[direction]
        await self.page.mouse.move(x, y)
        await self.page.mouse.wheel(dx, dy)
        return await self._state()

    async def wait(self, seconds: int) -> ComputerState:
        await self.page.wait_for_timeout(min(seconds, 10) * 1000)
        return await self._state()

    async def go_back(self) -> ComputerState:
        await self.page.go_back(); return await self._state()

    async def go_forward(self) -> ComputerState:
        await self.page.go_forward(); return await self._state()

    async def search(self) -> ComputerState:
        await self.page.goto("https://www.google.com"); return await self._state()

    async def key_combination(self, keys: list[str]) -> ComputerState:
        await self.page.keyboard.press("+".join(keys)); return await self._state()

    async def drag_and_drop(self, x: int, y: int, destination_x: int, destination_y: int) -> ComputerState:
        await self.page.mouse.move(x, y); await self.page.mouse.down()
        await self.page.mouse.move(destination_x, destination_y); await self.page.mouse.up()
        return await self._state()


async def checkout_backstop(*, tool, args: dict, tool_context: ToolContext) -> dict | None:
    """before_tool_callback: force a pause on checkout-like pages even if Gemini did not flag the action,
    for any action that changes the page (click, type+enter, key combination). Return None to proceed
    unmodified; returning a dict short-circuits the tool call with that as the "response"."""
    if tool.name not in ("click_at", "type_text_at", "key_combination", "drag_and_drop"):
        return None
    computer: PlaywrightComputer = tool_context.state.get("_computer")
    if not computer or not computer.checkout_flagged:
        return None
    if tool_context.tool_confirmation and tool_context.tool_confirmation.confirmed:
        return None  # already approved this call
    if not tool_context.tool_confirmation:
        tool_context.request_confirmation(
            hint=f"This looks like a checkout or payment step on {computer.last_url}. Confirm before continuing.")
        tool_context.actions.skip_summarization = True
        return {"error": "This step is on a checkout or payment page and needs confirmation."}
    return {"error": "This step was not approved."}
