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
import asyncio
import os
import re
import weakref
from collections.abc import Awaitable, Callable
from typing import Any, Literal

from google.adk.tools.computer_use.base_computer import (
    BaseComputer,
    ComputerEnvironment,
    ComputerState,
)
from google.adk.tools.tool_context import ToolContext
from playwright.async_api import Browser, Page, async_playwright

from app.harness import approvals, state, url_guard
from app.harness.approvals import ApprovalBlocked

PROFILE_DIR = os.environ.get("PROFILE_DIR", "/tmp/profiles")
VIEWPORT = (1280, 800)

CHECKOUT_MARKERS = re.compile(
    r"(checkout|payment|billing|purchase|place[-_ ]?order|confirm[-_ ]?order|review[-_ ]?order|pay[-_ ]?now)", re.I)

READ_ONLY_COMPUTER_ACTIONS = frozenset({
    "open_web_browser",
    "current_state",
    "take_screenshot",
    "scroll_document",
    "scroll_at",
    "scroll",
    "wait",
    "wait_5_seconds",
})


def check_webnav_policy(user_id: str | None) -> None:
    """Fail-closed check of global kill switch and user pause flags."""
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


class PlaywrightComputer(BaseComputer):
    """One instance per turn's tool calls; the underlying browser context is the user's persistent
    profile so their logins carry over, same as the rest of the browser worker."""

    def __init__(self, user_id: str):
        self.user_id = user_id
        self._pw: Any = None
        self._browser: Browser | None = None
        self.page: Page | None = None
        self.last_url = ""
        self.checkout_flagged = False
        self._last_nav_req_url = ""
        self._last_nav_final_url = ""

    def _require_page(self) -> Page:
        if self.page is None:
            raise RuntimeError("Browser page is not initialized.")
        return self.page

    def _record_main_nav(self, req_url: str, final_url: str) -> None:
        self._last_nav_req_url = req_url
        self._last_nav_final_url = final_url

    def _effective_url(self, page_url: str) -> str:
        if self._last_nav_req_url and page_url.split("#", 1)[0] == self._last_nav_req_url.split("#", 1)[0]:
            return self._last_nav_final_url
        return page_url

    async def initialize(self) -> None:
        profile_dir = url_guard.safe_profile_dir(PROFILE_DIR, self.user_id)
        self._last_nav_req_url = ""
        self._last_nav_final_url = ""
        self._pw = await async_playwright().start()
        ctx = await self._pw.chromium.launch_persistent_context(
            profile_dir,
            headless=os.environ.get("HEADLESS", "true") == "true",
            viewport={"width": VIEWPORT[0], "height": VIEWPORT[1]},
            service_workers="block",
        )
        self.page = ctx.pages[0] if ctx.pages else await ctx.new_page()
        await ctx.route("**/*", url_guard.make_ssrf_route_handler(ctx, self.page, on_main_nav=self._record_main_nav))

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
        page = self._require_page()
        page_url = page.url or ""
        self.last_url = self._effective_url(page_url)
        title = await page.title()
        self.checkout_flagged = (
            bool(CHECKOUT_MARKERS.search(self.last_url))
            or bool(CHECKOUT_MARKERS.search(page_url))
            or bool(CHECKOUT_MARKERS.search(title))
        )
        return ComputerState(screenshot=await page.screenshot(type="png"), url=self.last_url)

    async def open_web_browser(self) -> ComputerState:
        return await self._state()

    async def navigate(self, url: str) -> ComputerState:
        validated_url = await asyncio.to_thread(url_guard.validate_public_http_url, url)
        page = self._require_page()
        self._last_nav_req_url = ""
        self._last_nav_final_url = ""
        await page.goto(validated_url, wait_until="domcontentloaded", timeout=45000)
        page_url = page.url or ""
        effective_url = self._effective_url(page_url)
        await asyncio.to_thread(url_guard.validate_public_http_url, effective_url)
        if page_url != effective_url:
            await asyncio.to_thread(url_guard.validate_public_http_url, page_url)
        return await self._state()

    async def click_at(self, x: int, y: int) -> ComputerState:
        await self._require_page().mouse.click(x, y)
        return await self._state()

    async def hover_at(self, x: int, y: int) -> ComputerState:
        await self._require_page().mouse.move(x, y)
        return await self._state()

    async def type_text_at(self, x: int, y: int, text: str, press_enter: bool = True,
                           clear_before_typing: bool = True) -> ComputerState:
        page = self._require_page()
        await page.mouse.click(x, y)
        if clear_before_typing:
            await page.keyboard.press("Control+A")
        await page.keyboard.type(text)
        if press_enter:
            await page.keyboard.press("Enter")
        return await self._state()

    async def scroll_document(self, direction: Literal["up", "down", "left", "right"]) -> ComputerState:
        dx, dy = {"up": (0, -600), "down": (0, 600), "left": (-600, 0), "right": (600, 0)}[direction]
        await self._require_page().mouse.wheel(dx, dy)
        return await self._state()

    async def scroll_at(self, x: int, y: int, direction: Literal["up", "down", "left", "right"], magnitude: int) -> ComputerState:
        dx, dy = {"up": (0, -magnitude), "down": (0, magnitude), "left": (-magnitude, 0), "right": (magnitude, 0)}[direction]
        page = self._require_page()
        await page.mouse.move(x, y)
        await page.mouse.wheel(dx, dy)
        return await self._state()

    async def wait(self, seconds: int) -> ComputerState:
        await self._require_page().wait_for_timeout(min(seconds, 10) * 1000)
        return await self._state()

    async def go_back(self) -> ComputerState:
        await self._require_page().go_back()
        return await self._state()

    async def go_forward(self) -> ComputerState:
        await self._require_page().go_forward()
        return await self._state()

    async def search(self) -> ComputerState:
        await self._require_page().goto("https://www.google.com")
        return await self._state()

    async def key_combination(self, keys: list[str]) -> ComputerState:
        await self._require_page().keyboard.press("+".join(keys))
        return await self._state()

    async def drag_and_drop(self, x: int, y: int, destination_x: int, destination_y: int) -> ComputerState:
        page = self._require_page()
        await page.mouse.move(x, y)
        await page.mouse.down()
        await page.mouse.move(destination_x, destination_y)
        await page.mouse.up()
        return await self._state()


_COMPUTER_LOCKS: weakref.WeakKeyDictionary[
    Any, weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock]
] = weakref.WeakKeyDictionary()


def _get_computer_lock(computer: Any) -> asyncio.Lock:
    """Return a per-(computer, event-loop) asyncio.Lock without retaining closed instances or loops."""
    loop = asyncio.get_running_loop()
    per_loop = _COMPUTER_LOCKS.get(computer)
    if per_loop is None:
        per_loop = weakref.WeakKeyDictionary()
        _COMPUTER_LOCKS[computer] = per_loop
    lock = per_loop.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        per_loop[loop] = lock
    return lock


def _needs_model_safety_confirmation(args: dict[str, Any] | None, conf: Any) -> bool:
    if conf is not None:
        return False
    safety_decision = (args or {}).get("safety_decision")
    return isinstance(safety_decision, dict) and safety_decision.get("decision") == "require_confirmation"


def evaluate_computer_gate(
    *,
    tool_name: str,
    args: dict[str, Any] | None,
    tool_context: ToolContext,
    non_computer_tools: frozenset[str] = frozenset(),
    mark_started: bool = True,
) -> dict[str, Any] | None:
    """Evaluate decline, fail-closed policy, allowlist, and checkout confirmation for one tool call."""
    tracker = approvals.get_turn_tracker()
    conf = getattr(tool_context, "tool_confirmation", None)
    if (tracker is not None and tracker.declining.is_set()) or (conf is not None and conf.confirmed is False):
        return {"error": "This step was not approved."}

    try:
        check_webnav_policy(tool_context.state.get("user_id"))
    except ApprovalBlocked as exc:
        if tracker is not None:
            tracker.blocked.set()
        return {"error": str(exc)}

    if tool_name in non_computer_tools:
        return None

    computer = tool_context.state.get("_computer")
    if computer is None:
        return {"error": "Browser session is not initialized."}

    if tool_name in READ_ONLY_COMPUTER_ACTIONS:
        return None

    if getattr(computer, "checkout_flagged", True) and not (conf is not None and conf.confirmed is True):
        last_url = getattr(computer, "last_url", "") or "(unknown URL)"
        tool_context.request_confirmation(
            hint=f"This looks like a checkout or payment step on {last_url}. Confirm before continuing.")
        tool_context.actions.skip_summarization = True
        return {"error": "This step is on a checkout or payment page and needs confirmation."}

    if mark_started and not _needs_model_safety_confirmation(args, conf):
        approvals.mark_side_effect_started()
    return None


def wrap_serialized_computer_tool(tool: Any, expected_computer: Any = None) -> Any:
    """Wrap a ComputerUseTool.run_async in place so gate evaluation and execution serialize per computer."""
    if getattr(tool, "_lifeadmin_serialized", False):
        return tool
    orig_run = tool.run_async

    async def _guarded_run(*, args: dict[str, Any], tool_context: ToolContext) -> Any:
        tool_name = getattr(tool, "name", "")
        current = tool_context.state.get("_computer")
        if current is None:
            return evaluate_computer_gate(
                tool_name=tool_name,
                args=args,
                tool_context=tool_context,
                mark_started=True,
            )
        target = expected_computer if expected_computer is not None else current
        async with _get_computer_lock(target):
            if tool_context.state.get("_computer") is not target:
                return {"error": "Browser session changed during execution."}
            blocked = evaluate_computer_gate(
                tool_name=tool_name,
                args=args,
                tool_context=tool_context,
                mark_started=True,
            )
            if blocked is not None:
                return blocked
            return await orig_run(args=args, tool_context=tool_context)

    tool.run_async = _guarded_run
    tool._lifeadmin_serialized = True
    return tool


def make_checkout_backstop(
    non_computer_tools: frozenset[str],
) -> Callable[..., Awaitable[dict[str, Any] | None]]:
    """Build a before_tool_callback enforcing fail-closed policy and a read-only allowlist on checkout pages."""
    allowed_non_computer = frozenset(non_computer_tools)

    async def _backstop(*, tool: Any, args: dict[str, Any], tool_context: ToolContext) -> dict[str, Any] | None:
        return evaluate_computer_gate(
            tool_name=getattr(tool, "name", ""),
            args=args,
            tool_context=tool_context,
            non_computer_tools=allowed_non_computer,
            mark_started=not getattr(tool, "_lifeadmin_serialized", False),
        )

    return _backstop


# Minimal legacy alias retained for direct imports; webnav binds make_checkout_backstop with its full tool set.
checkout_backstop = make_checkout_backstop(frozenset({"transfer_to_agent"}))
