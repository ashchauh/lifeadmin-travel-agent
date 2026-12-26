"""Acceptance tests for PR 3: webnav checkout_backstop allowlist, policy checks, and Gemini 3.x defaults."""
import asyncio
import os
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import pytest
from google.adk.tools.computer_use.base_computer import (
    BaseComputer,
    ComputerEnvironment,
    ComputerState,
)
from google.genai import types as genai_types

from app.agents import shared, webnav
from app.harness import approvals, state
from app.harness.approvals import ApprovalBlocked, describe_for_user
from app.tools import computer as comp_mod
from app.tools.computer import (
    READ_ONLY_COMPUTER_ACTIONS,
    VIEWPORT,
    PlaywrightComputer,
    make_checkout_backstop,
)


@pytest.fixture
def active_policy(monkeypatch):
    cfg = {"kill_switch": False}
    user = {"user_id": "u_nav", "paused": False, "admin_paused": False}
    monkeypatch.setattr(state, "config", lambda: cfg)
    monkeypatch.setattr(state, "get_user", lambda uid: user if uid == "u_nav" else None)
    return NS(cfg=cfg, user=user)


def _ctx(computer, confirmation=None, user_id: str | None = "u_nav"):
    hints: list[str | None] = []
    st = {"_computer": computer}
    if user_id is not None:
        st["user_id"] = user_id
    return NS(
        state=st,
        tool_confirmation=confirmation,
        actions=NS(skip_summarization=False),
        request_confirmation=lambda hint=None, payload=None: hints.append(hint),
        hints=hints,
    )


def _backstop():
    return make_checkout_backstop(
        frozenset({"transfer_to_agent", *(t.name for t in shared.MEMORY_TOOLS + shared.TASK_TOOLS)})
    )


@pytest.mark.parametrize(
    ("url", "title", "expected"),
    [
        ("https://amtrak.example.com/checkout/review", "Amtrak", True),
        ("https://shop.example.com/step2", "Review Order - Shop", True),
        ("https://shop.example.com/payment", "Home", True),
        ("https://shop.example.com/search?q=train", "Search Results", False),
    ],
)
def test_playwright_computer_state_sets_checkout_flagged(url, title, expected):
    pc = PlaywrightComputer("u_nav")
    fake_page = NS(
        url=url,
        title=AsyncMock(return_value=title),
        screenshot=AsyncMock(return_value=b"\x89PNG"),
    )
    pc.page = fake_page  # type: ignore[assignment]
    st = asyncio.run(pc._state())
    assert pc.checkout_flagged is expected
    assert pc.last_url == url
    assert st.url == url and st.screenshot == b"\x89PNG"


def test_playwright_state_toggles_and_require_page_and_missing_attrs(active_policy):
    del active_policy
    pc = PlaywrightComputer("u_nav")
    with pytest.raises(RuntimeError, match="not initialized"):
        asyncio.run(pc._state())
    fake_page = NS(
        url="https://shop.example.com/checkout",
        title=AsyncMock(return_value="Checkout"),
        screenshot=AsyncMock(return_value=b"\x89PNG"),
    )
    pc.page = fake_page  # type: ignore[assignment]
    asyncio.run(pc._state())
    assert pc.checkout_flagged is True
    fake_page.url = "https://shop.example.com/search"
    fake_page.title = AsyncMock(return_value="Search")
    asyncio.run(pc._state())
    assert pc.checkout_flagged is False

    # Missing checkout_flagged defaults fail-closed (True), and empty last_url uses placeholder.
    tc = _ctx(NS(last_url=""))
    res = asyncio.run(_backstop()(tool=NS(name="click"), args={}, tool_context=tc))
    assert res is not None and "confirmation" in res["error"].lower()
    assert tc.hints[0] and "(unknown URL)" in tc.hints[0]


def test_playwright_computer_state_reads_url_and_title_after_screenshot():
    events: list[str] = []

    class _OrderedPage:
        def __init__(self):
            self._url = "https://shop.example.com/cart"
            self._title = "Cart"

        @property
        def url(self) -> str:
            events.append("url")
            return self._url

        async def title(self) -> str:
            events.append("title")
            return self._title

        async def screenshot(self, **_kw) -> bytes:
            events.append("screenshot")
            # Simulate a late redirect/navigation completing just before/during screenshot.
            self._url = "https://shop.example.com/checkout"
            self._title = "Checkout"
            return b"\x89PNG"

    pc = PlaywrightComputer("u_nav")
    pc.page = _OrderedPage()  # type: ignore[assignment]
    st = asyncio.run(pc._state())
    assert events == ["screenshot", "title", "url"]
    assert st.url == "https://shop.example.com/checkout"
    assert st.screenshot == b"\x89PNG"
    assert pc.last_url == "https://shop.example.com/checkout"
    assert pc.checkout_flagged is True


def test_playwright_computer_refresh_checkout_state():
    pc = PlaywrightComputer("u_nav")
    pc.last_url = "https://shop.example.com/cart"
    pc.checkout_flagged = False
    # No-op when page is None.
    asyncio.run(pc.refresh_checkout_state())
    assert pc.last_url == "https://shop.example.com/cart"
    assert pc.checkout_flagged is False

    fake_page = NS(
        url="https://shop.example.com/checkout/review",
        title=AsyncMock(return_value="Order Summary"),
    )
    pc.page = fake_page  # type: ignore[assignment]
    asyncio.run(pc.refresh_checkout_state())
    assert pc.last_url == "https://shop.example.com/checkout/review"
    assert pc.checkout_flagged is True

    fake_page.url = "https://shop.example.com/step3"
    fake_page.title = AsyncMock(return_value="Confirm Order")
    asyncio.run(pc.refresh_checkout_state())
    assert pc.last_url == "https://shop.example.com/step3"
    assert pc.checkout_flagged is True

    fake_page.url = "https://shop.example.com/search"
    fake_page.title = AsyncMock(return_value="Search")
    asyncio.run(pc.refresh_checkout_state())
    assert pc.last_url == "https://shop.example.com/search"
    assert pc.checkout_flagged is False


def test_serialized_computer_tool_refreshes_checkout_state_before_mutating_action(active_policy):
    del active_policy

    async def exercise():
        pc = PlaywrightComputer("u_nav")
        fake_page = NS(
            url="https://shop.example.com/cart",
            title=AsyncMock(return_value="Shopping Cart"),
            screenshot=AsyncMock(return_value=b"\x89PNG"),
            mouse=NS(click=AsyncMock(), wheel=AsyncMock()),
        )
        pc._context = NS()  # type: ignore[assignment]
        pc.page = fake_page  # type: ignore[assignment]
        await pc.current_state()
        assert pc.checkout_flagged is False

        toolset = webnav.PerTurnComputerToolset()
        ro_ctx = NS(state={"_computer": pc, "user_id": "u_nav"})
        tools = {t.name: t for t in await toolset.get_tools(ro_ctx)}  # type: ignore[arg-type]

        # Late navigation to checkout after the previous screenshot leaves checkout_flagged stale until refreshed.
        fake_page.url = "https://shop.example.com/checkout"
        fake_page.title = AsyncMock(return_value="Payment")

        # Read-only actions still run without confirmation.
        tc_scroll = _ctx(pc)
        tc_state = _ctx(pc)
        with approvals.turn_tracker_scope() as tr_ro:
            scroll_res = await tools["scroll_document"].run_async(args={"direction": "down"}, tool_context=tc_scroll)
            state_res = await tools["current_state"].run_async(args={}, tool_context=tc_state)
            assert isinstance(scroll_res, dict) and not scroll_res.get("error")
            assert isinstance(state_res, dict) and not state_res.get("error")
            assert tc_scroll.hints == [] and tc_state.hints == []
            assert not tr_ro.started.is_set()
        fake_page.mouse.wheel.assert_awaited_once()

        # Reset stale flag as if a late client-side redirect happened after current_state()'s screenshot.
        pc.last_url = "https://shop.example.com/cart"
        pc.checkout_flagged = False
        tc_click = _ctx(pc)
        with approvals.turn_tracker_scope() as tr_mut:
            res = await tools["click_at"].run_async(args={"x": 100, "y": 200}, tool_context=tc_click)
            assert isinstance(res, dict) and "confirmation" in res["error"].lower()
            fake_page.mouse.click.assert_not_awaited()
            assert pc.checkout_flagged is True
            assert pc.last_url == "https://shop.example.com/checkout"
            assert tc_click.actions.skip_summarization is True
            assert tc_click.hints and "https://shop.example.com/checkout" in (tc_click.hints[0] or "")
            assert not tr_mut.started.is_set()

    asyncio.run(exercise())


def test_backstop_allows_read_only_actions_on_checkout(active_policy):
    del active_policy
    expected_read_only = frozenset({
        "open_web_browser",
        "current_state",
        "take_screenshot",
        "scroll_document",
        "scroll_at",
        "scroll",
        "wait",
        "wait_5_seconds",
    })
    assert expected_read_only == READ_ONLY_COMPUTER_ACTIONS
    fc = NS(checkout_flagged=True, last_url="https://amtrak.example.com/checkout")
    backstop = _backstop()
    for action in expected_read_only:
        with approvals.turn_tracker_scope() as tr:
            res = asyncio.run(backstop(tool=NS(name=action), args={}, tool_context=_ctx(fc)))
            assert res is None, action
            assert not tr.started.is_set()


@pytest.mark.parametrize(
    "tool_name",
    [
        "click_at",
        "type_text_at",
        "key_combination",
        "drag_and_drop",
        "click",
        "type",
        "press_key",
        "hotkey",
        "double_click",
        "right_click",
        "navigate",
        "go_back",
        "unknown_future_tool",
    ],
)
def test_backstop_pauses_legacy_and_gemini3_mutating_actions(active_policy, tool_name):
    del active_policy
    fc = NS(checkout_flagged=True, last_url="https://amtrak.example.com/checkout/pay")
    tc = _ctx(fc)
    with approvals.turn_tracker_scope() as tr:
        res = asyncio.run(_backstop()(tool=NS(name=tool_name), args={}, tool_context=tc))
        assert res is not None and "confirmation" in res["error"].lower()
        assert len(tc.hints) == 1 and tc.hints[0] and "https://amtrak.example.com/checkout/pay" in tc.hints[0]
        assert tc.actions.skip_summarization is True
        assert not tr.started.is_set()


def test_backstop_fails_closed_when_computer_missing(active_policy):
    del active_policy
    res = asyncio.run(_backstop()(tool=NS(name="click"), args={}, tool_context=_ctx(None)))
    assert isinstance(res, dict) and "error" in res
    res_ro = asyncio.run(_backstop()(tool=NS(name="scroll_document"), args={}, tool_context=_ctx(None)))
    assert isinstance(res_ro, dict) and "error" in res_ro


@pytest.mark.parametrize(
    "mode",
    [
        "kill_switch",
        "paused",
        "admin_paused",
        "config_error",
        "config_non_dict",
        "user_error",
        "missing_user",
        "user_id_none",
        "user_id_empty",
        "user_id_ws",
    ],
)
def test_backstop_and_attach_block_on_kill_switch_and_paused(monkeypatch, active_policy, mode):
    if mode == "kill_switch":
        active_policy.cfg["kill_switch"] = True
    elif mode == "paused":
        active_policy.user["paused"] = True
    elif mode == "admin_paused":
        active_policy.user["admin_paused"] = True
    elif mode == "config_error":
        monkeypatch.setattr(state, "config", lambda: (_ for _ in ()).throw(RuntimeError("firestore down")))
    elif mode == "config_non_dict":
        monkeypatch.setattr(state, "config", lambda: None)
    elif mode == "user_error":
        monkeypatch.setattr(state, "get_user", lambda _u: (_ for _ in ()).throw(RuntimeError("user fetch failed")))
    uid_map = {"missing_user": "u_unknown", "user_id_none": None, "user_id_empty": "", "user_id_ws": "   "}
    uid = uid_map.get(mode, "u_nav")

    cb_state = {} if mode == "user_id_none" else {"user_id": uid}
    with pytest.raises(ApprovalBlocked):
        asyncio.run(webnav.attach_computer(NS(state=dict(cb_state))))  # type: ignore[arg-type]
    with pytest.raises(ApprovalBlocked):
        asyncio.run(webnav.attach_computer(NS(state={**cb_state, "_computer": NS()})))  # type: ignore[arg-type]

    fc = NS(checkout_flagged=False, last_url="https://example.com")
    res_ro = asyncio.run(_backstop()(tool=NS(name="scroll_document"), args={}, tool_context=_ctx(fc, user_id=uid)))
    assert isinstance(res_ro, dict) and "error" in res_ro
    res_nc = asyncio.run(_backstop()(tool=NS(name="transfer_to_agent"), args={}, tool_context=_ctx(fc, user_id=uid)))
    assert isinstance(res_nc, dict) and "error" in res_nc
    with approvals.turn_tracker_scope() as tr:
        res_conf = asyncio.run(
            _backstop()(tool=NS(name="click"), args={}, tool_context=_ctx(fc, NS(confirmed=True), user_id=uid))
        )
        assert isinstance(res_conf, dict) and "error" in res_conf
        assert not tr.started.is_set()
    # Explicit confirmed=False (even with declining unset) returns not-approved under policy blocks too.
    res_decl = asyncio.run(
        _backstop()(tool=NS(name="click"), args={}, tool_context=_ctx(fc, NS(confirmed=False), user_id=uid))
    )
    assert res_decl == {"error": "This step was not approved."}


def test_attach_computer_decline_and_stale_recovery(monkeypatch, active_policy):
    pw_mock = AsyncMock()
    monkeypatch.setattr(comp_mod, "async_playwright", pw_mock)

    async def exercise():
        # (a) Decline under kill_switch attaches _DeclineStubComputer without launching Playwright.
        active_policy.cfg["kill_switch"] = True
        with approvals.turn_tracker_scope() as tr:
            tr.declining.set()
            d_ctx = NS(state={"user_id": "u_nav"})
            await webnav.attach_computer(d_ctx)  # type: ignore[arg-type]
            stub = d_ctx.state["_computer"]
            assert isinstance(stub, webnav._DeclineStubComputer)
            assert not pw_mock.called
            assert await stub.screen_size() == VIEWPORT
            assert await stub.environment() == ComputerEnvironment.ENVIRONMENT_BROWSER
            await stub.initialize()
            await stub.close()
            for call in (
                stub.open_web_browser(),
                stub.click_at(1, 2),
                stub.hover_at(1, 2),
                stub.type_text_at(1, 2, "hi"),
                stub.type_text("hi"),
                stub.type_text(""),
                stub.scroll_document("down"),
                stub.scroll_at(1, 2, "down", 100),
                stub.wait(1),
                stub.go_back(),
                stub.go_forward(),
                stub.search(),
                stub.navigate("https://example.com"),
                stub.key_combination(["Enter"]),
                stub.drag_and_drop(1, 2, 3, 4),
                stub.current_state(),
            ):
                with pytest.raises(ApprovalBlocked):
                    await call
            res = await _backstop()(tool=NS(name="click"), args={}, tool_context=_ctx(stub))
            assert res == {"error": "This step was not approved."}
            assert not tr.started.is_set()

        # (b) Normal -> exception -> decline replaces stale PlaywrightComputer (even if close() raises).
        stale_close = AsyncMock(side_effect=RuntimeError("close failed"))
        stale_real = NS(close=stale_close)
        with approvals.turn_tracker_scope() as tr:
            tr.declining.set()
            s_ctx = NS(state={"user_id": "u_nav", "_computer": stale_real})
            await webnav.attach_computer(s_ctx)  # type: ignore[arg-type]
            assert stale_close.call_count == 1
            assert isinstance(s_ctx.state["_computer"], webnav._DeclineStubComputer)
            assert not pw_mock.called

        # (c) Decline -> exception -> normal turn replaces stale _DeclineStubComputer with a real PlaywrightComputer.
        active_policy.cfg["kill_switch"] = False
        init_mock = AsyncMock()
        monkeypatch.setattr(PlaywrightComputer, "initialize", init_mock)
        n_ctx = NS(state={"user_id": "u_nav", "_computer": webnav._DeclineStubComputer()})
        with approvals.turn_tracker_scope():
            await webnav.attach_computer(n_ctx)  # type: ignore[arg-type]
            assert isinstance(n_ctx.state["_computer"], PlaywrightComputer)
            assert init_mock.call_count == 1

    asyncio.run(exercise())


class _SignalState(dict):
    def __init__(self, initial: dict, event: asyncio.Event):
        super().__init__(initial)
        self._event = event

    def get(self, key, default=None):
        if key == "_computer":
            self._event.set()
        return super().get(key, default)


class _RaceComputer(BaseComputer):
    def __init__(self, entered: asyncio.Event, release: asyncio.Event, *, trigger_on: str = "click_at"):
        self.checkout_flagged = False
        self.last_url = "https://shop.example.com/cart"
        self.entered = entered
        self.release = release
        self.trigger_on = trigger_on
        self.clicks: list[tuple[int, int]] = []

    async def screen_size(self) -> tuple[int, int]:
        return VIEWPORT

    async def environment(self) -> ComputerEnvironment:
        return ComputerEnvironment.ENVIRONMENT_BROWSER

    def _st(self) -> ComputerState:
        return ComputerState(screenshot=b"\x89PNG", url=self.last_url)

    async def _transition_to_checkout(self) -> None:
        if not self.entered.is_set():
            self.entered.set()
            await self.release.wait()
            self.last_url = "https://shop.example.com/checkout"
            self.checkout_flagged = True

    async def open_web_browser(self) -> ComputerState:
        return self._st()

    async def click_at(self, x: int, y: int) -> ComputerState:
        self.clicks.append((x, y))
        if self.trigger_on == "click_at":
            await self._transition_to_checkout()
        return self._st()

    async def navigate(self, url: str) -> ComputerState:
        self.last_url = url
        self.checkout_flagged = "checkout" in url
        return self._st()

    async def hover_at(self, x: int, y: int) -> ComputerState:
        return self._st()

    async def type_text_at(self, x: int, y: int, text: str, press_enter: bool = True, clear_before_typing: bool = True) -> ComputerState:
        return self._st()

    async def scroll_document(self, direction) -> ComputerState:
        return self._st()

    async def scroll_at(self, x: int, y: int, direction, magnitude: int) -> ComputerState:
        return self._st()

    async def wait(self, seconds: int) -> ComputerState:
        return self._st()

    async def go_back(self) -> ComputerState:
        return self._st()

    async def go_forward(self) -> ComputerState:
        return self._st()

    async def search(self) -> ComputerState:
        return self._st()

    async def key_combination(self, keys: list[str]) -> ComputerState:
        return self._st()

    async def drag_and_drop(self, x: int, y: int, destination_x: int, destination_y: int) -> ComputerState:
        return self._st()

    async def current_state(self) -> ComputerState:
        if self.trigger_on == "current_state":
            await self._transition_to_checkout()
        return self._st()


def test_batched_computer_tool_calls_serialize_across_checkout_transition(active_policy):
    del active_policy

    async def exercise():
        entered = asyncio.Event()
        release = asyncio.Event()
        comp = _RaceComputer(entered, release, trigger_on="click_at")
        toolset = webnav.PerTurnComputerToolset()
        ro_ctx = NS(state={"_computer": comp, "user_id": "u_nav"})
        tools = {t.name: t for t in await toolset.get_tools(ro_ctx)}  # type: ignore[arg-type]
        assert "click_at" in tools

        # Verify process_llm_request wraps newly added/overwritten computer tools while leaving non-computer tools alone.
        non_computer_tool = NS(name="remember")
        prior_click_tool = NS(name="click_at")
        llm_req = NS(
            tools_dict={"remember": non_computer_tool, "click_at": prior_click_tool},
            config=genai_types.GenerateContentConfig(),
            model=webnav.COMPUTER_MODEL,
        )
        await toolset.process_llm_request(tool_context=ro_ctx, llm_request=llm_req)
        assert llm_req.tools_dict["remember"] is non_computer_tool
        assert not getattr(llm_req.tools_dict["remember"], "_lifeadmin_serialized", False)
        assert llm_req.tools_dict["click_at"] is not prior_click_tool
        assert getattr(llm_req.tools_dict["click_at"], "_lifeadmin_serialized", False) is True

        backstop = _backstop()
        tc1 = _ctx(comp)
        tc2 = _ctx(comp)
        # Both pass before_tool_callback while checkout_flagged is still False.
        assert await backstop(tool=tools["click_at"], args={"x": 200, "y": 300}, tool_context=tc1) is None
        assert await backstop(tool=llm_req.tools_dict["click_at"], args={"x": 500, "y": 500}, tool_context=tc2) is None

        task1 = asyncio.create_task(
            tools["click_at"].run_async(args={"x": 200, "y": 300}, tool_context=tc1)
        )
        await asyncio.wait_for(entered.wait(), timeout=2.0)

        task2_entered = asyncio.Event()
        tc2.state = _SignalState(tc2.state, task2_entered)
        task2 = asyncio.create_task(
            llm_req.tools_dict["click_at"].run_async(args={"x": 500, "y": 500}, tool_context=tc2)
        )
        await asyncio.wait_for(task2_entered.wait(), timeout=2.0)
        assert not task2.done()
        assert len(comp.clicks) == 1

        release.set()
        await asyncio.wait_for(task1, timeout=2.0)
        res2 = await asyncio.wait_for(task2, timeout=2.0)
        assert isinstance(res2, dict) and "confirmation" in res2["error"].lower()
        assert tc2.actions.skip_summarization is True
        assert tc2.hints and "checkout" in (tc2.hints[0] or "")
        # Only the first click executed; the second was blocked after serialization saw checkout_flagged=True.
        assert len(comp.clicks) == 1

    asyncio.run(exercise())


def test_batched_read_only_checkout_transition_does_not_mark_started(active_policy):
    del active_policy

    async def exercise():
        entered = asyncio.Event()
        release = asyncio.Event()
        comp = _RaceComputer(entered, release, trigger_on="current_state")
        toolset = webnav.PerTurnComputerToolset()
        ro_ctx = NS(state={"_computer": comp, "user_id": "u_nav"})
        tools = {t.name: t for t in await toolset.get_tools(ro_ctx)}  # type: ignore[arg-type]

        backstop = _backstop()
        tc1 = _ctx(comp)
        tc2 = _ctx(comp)
        with approvals.turn_tracker_scope() as tr:
            assert await backstop(tool=tools["current_state"], args={}, tool_context=tc1) is None
            assert await backstop(tool=tools["click_at"], args={"x": 500, "y": 500}, tool_context=tc2) is None
            # Serialized tools must not mark side effects started before acquiring the per-computer lock.
            assert not tr.started.is_set()

            task1 = asyncio.create_task(tools["current_state"].run_async(args={}, tool_context=tc1))
            await asyncio.wait_for(entered.wait(), timeout=2.0)

            task2_entered = asyncio.Event()
            tc2.state = _SignalState(tc2.state, task2_entered)
            task2 = asyncio.create_task(tools["click_at"].run_async(args={"x": 500, "y": 500}, tool_context=tc2))
            await asyncio.wait_for(task2_entered.wait(), timeout=2.0)
            assert not task2.done()
            assert comp.clicks == []
            assert not tr.started.is_set()

            release.set()
            await asyncio.wait_for(task1, timeout=2.0)
            res2 = await asyncio.wait_for(task2, timeout=2.0)
            assert isinstance(res2, dict) and "confirmation" in res2["error"].lower()
            assert tc2.actions.skip_summarization is True
            assert comp.clicks == []
            assert not tr.started.is_set()

    asyncio.run(exercise())


def test_serialized_tool_rejects_swapped_computer_session(active_policy):
    del active_policy

    async def exercise():
        comp1 = _RaceComputer(asyncio.Event(), asyncio.Event())
        comp2 = _RaceComputer(asyncio.Event(), asyncio.Event())
        toolset = webnav.PerTurnComputerToolset()
        tools = {t.name: t for t in await toolset.get_tools(NS(state={"_computer": comp1, "user_id": "u_nav"}))}  # type: ignore[arg-type]
        tc = _ctx(comp2)
        with approvals.turn_tracker_scope() as tr:
            res = await tools["click_at"].run_async(args={"x": 100, "y": 100}, tool_context=tc)
            assert isinstance(res, dict) and "changed" in res["error"].lower()
            assert comp1.clicks == [] and comp2.clicks == []
            assert not tr.started.is_set()

    asyncio.run(exercise())


def test_safety_decision_require_confirmation_does_not_mark_started(active_policy):
    del active_policy
    fc = NS(checkout_flagged=False, last_url="https://dmv.example.gov/submit")
    sd_args = {"safety_decision": {"decision": "require_confirmation", "explanation": "Submits form"}}
    with approvals.turn_tracker_scope() as tr:
        assert asyncio.run(_backstop()(tool=NS(name="click"), args=sd_args, tool_context=_ctx(fc))) is None
        assert not tr.started.is_set()
        assert asyncio.run(_backstop()(tool=NS(name="click"), args=sd_args, tool_context=_ctx(fc, NS(confirmed=True)))) is None
        assert tr.started.is_set()


def test_backstop_allows_approved_and_rejects_declined(active_policy):
    del active_policy
    fc = NS(checkout_flagged=True, last_url="https://amtrak.example.com/checkout")
    with approvals.turn_tracker_scope() as tr_ok:
        res_ok = asyncio.run(
            _backstop()(tool=NS(name="click"), args={"x": 10, "y": 20}, tool_context=_ctx(fc, NS(confirmed=True)))
        )
        assert res_ok is None
        assert tr_ok.started.is_set()

    with approvals.turn_tracker_scope() as tr_no:
        res_no = asyncio.run(
            _backstop()(tool=NS(name="click"), args={"x": 10, "y": 20}, tool_context=_ctx(fc, NS(confirmed=False)))
        )
        assert res_no == {"error": "This step was not approved."}
        assert not tr_no.started.is_set()

    # Non-bool truthy confirmed must NOT be treated as confirmed.
    with approvals.turn_tracker_scope() as tr_truthy:
        tc_t = _ctx(fc, NS(confirmed="yes"))
        res_t = asyncio.run(_backstop()(tool=NS(name="click"), args={}, tool_context=tc_t))
        assert res_t is not None and "confirmation" in res_t["error"].lower()
        assert not tr_truthy.started.is_set()

    fc_safe = NS(checkout_flagged=False, last_url="https://amtrak.example.com/search")
    with approvals.turn_tracker_scope() as tr_safe:
        assert asyncio.run(_backstop()(tool=NS(name="click"), args={}, tool_context=_ctx(fc_safe))) is None
        assert tr_safe.started.is_set()


@pytest.mark.parametrize("tool_name", ["transfer_to_agent", "remember", "hold_task"])
def test_backstop_allows_non_computer_webnav_tools_and_transfer(active_policy, tool_name):
    del active_policy
    cb = webnav.webnav_agent.before_tool_callback
    assert cb is not None and not isinstance(cb, list)
    fc = NS(checkout_flagged=True, last_url="https://amtrak.example.com/checkout")
    assert asyncio.run(cb(tool=NS(name=tool_name), args={}, tool_context=_ctx(fc))) is None
    assert asyncio.run(cb(tool=NS(name=tool_name), args={}, tool_context=_ctx(None))) is None


@pytest.mark.parametrize(
    ("tool_name", "args", "expected_snippets"),
    [
        ("click", {"x": 120, "y": 340, "url": "https://amtrak.example.com"}, ["Click", "(120, 340)", "amtrak.example.com"]),
        ("type", {"text": "Austin, TX"}, ["Type: Austin, TX"]),
        ("type_text_at", {"x": 5, "y": 6, "text": "Austin, TX"}, ["Type: Austin, TX", "(5, 6)"]),
        ("press_key", {"key": "Enter"}, ["Press Enter"]),
        ("hotkey", {"keys": ["Control", "L"]}, ["Press Control+L"]),
        ("navigate", {"url": "https://example.org/book"}, ["Navigate to https://example.org/book"]),
        ("go_back", {}, ["Navigate back"]),
        ("hover_at", {"x": 12, "y": 34}, ["Hover pointer", "(12, 34)"]),
        ("mouse_down", {"x": 7, "y": 8}, ["Press mouse button down", "(7, 8)"]),
        ("key_up", {"key": "Shift"}, ["Release key Shift"]),
        ("click", {"x": 0, "y": 0}, ["Click at (0, 0)"]),
        ("click", None, ["Click on the page"]),
        ("hotkey", {"keys": []}, ["Press a key"]),
        ("hotkey", {"keys": ["Control", None, "", "v"]}, ["Press Control+v"]),
        ("type_text_at", {"text": None}, ["Type: "]),
        ("navigate", {"url": None}, ["Navigate to a URL"]),
        ("navigate", {"url": ""}, ["Navigate to a URL"]),
        ("drag_and_drop", {"x": 1, "y": 2, "destination_x": 3, "destination_y": 4}, ["Drag at (1, 2) to (3, 4)"]),
        ("drag_and_drop", {"start_x": 10, "start_y": 20, "end_x": 30, "end_y": 40}, ["Drag at (10, 20) to (30, 40)"]),
        ("drag_and_drop", {"destination_x": None, "destination_y": None}, ["Drag an item on the page"]),
    ],
)
def test_describe_computer_action_handles_gemini3_and_nav_aliases(tool_name, args, expected_snippets):
    msg = describe_for_user(tool_name, args)
    assert not msg.startswith(tool_name)
    assert "None" not in msg
    for snippet in expected_snippets:
        assert snippet in msg


def test_approval_message_for_a_click_shows_the_safety_reason():
    msg = describe_for_user("click_at", {"safety_decision": {"explanation": "This finalises the purchase."}})
    assert "Why this needs approval: This finalises the purchase." in msg and "YES" in msg


def test_default_models_not_gemini_2_5_and_deploy_executable():
    assert not shared.MODEL.startswith("gemini-2.5-")
    assert not shared.SMART_MODEL.startswith("gemini-2.5-")
    assert not webnav.COMPUTER_MODEL.startswith("gemini-2.5-")
    assert shared.MODEL == "gemini-3.5-flash"
    assert shared.SMART_MODEL == "gemini-3.8-flash"
    assert webnav.COMPUTER_MODEL == "gemini-3.8-flash"
    deploy_path = Path(__file__).resolve().parents[1] / "deploy.sh"
    assert os.access(deploy_path, os.X_OK) is True
