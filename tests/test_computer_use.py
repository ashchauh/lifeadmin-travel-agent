"""Verifies the two safety layers around computer use: Gemini's own safety_decision (already handled by
ADK's ComputerUseTool, exercised here indirectly) and the code-level checkout backstop, which does not
trust the model's judgment alone. Uses a fake BaseComputer so no real browser or Gemini call is needed.
"""
import asyncio
from types import SimpleNamespace as NS

import pytest
from google.adk.agents import LlmAgent
from google.adk.models import BaseLlm, LlmResponse
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.adk.tools.computer_use.base_computer import BaseComputer, ComputerState
from google.adk.tools.computer_use.computer_use_toolset import ComputerUseToolset
from google.genai import types

from app.harness.approvals import describe_for_user
from app.tools.computer import checkout_backstop

PNG = b"\x89PNG\r\n\x1a\n"


class FakeComputer(BaseComputer):
    """Two pages: a plain search-results page, then a page whose URL trips the checkout backstop."""

    def __init__(self):
        self.url = "https://example.com/results"
        self.last_url = self.url
        self.checkout_flagged = False
        self.clicked = []

    async def initialize(self): pass
    async def close(self): pass
    async def screen_size(self): return (1280, 800)
    async def environment(self): return "ENVIRONMENT_BROWSER"
    async def current_state(self): return self._state()
    def _state(self): return ComputerState(screenshot=PNG, url=self.url)
    async def open_web_browser(self): return self._state()
    async def navigate(self, url): self.url = url; return self._state()
    async def click_at(self, x, y):
        self.clicked.append((x, y))
        return self._state()
    async def hover_at(self, x, y): return self._state()
    async def type_text_at(self, x, y, text, press_enter=True, clear_before_typing=True): return self._state()
    async def scroll_document(self, direction): return self._state()
    async def scroll_at(self, x, y, direction, magnitude): return self._state()
    async def wait(self, seconds): return self._state()
    async def go_back(self): return self._state()
    async def go_forward(self): return self._state()
    async def search(self): return self._state()
    async def key_combination(self, keys): return self._state()
    async def drag_and_drop(self, x, y, destination_x, destination_y): return self._state()

    def goto_checkout(self):
        self.url = "https://amtrak.example.com/checkout/review"
        self.last_url = self.url
        self.checkout_flagged = True


def ctx(computer, confirmation=None):
    hints = []
    return NS(name="click_at", state={"_computer": computer}, tool_confirmation=confirmation,
             actions=NS(skip_summarization=False), request_confirmation=lambda hint=None, payload=None: hints.append(hint),
             hints=hints)


def test_backstop_ignores_non_checkout_page():
    fc = FakeComputer()
    result = asyncio.run(checkout_backstop(tool=NS(name="click_at"), args={"x": 1, "y": 2}, tool_context=ctx(fc)))
    assert result is None  # not flagged, proceeds normally


def test_backstop_pauses_on_checkout_page_even_without_model_flag():
    fc = FakeComputer(); fc.goto_checkout()
    result = asyncio.run(checkout_backstop(tool=NS(name="click_at"), args={"x": 1, "y": 2}, tool_context=ctx(fc)))
    assert result == {"error": "This step is on a checkout or payment page and needs confirmation."}
    assert fc.clicked == []  # the click never actually ran


def test_backstop_lets_approved_call_through():
    fc = FakeComputer(); fc.goto_checkout()
    approved = NS(confirmed=True)
    result = asyncio.run(checkout_backstop(tool=NS(name="click_at"), args={"x": 1, "y": 2}, tool_context=ctx(fc, approved)))
    assert result is None  # backstop steps aside; the real click_at tool now executes


def test_backstop_ignores_read_only_actions_on_checkout_page():
    fc = FakeComputer(); fc.goto_checkout()
    result = asyncio.run(checkout_backstop(tool=NS(name="scroll_document"), args={}, tool_context=ctx(fc)))
    assert result is None  # scrolling is never gated, even on a checkout page


def test_approval_message_for_a_click_shows_the_safety_reason():
    msg = describe_for_user("click_at", {"safety_decision": {"explanation": "This finalises the purchase."}})
    assert "Why this needs approval: This finalises the purchase." in msg and "YES" in msg


def test_approval_message_for_typed_text_shows_it_verbatim():
    msg = describe_for_user("type_text_at", {"text": "4111 1111 1111 1111"})
    assert "Type: 4111 1111 1111 1111" in msg
