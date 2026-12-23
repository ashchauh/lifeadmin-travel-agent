"""Acceptance tests for PR 2: payments stopgap, Duffel timeout safety, TurnTracker, and hermetic conftest."""
import asyncio
import contextvars
import os
from types import SimpleNamespace as NS
from unittest.mock import MagicMock

import dotenv
import httpx
import pytest
import stripe
from google.adk.sessions import InMemorySessionService
from google.adk.tools import ToolContext
from google.genai import types

from app import core
from app.envelope import Inbound
from app.harness import approvals, state
from app.tools import browser, duffel, payments, travel


def _tool_ctx(user_id: str = "u_payer", fcid: object = "fc_call_1") -> ToolContext:
    tc = MagicMock(spec=ToolContext)
    tc.state = {"user_id": user_id, "profile": {"given_name": "Priya", "family_name": "Nair", "email": "priya@example.org"}}
    tc.function_call_id = fcid
    return tc


def test_conftest_blocks_unmocked_firestore_dotenv_and_env(tmp_path):
    with pytest.raises(RuntimeError, match="unmocked Firestore"):
        state.db()
    env_file = tmp_path / ".env"
    env_file.write_text("DUFFEL_TOKEN=duffel_live_should_not_load\nSTRIPE_SECRET_KEY=sk_live_nope\n", encoding="utf-8")
    assert dotenv.load_dotenv(env_file) is False
    assert os.environ.get("DUFFEL_TOKEN") is None
    assert os.environ.get("STRIPE_SECRET_KEY") is None
    assert os.environ.get("AGENT_ENGINE_ID") is None
    assert stripe.api_key is None


def test_charge_saved_card_fails_closed_without_stripe_key_by_default(monkeypatch):
    monkeypatch.setenv("STRIPE_SECRET_KEY", "")
    monkeypatch.delenv("ALLOW_SIMULATED_PAYMENTS", raising=False)
    with pytest.raises(RuntimeError, match="simulated payments are disabled"):
        payments.charge_saved_card("u_alice", "15.00", "USD", "idem-1", "test charge")


def test_charge_saved_card_fails_closed_without_payment_method(monkeypatch):
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_123")
    monkeypatch.setattr(state, "get_user", lambda _uid: {})
    with pytest.raises(RuntimeError, match="No saved payment method"):
        payments.charge_saved_card("u_alice", "15.00", "USD", "idem-2", "test charge")


@pytest.mark.parametrize(
    ("stripe_key", "duffel_tok", "expected", "err_match"),
    [
        ("sk_test_x", "", False, "No saved payment method"),
        ("sk_live_x", "", False, "No saved payment method"),
        ("", "duffel_live_x", False, "simulated payments are disabled"),
        ("", "duffel_other_x", False, "simulated payments are disabled"),
        ("", "", True, None),
        ("", "duffel_test_abc", True, None),
    ],
)
def test_simulation_flag_refused_with_stripe_or_non_test_duffel_token(
    monkeypatch, stripe_key, duffel_tok, expected, err_match
):
    monkeypatch.setenv("ALLOW_SIMULATED_PAYMENTS", "true")
    monkeypatch.setenv("STRIPE_SECRET_KEY", stripe_key)
    monkeypatch.setenv("DUFFEL_TOKEN", duffel_tok)
    assert payments.is_simulation_allowed() is expected
    if expected:
        assert payments.charge_saved_card("u_sim", "12.00", "USD", "idem-sim", "demo") == "pi_sim_idem-sim"
        with pytest.raises(ValueError):
            payments.charge_saved_card("u_sim", "1.999", "USD", "idem-sim-bad", "demo")
    else:
        monkeypatch.setattr(state, "get_user", lambda _uid: {})
        with pytest.raises(RuntimeError, match=err_match):
            payments.charge_saved_card("u_sim", "12.00", "USD", "idem-sim", "demo")


@pytest.mark.parametrize(
    "user_doc",
    [{"stripe_customer_id": "cus_only"}, {"stripe_payment_method_id": "pm_only"}],
)
def test_charge_saved_card_fails_closed_with_partial_payment_method(monkeypatch, user_doc):
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_partial")
    monkeypatch.setattr(state, "get_user", lambda _uid: user_doc)
    with pytest.raises(RuntimeError, match="No saved payment method"):
        payments.charge_saved_card("u_partial", "10.00", "USD", "idem-p", "partial")


@pytest.mark.parametrize(
    ("amount", "currency", "expected_units", "expected_curr"),
    [
        ("1000", "JPY", 1000, "jpy"),
        ("5", "ISK", 500, "isk"),
        ("5", "UGX", 500, "ugx"),
        ("19.99", "USD", 1999, "usd"),
        ("12.340", "KWD", 12340, "kwd"),
    ],
)
def test_charge_saved_card_stripe_minor_units_and_api_key(monkeypatch, amount, currency, expected_units, expected_curr):
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_per_call")
    monkeypatch.setattr(
        state,
        "get_user",
        lambda _uid: {"stripe_customer_id": "cus_9", "stripe_payment_method_id": "pm_9"},
    )
    mock_create = MagicMock(return_value=NS(id="pi_ok_1", status="succeeded"))
    monkeypatch.setattr(stripe.PaymentIntent, "create", mock_create)

    pi_id = payments.charge_saved_card("u_9", amount, currency, "idem-units", "minor unit check")
    assert pi_id == "pi_ok_1"
    assert mock_create.call_count == 1
    kwargs = mock_create.call_args.kwargs
    assert kwargs["amount"] == expected_units
    assert kwargs["currency"] == expected_curr
    assert kwargs["api_key"] == "sk_test_per_call"
    assert not stripe.api_key


@pytest.mark.parametrize(
    ("bad_amount", "bad_curr", "exc_type"),
    [
        ("10.5", "JPY", ValueError),
        ("5.5", "ISK", ValueError),
        ("12.345", "KWD", ValueError),
        ("1.999", "USD", ValueError),
        ("100000000000000000000000000.005", "USD", ValueError),
        ("1e13", "USD", ValueError),
        ("1e999999", "USD", ValueError),
        ("12.340000000000000000000000000001", "USD", ValueError),
        ("abc", "USD", ValueError),
        (0, "USD", ValueError),
        (-5, "USD", ValueError),
        (float("nan"), "USD", ValueError),
        (float("inf"), "USD", ValueError),
        ("10.00", "XX", ValueError),
        ("10.00", "ÜSD", ValueError),
        (True, "USD", TypeError),
        ("10.00", 123, TypeError),
    ],
)
def test_charge_saved_card_rejects_invalid_amounts_and_currencies(monkeypatch, bad_amount, bad_curr, exc_type):
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_bad")
    mock_create = MagicMock()
    monkeypatch.setattr(stripe.PaymentIntent, "create", mock_create)
    with pytest.raises(exc_type):
        payments.charge_saved_card("u_9", bad_amount, bad_curr, "idem-bad", "bad")
    assert mock_create.call_count == 0


def test_mint_virtual_card_disabled_stopgap(monkeypatch):
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_liveish")
    monkeypatch.setenv("STRIPE_ISSUING_CARDHOLDER", "ich_123")
    mock_card_create = MagicMock()
    monkeypatch.setattr(stripe.issuing.Card, "create", mock_card_create)

    res = payments.mint_virtual_card("u_1", 25.0, "USD", "toll")
    assert "error" in res
    assert not mock_card_create.called


def test_pay_on_site_returns_needs_human_without_minting(monkeypatch):
    monkeypatch.setenv("BROWSER_WORKER_URL", "https://worker.example.com")
    monkeypatch.setattr(browser, "WORKER", "https://worker.example.com")
    mock_mint = MagicMock()
    mock_post = MagicMock()
    monkeypatch.setattr(payments, "mint_virtual_card", mock_mint)
    monkeypatch.setattr(httpx, "post", mock_post)

    res = browser.pay_on_site("https://pay.example.com/toll", 14.5, "USD", "Pay toll", _tool_ctx())
    assert res["outcome"] == "needs_human"
    assert res["url"] == "https://pay.example.com/toll"
    assert not mock_mint.called
    assert not mock_post.called


def test_search_flights_sim_prefix_matches_all_21_airlines(monkeypatch):
    monkeypatch.delenv("DUFFEL_TOKEN", raising=False)
    airports = list(travel.AIRPORT_DB.keys())
    seen_airlines = set()
    for orig in airports:
        dest = "JFK" if orig != "JFK" else "BOS"
        res = travel.search_flights(orig, dest, "2026-12-25", max_results=10)
        for offer in res["offers"]:
            assert offer["offer_id"].startswith("off_sim_"), offer
            assert travel.is_sim_offer(offer["offer_id"])
            seen_airlines.add(offer["airline"])
    expected_airlines = {"United", "American Airlines", "Delta", "Southwest", "JetBlue", "Alaska Airlines"}
    for info in travel.AIRPORT_DB.values():
        expected_airlines.update(info["hubs"])
    assert expected_airlines.issubset(seen_airlines)


@pytest.mark.parametrize(
    "offer_id",
    ["off_sim_je_bos_jfk_1", " off_sim_je_bos_jfk_1 ", "OFF_SIM_je_bos_jfk_1", "off_je_bos_jfk_1", " off_de_bos_jfk_2"],
)
def test_book_flight_sim_and_legacy_offers_never_charge_stripe(monkeypatch, offer_id):
    monkeypatch.setenv("DUFFEL_TOKEN", "duffel_test_x")
    monkeypatch.delenv("STRIPE_SECRET_KEY", raising=False)
    mock_charge = MagicMock()
    mock_create = MagicMock()
    receipts: list[dict] = []
    monkeypatch.setattr(payments, "charge_saved_card", mock_charge)
    monkeypatch.setattr(duffel, "create_order", mock_create)
    monkeypatch.setattr(state, "write_receipt", lambda _u, _k, d: receipts.append(d) or "r1")

    monkeypatch.delenv("ALLOW_SIMULATED_BOOKINGS", raising=False)
    denied = travel.book_flight(offer_id, "180.00", "USD", "BOS-JFK", _tool_ctx())
    assert denied["status"] == "error"
    assert not mock_charge.called
    assert not mock_create.called
    assert receipts == []

    monkeypatch.setenv("ALLOW_SIMULATED_BOOKINGS", "true")
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_x")
    assert travel.book_flight(offer_id, "180.00", "USD", "BOS-JFK", _tool_ctx())["status"] == "error"
    monkeypatch.delenv("STRIPE_SECRET_KEY", raising=False)
    monkeypatch.setenv("DUFFEL_TOKEN", "duffel_live_x")
    assert travel.book_flight(offer_id, "180.00", "USD", "BOS-JFK", _tool_ctx())["status"] == "error"
    monkeypatch.setenv("DUFFEL_TOKEN", "duffel_test_x")

    sim = travel.book_flight(offer_id, "180.00", "USD", "BOS-JFK", _tool_ctx())
    assert sim["simulation_mode"] is True
    assert sim["payment_intent"] is None
    assert not mock_charge.called
    assert not mock_create.called
    assert len(receipts) == 1
    assert "amount" not in receipts[0] and receipts[0]["quoted_total"] == "180.00"


def test_book_flight_rejects_empty_offer_unconfigured_duffel_and_mismatched_keys(monkeypatch):
    real_charge = payments.charge_saved_card
    mock_charge = MagicMock()
    monkeypatch.setattr(payments, "charge_saved_card", mock_charge)
    monkeypatch.setattr(duffel, "create_order", MagicMock())

    monkeypatch.setenv("DUFFEL_TOKEN", "duffel_test_x")
    assert travel.book_flight("   ", "100.00", "USD", "x", _tool_ctx())["status"] == "error"
    assert travel.book_flight("", "100.00", "USD", "x", _tool_ctx())["status"] == "error"

    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_live_real")
    monkeypatch.setenv("DUFFEL_TOKEN", "duffel_test_x")
    res_mismatch_1 = travel.book_flight("off_0000real", "100.00", "USD", "x", _tool_ctx())
    assert res_mismatch_1["status"] == "error" and "mismatched" in res_mismatch_1["error"].lower()

    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_fake")
    monkeypatch.setenv("DUFFEL_TOKEN", "duffel_live_real")
    res_mismatch_2 = travel.book_flight("off_0000real", "100.00", "USD", "x", _tool_ctx())
    assert res_mismatch_2["status"] == "error" and "mismatched" in res_mismatch_2["error"].lower()

    monkeypatch.delenv("STRIPE_SECRET_KEY", raising=False)
    monkeypatch.delenv("DUFFEL_TOKEN", raising=False)
    assert travel.book_flight("off_0000real", "100.00", "USD", "x", _tool_ctx())["status"] == "error"
    assert mock_charge.call_count == 0

    monkeypatch.setenv("DUFFEL_TOKEN", "duffel_test_x")
    monkeypatch.setenv("ALLOW_SIMULATED_PAYMENTS", "true")
    monkeypatch.setattr(payments, "charge_saved_card", real_charge)
    with pytest.raises(ValueError, match="invalid currency"):
        travel.book_flight("off_0000real", "100.00", "   ", "x", _tool_ctx())


def test_book_flight_refunds_on_duffel_http_failure(monkeypatch):
    monkeypatch.setenv("DUFFEL_TOKEN", "duffel_test_x")
    monkeypatch.setattr(payments, "charge_saved_card", MagicMock(return_value="pi_real_1"))
    monkeypatch.setattr(duffel, "create_order", MagicMock(return_value={"error": "offer expired", "status_code": 422}))
    mock_refund = MagicMock(return_value={"refunded": True, "refund_id": "re_1"})
    monkeypatch.setattr(payments, "refund", mock_refund)
    receipts: list[dict] = []
    monkeypatch.setattr(state, "write_receipt", lambda _u, _k, d: receipts.append(d) or "r1")

    res = travel.book_flight("off_0000realoffer", "320.00", "USD", "SFO-ORD", _tool_ctx())
    assert mock_refund.call_count == 1
    assert mock_refund.call_args.args[0] == "pi_real_1"
    assert res["status"] == "failed"
    assert res["refunded"] is True
    assert res["refund_id"] == "re_1"
    assert res["payment_intent"] == "pi_real_1"
    assert "NOT charged" not in str(res)
    assert len(receipts) == 1 and "amount" not in receipts[0]

    mock_refund.return_value = {"refunded": False, "error": "refund pending", "status": "pending"}
    res_unrefunded = travel.book_flight("off_0000realoffer", "320.00", "USD", "SFO-ORD", _tool_ctx())
    assert res_unrefunded["status"] == "failed" and res_unrefunded["refunded"] is False
    assert len(receipts) == 2 and receipts[1]["amount"] == "320.00"


def test_book_flight_timeout_skips_auto_refund_and_marks_pending_reconciliation(monkeypatch):
    monkeypatch.setenv("DUFFEL_TOKEN", "duffel_test_x")
    monkeypatch.setattr(payments, "charge_saved_card", MagicMock(return_value="pi_real_1"))
    monkeypatch.setattr(duffel, "get_offer_details", MagicMock(return_value={"id": "off_0000real", "passengers": []}))

    fake_client = MagicMock(spec=httpx.Client)
    fake_client.post.side_effect = httpx.TimeoutException("read timeout")
    monkeypatch.setattr(httpx, "Client", lambda *a, **k: fake_client)

    mock_refund = MagicMock()
    monkeypatch.setattr(payments, "refund", mock_refund)
    receipts: list[dict] = []
    monkeypatch.setattr(state, "write_receipt", lambda _u, _k, d: receipts.append(d) or "r1")

    res = travel.book_flight("off_0000real", "410.00", "USD", "JFK-LHR", _tool_ctx())
    assert res["retryable_ambiguous"] is True
    assert res["status"] == "pending_reconciliation"
    assert res["payment_intent"] == "pi_real_1"
    assert not mock_refund.called
    assert receipts and receipts[0]["status"] == "pending_reconciliation"


@pytest.mark.parametrize("mode", ["timeout", "request_error", "http_408", "http_503", "bad_json", "null_data", "raise_uncaught"])
def test_book_flight_ambiguous_failures_skip_auto_refund_and_record_receipt(monkeypatch, mode):
    monkeypatch.setenv("DUFFEL_TOKEN", "duffel_test_x")
    monkeypatch.setattr(payments, "charge_saved_card", MagicMock(return_value="pi_real_amb"))
    monkeypatch.setattr(duffel, "get_offer_details", MagicMock(return_value={"id": "off_0000real", "passengers": []}))
    mock_refund = MagicMock()
    monkeypatch.setattr(payments, "refund", mock_refund)
    receipts: list[dict] = []
    monkeypatch.setattr(state, "write_receipt", lambda _u, _k, d: receipts.append(d) or "r1")

    if mode == "raise_uncaught":
        monkeypatch.setattr(duffel, "create_order", MagicMock(side_effect=RuntimeError("unexpected crash")))
    else:
        fake_client = MagicMock(spec=httpx.Client)
        req = httpx.Request("POST", "https://api.duffel.com/air/orders")
        if mode == "timeout":
            fake_client.post.side_effect = httpx.TimeoutException("read timeout")
        elif mode == "request_error":
            fake_client.post.side_effect = httpx.ConnectError("connection reset", request=req)
        elif mode == "http_408":
            resp = httpx.Response(408, request=req, text="timeout")
            fake_client.post.return_value = resp
        elif mode == "http_503":
            resp = httpx.Response(503, request=req, text="unavailable")
            fake_client.post.return_value = resp
        elif mode == "bad_json":
            resp = MagicMock()
            resp.raise_for_status = MagicMock()
            resp.json.side_effect = ValueError("truncated json")
            fake_client.post.return_value = resp
        elif mode == "null_data":
            resp = MagicMock()
            resp.raise_for_status = MagicMock()
            resp.json.return_value = {"data": None}
            fake_client.post.return_value = resp
        monkeypatch.setattr(httpx, "Client", lambda *a, **k: fake_client)

    tc = _tool_ctx()
    tc.state["profile"] = None
    res = travel.book_flight("off_0000real", "410.00", " usd ", "JFK-LHR", tc)
    assert res["retryable_ambiguous"] is True
    assert res["status"] == "pending_reconciliation"
    assert res["payment_intent"] == "pi_real_amb"
    assert res["currency"] == "USD"
    assert not mock_refund.called
    assert len(receipts) == 1 and receipts[0]["amount"] == "410.00"


def test_duffel_create_order_handles_null_fields_safely(monkeypatch):
    monkeypatch.setenv("DUFFEL_TOKEN", "duffel_test_x")
    mock_get = MagicMock()
    mock_get.raise_for_status = MagicMock()
    mock_get.json.return_value = {"data": None}
    mock_post = MagicMock()
    mock_post.raise_for_status = MagicMock()
    mock_post.json.return_value = {
        "data": {"id": "ord_1", "booking_reference": "ZZ99ZZ", "documents": [None, {"unique_identifier": "DOC1"}]}
    }
    client = MagicMock(spec=httpx.Client)
    client.get.return_value = mock_get
    client.post.return_value = mock_post

    res = duffel.create_order(
        "off_live_1", {"title": None, "gender": None, "name": ""}, "120.00", "USD", client=client  # type: ignore[dict-item]
    )
    assert res["status"] == "confirmed"
    assert res["documents"] == ["DOC1"]


def test_refund_passes_idempotency_key_and_reports_error(monkeypatch):
    assert payments.refund("", "x")["refunded"] is False
    assert payments.refund(None, "x")["refunded"] is False
    sim_res = payments.refund("pi_sim_1", "x")
    assert sim_res["refunded"] is True and sim_res["status"] == "succeeded"

    monkeypatch.delenv("STRIPE_SECRET_KEY", raising=False)
    assert payments.refund("pi_9", "x")["refunded"] is False

    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_ref")
    mock_refund = MagicMock(return_value=NS(id="re_ok", status="succeeded"))
    monkeypatch.setattr(stripe.Refund, "create", mock_refund)
    ok_res = payments.refund("pi_9", "r" * 600)
    assert ok_res == {"refunded": True, "refund_id": "re_ok", "status": "succeeded"}
    assert mock_refund.call_args.kwargs["payment_intent"] == "pi_9"
    assert mock_refund.call_args.kwargs["idempotency_key"] == "refund-pi_9"
    assert mock_refund.call_args.kwargs["api_key"] == "sk_test_ref"
    assert len(mock_refund.call_args.kwargs["metadata"]["reason"]) == 500

    mock_refund.return_value = NS(id="re_pend", status="pending", failure_reason=None)
    assert payments.refund("pi_9", "x") == {
        "refunded": False,
        "refund_id": "re_pend",
        "status": "pending",
        "error": "refund pending",
    }

    mock_refund.return_value = NS(id="re_fail", status="failed", failure_reason="expired_or_canceled_card")
    assert payments.refund("pi_9", "x") == {
        "refunded": False,
        "refund_id": "re_fail",
        "status": "failed",
        "error": "expired_or_canceled_card",
    }

    mock_refund.side_effect = RuntimeError("boom")
    res = payments.refund("pi_9", "booking failed")
    assert res == {"refunded": False, "error": "boom"}


def test_book_flight_idempotency_key_scoped_and_guards_non_str_call_id(monkeypatch):
    monkeypatch.setenv("DUFFEL_TOKEN", "duffel_test_x")
    seen_keys: list[str] = []

    def fake_charge(_uid, _amt, _curr, idem_key, _desc):
        seen_keys.append(idem_key)
        return "pi_ok"

    monkeypatch.setattr(payments, "charge_saved_card", fake_charge)
    monkeypatch.setattr(duffel, "create_order", MagicMock(return_value={"status": "confirmed", "pnr": "AA11AA", "order_id": "ord_1"}))
    monkeypatch.setattr(state, "write_receipt", lambda *_a: "r1")

    travel.book_flight("off_0000xyz", "100.00", "USD", "trip", _tool_ctx("u_alice", "fc_1"))
    travel.book_flight("off_0000xyz", "100.00", "USD", "trip", _tool_ctx("u_bob", "fc_1"))
    travel.book_flight("off_0000xyz", "100.00", "USD", "trip", _tool_ctx("u_alice", "fc_2"))
    travel.book_flight("off_0000xyz", "100.00", "USD", "trip", _tool_ctx("u_alice", "fc_1"))
    travel.book_flight("off_0000xyz", "100.00", "USD", "trip", _tool_ctx("u_alice", MagicMock()))
    travel.book_flight("off_0000xyz", "100.00", "USD", "trip", _tool_ctx("u_alice", "   "))
    travel.book_flight("off_0000xyz", "100.00", "USD", "trip", _tool_ctx("u_alice", "   "))
    travel.book_flight("off_0000xyz", "100.00", "USD", "trip", _tool_ctx("u_alice", "x" * 300))

    assert seen_keys[0] != seen_keys[1]
    assert seen_keys[0] != seen_keys[2]
    assert seen_keys[0] == seen_keys[3]
    assert "MagicMock" not in seen_keys[4]
    assert seen_keys[4].startswith("flight-u_alice-") and len(seen_keys[4].rsplit("-", 1)[1]) == 32
    assert seen_keys[5] != seen_keys[6]
    assert len(seen_keys[7]) <= 255


def test_book_ground_and_hotel_never_charge_stripe(monkeypatch):
    mock_charge = MagicMock()
    receipts: list[dict] = []
    monkeypatch.setattr(payments, "charge_saved_card", mock_charge)
    monkeypatch.setattr(state, "write_receipt", lambda _u, _k, d: receipts.append(d) or "r1")

    monkeypatch.delenv("ALLOW_SIMULATED_BOOKINGS", raising=False)
    g1 = travel.book_ground_travel("trk_amtk_acela_1", "Amtrak", "118.00", "USD", "BOS-NYC", _tool_ctx())
    h1 = travel.book_hotel("rate_std_1", "189.00", "USD", "Hotel", _tool_ctx())
    assert g1["status"] == "unsupported"
    assert h1["status"] == "unsupported"
    assert not mock_charge.called
    assert receipts == []

    monkeypatch.setenv("ALLOW_SIMULATED_BOOKINGS", "true")
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_x")
    assert travel.book_ground_travel("trk_1", "Amtrak", "118.00", "USD", "BOS-NYC", _tool_ctx())["status"] == "unsupported"
    assert travel.book_hotel("rate_1", "189.00", "USD", "Hotel", _tool_ctx())["status"] == "unsupported"
    monkeypatch.delenv("STRIPE_SECRET_KEY", raising=False)
    monkeypatch.setenv("DUFFEL_TOKEN", "duffel_live_x")
    assert travel.book_ground_travel("trk_1", "Amtrak", "118.00", "USD", "BOS-NYC", _tool_ctx())["status"] == "unsupported"
    assert travel.book_hotel("rate_1", "189.00", "USD", "Hotel", _tool_ctx())["status"] == "unsupported"
    monkeypatch.delenv("DUFFEL_TOKEN", raising=False)

    g2 = travel.book_ground_travel("trk_amtk_acela_1", "Amtrak", "118.00", "USD", "BOS-NYC", _tool_ctx())
    h2 = travel.book_hotel("rate_std_1", "189.00", "USD", "Hotel", _tool_ctx())
    assert g2["simulation_mode"] is True and g2["payment_intent"] is None and "SIMULATION DEMO" in g2["disclaimer"]
    assert h2["simulation_mode"] is True and h2["payment_intent"] is None and "SIMULATION DEMO" in h2["disclaimer"]
    assert not mock_charge.called
    assert len(receipts) == 2
    assert all("amount" not in r and "quoted_total" in r for r in receipts)


def test_turn_tracker_propagates_across_copy_context_and_child_tasks(monkeypatch):
    svc = InMemorySessionService()
    monkeypatch.setattr(core, "session_service", svc)
    monkeypatch.setattr(core.state, "log_cost", lambda *a, **k: None)
    monkeypatch.setattr(core.state, "log_message", lambda *a, **k: None)
    monkeypatch.setattr(core.ctxmod, "build", lambda _u: {})

    monkeypatch.setattr(core.state, "create_approval", lambda *a: "ap_pause")

    async def run_scenario(start_side_effect: bool, via_task: bool, emit_pause: bool = False):
        async def fake_run_async(**_kwargs):
            if emit_pause:
                fc = NS(name=core.CONFIRM_FN, id="req_p1", args={"originalFunctionCall": {"name": "book_flight", "args": {"summary": "BOS-JFK"}}})
                yield NS(author="travel", usage_metadata=None, get_function_calls=lambda: [fc], is_final_response=lambda: False, content=None)
            if start_side_effect:
                if via_task:
                    async def child():
                        contextvars.copy_context().run(approvals.mark_side_effect_started)

                    await asyncio.create_task(child())
                else:
                    contextvars.copy_context().run(approvals.mark_side_effect_started)
            raise RuntimeError("downstream boom")

        monkeypatch.setattr(core, "runner", NS(run_async=fake_run_async))
        inb = Inbound(user_id="u_track", channel="web", channel_address="addr_track", text="go")
        user = {"user_id": "u_track", "session_id": f"s_{start_side_effect}_{via_task}_{emit_pause}", "profile": {}}
        return await core._run(inb, user, types.Content(role="user", parts=[types.Part(text="go")]))

    outs_before = asyncio.run(run_scenario(start_side_effect=False, via_task=False))
    assert "Nothing was sent or paid" in outs_before[0].text

    outs_pause = asyncio.run(run_scenario(start_side_effect=False, via_task=False, emit_pause=True))
    assert any("Nothing was sent or paid" in o.text for o in outs_pause)

    outs_copy = asyncio.run(run_scenario(start_side_effect=True, via_task=False))
    assert "Do not retry until you verify" in outs_copy[0].text

    outs_task = asyncio.run(run_scenario(start_side_effect=True, via_task=True))
    assert "Do not retry until you verify" in outs_task[0].text
    assert approvals.get_turn_tracker() is None


def test_gated_tool_wrapper_and_turn_tracker_reset_across_sequential_turns(monkeypatch):
    def sync_pay(amount: float, tool_context: ToolContext) -> dict:
        del tool_context
        return {"paid": amount}

    async def async_pay(amount: float, tool_context: ToolContext) -> dict:
        del tool_context
        return {"paid": amount}

    t_sync = approvals.gated_tool(sync_pay, "pay")
    t_async = approvals.gated_tool(async_pay, "pay")
    assert getattr(t_sync.func, "_lifeadmin_kind", None) == "pay"
    assert getattr(t_async.func, "_lifeadmin_kind", None) == "pay"
    assert approvals.get_turn_tracker() is None

    async def exercise():
        monkeypatch.setattr(state, "config", lambda: {"kill_switch": False})
        monkeypatch.setattr(state, "get_user", lambda _u: {"daily_cap": 1000.0, "paused": False})
        monkeypatch.setattr(state, "spent_today", lambda _u: 0.0)
        monkeypatch.setattr(state, "get_daily_spend_usd", lambda _u: 0.0)
        monkeypatch.setattr(state, "standing_rules", lambda _u: [])
        monkeypatch.setattr(state, "reserve_spend", lambda *_a, **_kw: True)
        monkeypatch.setattr(state, "commit_spend", lambda *_a, **_kw: True)
        monkeypatch.setattr(state, "release_spend", lambda *_a, **_kw: True)
        tc = NS(state={"user_id": "u1", "standing_rules": []})
        with approvals.turn_tracker_scope() as tr:
            assert not tr.started.is_set()
            assert await t_sync.check_require_confirmation({"amount": 10.0}, tc) is True  # type: ignore[arg-type]
            assert not tr.started.is_set()
            contextvars.copy_context().run(t_sync.func, 10.0, tc)
            assert tr.started.is_set()
        assert approvals.get_turn_tracker() is None

        with approvals.turn_tracker_scope() as tr_async:
            res = await t_async.func(20.0, tc)
            assert res == {"paid": 20.0}
            assert tr_async.started.is_set()
        assert approvals.get_turn_tracker() is None

        svc = InMemorySessionService()
        monkeypatch.setattr(core, "session_service", svc)
        monkeypatch.setattr(core.state, "config", lambda: {"kill_switch": False})
        monkeypatch.setattr(core.state, "log_message", lambda *a, **k: None)
        monkeypatch.setattr(core.state, "bump_task", lambda *a, **k: None)
        monkeypatch.setattr(core.state, "log_cost", lambda *a, **k: None)
        monkeypatch.setattr(
            core.state,
            "get_user",
            lambda u: {
                "user_id": u,
                "consented": True,
                "paused": False,
                "daily_cap": 1000.0,
                "session_id": f"s_{u}",
                "profile": {},
            },
        )
        monkeypatch.setattr(core.ctxmod, "build", lambda _u: {})

        async def run_succeed_with_side_effect(**_kwargs):
            t_sync.func(5.0, NS(state={"user_id": "u_first"}))
            yield NS(author="a", usage_metadata=None, get_function_calls=list, is_final_response=lambda: True, content=None)

        async def run_fail_without_side_effect(**_kwargs):
            if False:
                yield None
            raise RuntimeError("early boom")

        async def run_blocked(**_kwargs):
            if False:
                yield None
            raise approvals.ApprovalBlocked("paused")

        seen_trackers: list[approvals.TurnTracker] = []
        orig_run_with_tracker = core._run_with_tracker

        async def spy_run(inb, user, msg, tracker):
            seen_trackers.append(tracker)
            return await orig_run_with_tracker(inb, user, msg, tracker)

        monkeypatch.setattr(core, "_run_with_tracker", spy_run)

        monkeypatch.setattr(core, "runner", NS(run_async=run_succeed_with_side_effect))
        await core.run_scheduled({"id": "t1", "user_id": "u_first", "kind": "watch", "description": "d1"})
        assert seen_trackers[-1].started.is_set() and seen_trackers[-1].turn_completed.is_set()
        assert approvals.get_turn_tracker() is None

        monkeypatch.setattr(core, "runner", NS(run_async=run_fail_without_side_effect))
        outs = await core.run_scheduled({"id": "t2", "user_id": "u_second", "kind": "watch", "description": "d2"})
        assert "Nothing was sent or paid" in outs[0].text
        assert seen_trackers[-1].failed.is_set() and not seen_trackers[-1].started.is_set()
        assert approvals.get_turn_tracker() is None

        monkeypatch.setattr(core, "runner", NS(run_async=run_blocked))
        outs_blk = await core.handle(Inbound(user_id="u_blk", channel="web", channel_address="addr_blk", text="hi"))
        assert "paused" in outs_blk[0].text
        assert seen_trackers[-1].blocked.is_set() and not seen_trackers[-1].turn_completed.is_set()
        assert approvals.get_turn_tracker() is None

        monkeypatch.setattr(core.state, "log_cost", MagicMock(side_effect=RuntimeError("log boom")))
        monkeypatch.setattr(core, "runner", NS(run_async=run_succeed_with_side_effect))
        outs_cost = await core._run(
            Inbound(user_id="u_third", channel="web", channel_address="addr_third", text="hi"),
            {"user_id": "u_third", "session_id": "s_u_third", "profile": {}},
            types.Content(role="user", parts=[types.Part(text="hi")]),
        )
        assert outs_cost and outs_cost[0].user_id == "u_third"
        assert approvals.get_turn_tracker() is None

    asyncio.run(exercise())
