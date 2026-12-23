"""Unit and integration tests for Duffel GDS client and travel tool rewiring."""
import os
from unittest.mock import MagicMock, patch
import httpx
import pytest

from app.tools import duffel, travel
from google.adk.tools import ToolContext


def test_parse_iso_duration():
    assert duffel.parse_iso_duration("PT4H15M") == "4h 15m"
    assert duffel.parse_iso_duration("PT55M") == "55m"
    assert duffel.parse_iso_duration("PT2H") == "2h"
    assert duffel.parse_iso_duration("") == "N/A"


def test_duffel_unconfigured_fallback():
    with patch.dict(os.environ, {"DUFFEL_TOKEN": ""}, clear=False):
        assert not duffel.is_duffel_configured()
        res = duffel.search_offers("SFO", "ORD", "2026-09-10")
        assert res.get("source") == "unconfigured"

        # travel.search_flights should fall back to dynamic geodesic engine
        flights = travel.search_flights("SFO", "ORD", "2026-09-10")
        assert len(flights["offers"]) > 0
        assert "SFO->ORD" in flights["offers"][0]["legs"][0]


def test_duffel_search_offers_mocked_success():
    mock_response_data = {
        "data": {
            "offers": [
                {
                    "id": "off_live_12345",
                    "total_amount": "245.50",
                    "total_currency": "USD",
                    "expires_at": "2026-09-10T23:59:59Z",
                    "owner": {
                        "name": "United Airlines",
                        "iata_code": "UA"
                    },
                    "slices": [
                        {
                            "duration": "PT4H10M",
                            "segments": [
                                {
                                    "origin": {"iata_code": "SFO"},
                                    "destination": {"iata_code": "ORD"},
                                    "departing_at": "2026-09-10T17:30:00",
                                    "arriving_at": "2026-09-10T23:40:00",
                                    "marketing_carrier": {"name": "United Airlines", "iata_code": "UA"},
                                    "marketing_carrier_flight_number": "881"
                                }
                            ]
                        }
                    ]
                }
            ]
        }
    }

    mock_resp = MagicMock()
    mock_resp.json.return_value = mock_response_data
    mock_resp.raise_for_status = MagicMock()

    mock_client = MagicMock(spec=httpx.Client)
    mock_client.post.return_value = mock_resp

    with patch.dict(os.environ, {"DUFFEL_TOKEN": "duffel_test_mock_token"}):
        assert duffel.is_duffel_configured()
        assert duffel.is_duffel_test_mode()

        res = duffel.search_offers("SFO", "ORD", "2026-09-10", client=mock_client)
        assert res.get("source") == "duffel_live"
        assert len(res["offers"]) == 1
        top_offer = res["offers"][0]
        assert top_offer["offer_id"] == "off_live_12345"
        assert top_offer["airline"] == "United Airlines"
        assert top_offer["total"] == "245.50"
        assert top_offer["live_gds"] is True
        assert top_offer["test_mode"] is True
        assert "UA 881" in top_offer["legs"][0]


def test_duffel_create_order_mocked_success():
    mock_offer_data = {
        "data": {
            "id": "off_live_12345",
            "passengers": [{"id": "pas_0001_mock"}]
        }
    }
    mock_order_data = {
        "data": {
            "id": "ord_duffel_9988",
            "booking_reference": "UA99XYZ",
            "total_amount": "245.50",
            "total_currency": "USD",
            "documents": [{"unique_identifier": "016-99281726"}]
        }
    }

    mock_get_resp = MagicMock()
    mock_get_resp.json.return_value = mock_offer_data
    mock_get_resp.raise_for_status = MagicMock()

    mock_post_resp = MagicMock()
    mock_post_resp.json.return_value = mock_order_data
    mock_post_resp.raise_for_status = MagicMock()

    mock_client = MagicMock(spec=httpx.Client)
    mock_client.get.return_value = mock_get_resp
    mock_client.post.return_value = mock_post_resp

    with patch.dict(os.environ, {"DUFFEL_TOKEN": "duffel_test_mock_token"}):
        res = duffel.create_order(
            offer_id="off_live_12345",
            passenger_info={"given_name": "Alex", "family_name": "Chen", "email": "alex@example.com"},
            total_amount="245.50",
            currency="USD",
            client=mock_client
        )
        assert res.get("status") == "confirmed"
        assert res.get("pnr") == "UA99XYZ"
        assert res.get("order_id") == "ord_duffel_9988"
        assert res.get("documents") == ["016-99281726"]
        assert res.get("live_gds") is True


def test_duffel_create_order_uses_non_default_passenger_fields():
    mock_offer_data = {
        "data": {
            "id": "off_live_54321",
            "passengers": [{"id": "pas_0002_mock"}]
        }
    }
    mock_order_data = {
        "data": {
            "id": "ord_duffel_7711",
            "booking_reference": "DL77PRI",
            "total_amount": "312.75",
            "total_currency": "USD",
            "documents": [{"unique_identifier": "006-77112233"}]
        }
    }

    mock_get_resp = MagicMock()
    mock_get_resp.json.return_value = mock_offer_data
    mock_get_resp.raise_for_status = MagicMock()

    mock_post_resp = MagicMock()
    mock_post_resp.json.return_value = mock_order_data
    mock_post_resp.raise_for_status = MagicMock()

    mock_client = MagicMock(spec=httpx.Client)
    mock_client.get.return_value = mock_get_resp
    mock_client.post.return_value = mock_post_resp

    with patch.dict(os.environ, {"DUFFEL_TOKEN": "duffel_test_mock_token"}):
        res = duffel.create_order(
            offer_id="off_live_54321",
            passenger_info={"given_name": "Priya", "family_name": "Nair", "email": "priya@example.org"},
            total_amount="312.75",
            currency="USD",
            client=mock_client,
        )
        assert res["status"] == "confirmed"
        sent_body = mock_client.post.call_args.kwargs["json"]
        pax = sent_body["data"]["passengers"][0]
        assert pax["given_name"] == "Priya"
        assert pax["family_name"] == "Nair"
        assert pax["email"] == "priya@example.org"


@patch("app.harness.state.write_receipt")
def test_travel_book_flight_simulation_disclaimer(mock_write_receipt):
    mock_write_receipt.return_value = "rec_test_123"

    mock_tool_context = MagicMock(spec=ToolContext)
    mock_tool_context.state = {
        "user_id": "test_user_123",
        "profile": {"name": "Priya Nair"}
    }
    mock_tool_context.function_call_id = "fc_sim_1"

    with patch.dict(os.environ, {"DUFFEL_TOKEN": "", "STRIPE_SECRET_KEY": "", "ALLOW_SIMULATED_BOOKINGS": "true"}, clear=False):
        res = travel.book_flight(
            offer_id="off_sim_al_sfo_ord_1",
            total="245.50",
            currency="USD",
            summary="Alaska Airlines SFO-ORD",
            tool_context=mock_tool_context
        )
        assert res["status"] == "confirmed"
        assert res["simulation_mode"] is True
        assert res["payment_intent"] is None
        assert "SIMULATION DEMO" in res["disclaimer"]
        assert res["pnr"].startswith("K")
        assert mock_write_receipt.called
        written = mock_write_receipt.call_args.args[2]
        assert "amount" not in written


@patch("app.harness.state.write_receipt")
@patch("app.tools.payments.charge_saved_card")
@patch("app.tools.duffel.create_order")
def test_travel_book_flight_duffel_live(mock_create_order, mock_charge, mock_write_receipt):
    mock_write_receipt.return_value = "rec_test_456"
    mock_charge.return_value = "pi_live_777"
    mock_create_order.return_value = {
        "status": "confirmed",
        "pnr": "DL88LIVE",
        "order_id": "ord_live_777",
        "documents": ["006-12345678"],
        "live_gds": True,
        "test_mode": True,
        "source": "duffel_live"
    }

    mock_tool_context = MagicMock(spec=ToolContext)
    mock_tool_context.state = {
        "user_id": "test_user_123",
        "profile": {"name": "Priya Nair"}
    }
    mock_tool_context.function_call_id = "fc_live_1"

    with patch.dict(os.environ, {"DUFFEL_TOKEN": "duffel_test_mock_token"}):
        res = travel.book_flight(
            offer_id="off_0000Anbc123",  # Duffel live offer ID format
            total="289.00",
            currency="USD",
            summary="Delta SFO-JFK",
            tool_context=mock_tool_context
        )
        assert res["status"] == "confirmed"
        assert res["pnr"] == "DL88LIVE"
        assert res["order_id"] == "ord_live_777"
        assert res["payment_intent"] == "pi_live_777"
        assert res["live_gds"] is True
        assert mock_charge.called
        assert mock_create_order.called
        assert mock_write_receipt.called
