"""Tests for dynamic flight route engine and Google Search Grounding integration."""
import pytest
from app.tools.travel import search_flights, _normalize_airport, _haversine_miles
from app.agents import specialists, root
from app.agents.shared import SEARCH_TOOLS


def test_normalize_airport_resolves_codes_and_names():
    assert _normalize_airport("San Francisco") == "SFO"
    assert _normalize_airport("SF") == "SFO"
    assert _normalize_airport("Chicago") == "ORD"
    assert _normalize_airport("Austin") == "AUS"
    assert _normalize_airport("Seattle") == "SEA"
    assert _normalize_airport("BOS") == "BOS"
    assert _normalize_airport("JFK") == "JFK"
    assert _normalize_airport("London") == "LHR"
    assert _normalize_airport("Tokyo") == "HND"


def test_haversine_distance_accuracy():
    # SFO (37.62, -122.38) to ORD (41.97, -87.91) is ~1840 miles
    dist = _haversine_miles(37.6213, -122.3790, 41.9742, -87.9073)
    assert 1800 <= dist <= 1900

    # BOS to JFK is ~185-190 miles
    dist_bos_jfk = _haversine_miles(42.3656, -71.0096, 40.6413, -73.7781)
    assert 170 <= dist_bos_jfk <= 200


def test_search_flights_arbitrary_city_pair():
    res = search_flights("San Francisco", "Chicago", depart_date="2026-09-10", max_results=6)
    assert "offers" in res
    offers = res["offers"]
    assert len(offers) == 6

    # Verify legs have SFO->ORD, duration is ~4h, and hub airlines are realistic
    for o in offers:
        assert "SFO->ORD" in o["legs"][0]
        assert "4h 1" in o["legs"][0]
        assert o["currency"] == "USD"
        assert float(o["total"]) > 100.0
        assert o["airline"] in ("United", "Alaska Airlines", "American Airlines", "Delta", "Southwest")


def test_search_flights_bos_jfk_legacy_continuity():
    res = search_flights("BOS", "JFK", depart_date="2026-09-10", max_results=6)
    offers = res["offers"]
    assert any(o["airline"] == "American Airlines" and o["total"] == "175.50" for o in offers)
    assert any(o["airline"] == "Delta" and o["total"] == "189.00" for o in offers)
    assert any(o["airline"] == "United" and o["total"] == "194.00" for o in offers)


def test_google_search_grounding_configured():
    assert len(SEARCH_TOOLS) >= 1
    search_tool = SEARCH_TOOLS[0]
    assert getattr(search_tool, "bypass_multi_tools_limit", False) is True

    # Check travel specialist has search tool
    travel_tool_names = [getattr(t, "name", str(t)) for t in specialists.travel.tools]
    assert any("google_search" in str(t).lower() for t in travel_tool_names)

    # Check makers specialist has search tool
    makers_tool_names = [getattr(t, "name", str(t)) for t in specialists.makers.tools]
    assert any("google_search" in str(t).lower() for t in makers_tool_names)

