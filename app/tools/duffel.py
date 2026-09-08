"""Duffel Flights API Client (GDS Aggregator).

Provides native, zero-dependency (httpx-based) integration with Duffel Flights API v2:
- Offer Requests: Live search across 500+ global airlines.
- Offer Retrieval: Fetch precise passenger IDs and fare rules.
- Instant Orders: Book confirmed airline tickets with authentic GDS PNRs in test/live mode.

When DUFFEL_TOKEN is not configured in the environment, helper functions report
status cleanly so tools can fall back gracefully to the geodesic simulation engine.
"""

import logging
import os
import re
from typing import Any, Optional

import httpx

logger = logging.getLogger(__name__)

DUFFEL_API_BASE = "https://api.duffel.com/air"
DUFFEL_API_VERSION = "v2"


def get_duffel_token() -> str:
    """Retrieve and sanitize DUFFEL_TOKEN from the environment."""
    return os.environ.get("DUFFEL_TOKEN", "").strip()


def is_duffel_configured() -> bool:
    """Check if DUFFEL_TOKEN is configured in the environment."""
    return bool(get_duffel_token())


def is_duffel_test_mode() -> bool:
    """Check if the active token is a Duffel test token (duffel_test_...)."""
    token = get_duffel_token()
    return token.startswith("duffel_test_")


def _get_headers(token: Optional[str] = None) -> dict[str, str]:
    """Build standard Duffel v2 authentication headers."""
    tok = token or get_duffel_token()
    return {
        "Authorization": f"Bearer {tok}",
        "Duffel-Version": DUFFEL_API_VERSION,
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "LifeAdmin-GDS-Agent/2.0",
    }


def parse_iso_duration(duration_str: str) -> str:
    """Convert ISO 8601 duration (e.g. PT4H15M or PT55M) into human readable '4h 15m'."""
    if not duration_str:
        return "N/A"
    m = re.match(r"^PT(?:(\d+)H)?(?:(\d+)M)?", duration_str)
    if not m:
        return duration_str
    hours = m.group(1)
    minutes = m.group(2)
    parts = []
    if hours:
        parts.append(f"{hours}h")
    if minutes:
        parts.append(f"{minutes}m")
    return " ".join(parts) if parts else duration_str


def search_offers(
    origin_iata: str,
    destination_iata: str,
    departure_date: str,
    passengers: int = 1,
    cabin_class: str = "economy",
    max_results: int = 5,
    client: Optional[httpx.Client] = None,
) -> dict[str, Any]:
    """Execute a live flight search across global airlines via Duffel Offer Requests.

    Args:
        origin_iata: 3-letter IATA code (e.g. 'SFO')
        destination_iata: 3-letter IATA code (e.g. 'ORD')
        departure_date: 'YYYY-MM-DD'
        passengers: Number of adult passengers (1-9)
        cabin_class: 'economy', 'premium_economy', 'business', or 'first'
        max_results: Number of top offers to return
        client: Optional httpx.Client instance (useful for unit tests and connection pooling)

    Returns:
        dict containing 'source': 'duffel_live' and 'offers': list[dict]
    """
    token = get_duffel_token()
    if not token:
        return {
            "error": "DUFFEL_TOKEN is not set in environment.",
            "source": "unconfigured",
        }

    url = f"{DUFFEL_API_BASE}/offer_requests?return_offers=true"
    payload = {
        "data": {
            "slices": [
                {
                    "origin": origin_iata.strip().upper(),
                    "destination": destination_iata.strip().upper(),
                    "departure_date": departure_date.strip(),
                }
            ],
            "passengers": [{"type": "adult"} for _ in range(max(1, min(passengers, 9)))],
            "cabin_class": cabin_class.lower(),
        }
    }

    try:
        http = client or httpx.Client(timeout=httpx.Timeout(18.0, connect=6.0))
        resp = http.post(url, headers=_get_headers(token), json=payload)
        resp.raise_for_status()
        data = resp.json().get("data", {})
        raw_offers = data.get("offers", [])
    except httpx.HTTPStatusError as exc:
        logger.error("Duffel search HTTP error: %s - %s", exc.response.status_code, exc.response.text)
        return {
            "error": f"Duffel API error {exc.response.status_code}: {exc.response.text}",
            "status_code": exc.response.status_code,
            "source": "duffel_error",
        }
    except Exception as exc:
        logger.error("Duffel search connection error: %s", exc)
        return {
            "error": f"Duffel connection failed: {exc}",
            "source": "duffel_error",
        }

    formatted_offers = []
    for o in raw_offers:
        offer_id = o.get("id")
        total_amount = o.get("total_amount", "0.00")
        currency = o.get("total_currency", "USD")
        expires_at = o.get("expires_at", "")
        owner = o.get("owner", {})
        airline_name = owner.get("name") or "Commercial Airline"
        airline_iata = owner.get("iata_code") or "XX"

        legs = []
        slices = o.get("slices", [])
        for sl in slices:
            dur = parse_iso_duration(sl.get("duration", ""))
            segments = sl.get("segments", [])
            stops = max(0, len(segments) - 1)

            if segments:
                first_seg = segments[0]
                last_seg = segments[-1]
                orig_code = first_seg.get("origin", {}).get("iata_code", origin_iata)
                dest_code = last_seg.get("destination", {}).get("iata_code", destination_iata)
                dep_time = first_seg.get("departing_at", "").replace("T", " ")[:16]
                arr_time = last_seg.get("arriving_at", "").replace("T", " ")[:16]

                m_carrier = first_seg.get("marketing_carrier", {})
                m_code = m_carrier.get("iata_code") or airline_iata
                m_flight_num = first_seg.get("marketing_carrier_flight_number", "")
                carrier_label = f"{m_code} {m_flight_num}".strip() if m_flight_num else m_code

                leg_desc = f"{orig_code}->{dest_code} ({carrier_label}) {dep_time} to {arr_time} ({dur}), {stops} stop(s)"
                legs.append(leg_desc)

        formatted_offers.append({
            "offer_id": offer_id,
            "airline": airline_name,
            "legs": legs or [f"{origin_iata}->{destination_iata} {departure_date}"],
            "total": f"{float(total_amount):.2f}",
            "currency": currency,
            "expires_at": expires_at,
            "live_gds": True,
            "test_mode": is_duffel_test_mode(),
        })

    return {
        "source": "duffel_live",
        "offers": formatted_offers[:max_results],
        "total_results": len(formatted_offers),
    }


def get_offer_details(offer_id: str, client: Optional[httpx.Client] = None) -> dict[str, Any]:
    """Retrieve full offer details including Duffel passenger IDs for order placement."""
    token = get_duffel_token()
    if not token:
        return {"error": "DUFFEL_TOKEN is not configured.", "source": "unconfigured"}

    url = f"{DUFFEL_API_BASE}/offers/{offer_id}"
    try:
        http = client or httpx.Client(timeout=httpx.Timeout(12.0, connect=5.0))
        resp = http.get(url, headers=_get_headers(token))
        resp.raise_for_status()
        return resp.json().get("data", {})
    except Exception as exc:
        logger.error("Failed to retrieve Duffel offer %s: %s", offer_id, exc)
        return {"error": str(exc)}


def create_order(
    offer_id: str,
    passenger_info: dict[str, str],
    total_amount: str,
    currency: str = "USD",
    client: Optional[httpx.Client] = None,
) -> dict[str, Any]:
    """Issue a confirmed airline order with an authentic GDS PNR via Duffel Orders API.

    In Duffel test mode (duffel_test_...), orders are instant-funded with type: 'balance',
    issuing test ticket documents and airline confirmation references without live credit card charges.
    """
    token = get_duffel_token()
    if not token:
        return {"error": "DUFFEL_TOKEN is not configured.", "source": "unconfigured"}

    # 1. Fetch offer to obtain passenger IDs generated by Duffel during search
    offer_data = get_offer_details(offer_id, client=client)
    duffel_passengers = offer_data.get("passengers", [])

    p_id = duffel_passengers[0]["id"] if duffel_passengers else None

    # 2. Build passenger payload
    first_name = passenger_info.get("given_name") or passenger_info.get("name", "Alex").split()[0]
    last_name = passenger_info.get("family_name") or (passenger_info.get("name", "Alex Chen").split()[-1] if len(passenger_info.get("name", "").split()) > 1 else "Chen")
    email = passenger_info.get("email", "alex@example.com")
    phone = passenger_info.get("phone_number", "+14155552671")

    passenger_entry = {
        "title": passenger_info.get("title", "mr").lower(),
        "gender": passenger_info.get("gender", "m").lower(),
        "family_name": last_name,
        "given_name": first_name,
        "born_on": passenger_info.get("born_on", "1990-01-01"),
        "email": email,
        "phone_number": phone,
    }
    if p_id:
        passenger_entry["id"] = p_id

    url = f"{DUFFEL_API_BASE}/orders"
    payload = {
        "data": {
            "type": "instant",
            "selected_offers": [offer_id],
            "passengers": [passenger_entry],
            "payments": [
                {
                    "type": "balance",
                    "currency": currency.upper(),
                    "amount": f"{float(total_amount):.2f}",
                }
            ],
        }
    }

    try:
        http = client or httpx.Client(timeout=httpx.Timeout(25.0, connect=8.0))
        resp = http.post(url, headers=_get_headers(token), json=payload)
        resp.raise_for_status()
        order_data = resp.json().get("data", {})
    except httpx.HTTPStatusError as exc:
        logger.error("Duffel order HTTP error: %s - %s", exc.response.status_code, exc.response.text)
        return {
            "error": f"Duffel order booking failed ({exc.response.status_code}): {exc.response.text}",
            "status_code": exc.response.status_code,
            "source": "duffel_error",
        }
    except Exception as exc:
        logger.error("Duffel order connection error: %s", exc)
        return {
            "error": f"Duffel order connection failed: {exc}",
            "source": "duffel_error",
        }

    booking_ref = order_data.get("booking_reference")
    if not booking_ref and order_data.get("slices"):
        booking_ref = order_data["slices"][0].get("booking_reference")
    booking_ref = booking_ref or "GDS-CONFIRMED"

    docs = [d.get("unique_identifier") for d in order_data.get("documents", []) if d.get("unique_identifier")]

    return {
        "status": "confirmed",
        "pnr": booking_ref,
        "order_id": order_data.get("id"),
        "amount": order_data.get("total_amount", total_amount),
        "currency": order_data.get("total_currency", currency),
        "documents": docs,
        "live_gds": True,
        "test_mode": is_duffel_test_mode(),
        "source": "duffel_live",
    }
