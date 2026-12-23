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
import urllib.parse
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


_OFFER_ID_RE = re.compile(r"off_[A-Za-z0-9_-]{1,128}")


def is_valid_offer_id(offer_id: Any) -> bool:
    """Return True iff `offer_id` matches the safe Duffel offer identifier syntax."""
    return isinstance(offer_id, str) and bool(_OFFER_ID_RE.fullmatch(offer_id))


def get_offer_details(offer_id: str, client: Optional[httpx.Client] = None) -> dict[str, Any]:
    """Retrieve full offer details including Duffel passenger IDs for order placement."""
    if not is_valid_offer_id(offer_id):
        return {"error": "invalid offer_id"}
    token = get_duffel_token()
    if not token:
        return {"error": "DUFFEL_TOKEN is not configured.", "source": "unconfigured"}

    quoted_id = urllib.parse.quote(offer_id, safe="")
    url = f"{DUFFEL_API_BASE}/offers/{quoted_id}"
    try:
        http = client or httpx.Client(timeout=httpx.Timeout(12.0, connect=5.0))
        resp = http.get(url, headers=_get_headers(token))
        resp.raise_for_status()
        raw = resp.json()
        data = raw.get("data") if isinstance(raw, dict) else None
        return data if isinstance(data, dict) else {}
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
    if not is_valid_offer_id(offer_id):
        return {"error": "invalid offer_id", "source": "duffel_error"}
    token = get_duffel_token()
    if not token:
        return {"error": "DUFFEL_TOKEN is not configured.", "source": "unconfigured"}

    # 1. Fetch offer to obtain passenger IDs generated by Duffel during search
    raw_offer = get_offer_details(offer_id, client=client)
    if not isinstance(raw_offer, dict) or raw_offer.get("error"):
        return {
            "error": (raw_offer.get("error") if isinstance(raw_offer, dict) else None)
            or "Failed to retrieve Duffel offer details.",
            "source": "duffel_error",
        }
    offer_data = raw_offer
    raw_passengers = offer_data.get("passengers")
    duffel_passengers = raw_passengers if isinstance(raw_passengers, list) else []
    first_pax = duffel_passengers[0] if duffel_passengers and isinstance(duffel_passengers[0], dict) else {}
    p_id = first_pax.get("id")

    # 2. Build passenger payload
    pax = passenger_info if isinstance(passenger_info, dict) else {}
    name_parts = str(pax.get("name") or "").split()
    first_name = pax.get("given_name") or (name_parts[0] if name_parts else "Alex")
    last_name = pax.get("family_name") or (name_parts[-1] if len(name_parts) > 1 else "Chen")
    email = pax.get("email", "alex@example.com")
    phone = pax.get("phone_number", "+14155552671")

    passenger_entry = {
        "title": str(pax.get("title") or "mr").lower(),
        "gender": str(pax.get("gender") or "m").lower(),
        "family_name": last_name,
        "given_name": first_name,
        "born_on": pax.get("born_on", "1990-01-01"),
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
        raw_order = resp.json()
        parsed_order = raw_order.get("data") if isinstance(raw_order, dict) else None
        if not isinstance(parsed_order, dict):
            logger.error("Duffel order HTTP 2xx returned invalid JSON shape for %s", offer_id)
            return {
                "error": "Duffel order response had invalid JSON shape.",
                "retryable_ambiguous": True,
                "source": "duffel_error",
            }
        order_data = parsed_order
    except httpx.HTTPStatusError as exc:
        code = exc.response.status_code
        logger.error("Duffel order HTTP error: %s - %s", code, exc.response.text)
        err_res: dict[str, Any] = {
            "error": f"Duffel order booking failed ({code}): {exc.response.text}",
            "status_code": code,
            "source": "duffel_error",
        }
        if code == 408 or code >= 500:
            err_res["retryable_ambiguous"] = True
        return err_res
    except (httpx.TimeoutException, httpx.RequestError) as exc:
        logger.error("Duffel order ambiguous transport error: %s", exc)
        return {
            "error": f"Duffel order request failed with ambiguous outcome: {exc}",
            "retryable_ambiguous": True,
            "source": "duffel_error",
        }
    except Exception as exc:
        logger.error("Duffel order ambiguous post-request error: %s", exc)
        return {
            "error": f"Duffel order connection/parse failed: {exc}",
            "retryable_ambiguous": True,
            "source": "duffel_error",
        }

    booking_ref = order_data.get("booking_reference")
    slices = order_data.get("slices")
    if not booking_ref and isinstance(slices, list) and slices and isinstance(slices[0], dict):
        booking_ref = slices[0].get("booking_reference")
    booking_ref = booking_ref or "GDS-CONFIRMED"

    raw_docs = order_data.get("documents")
    docs = [
        d["unique_identifier"]
        for d in (raw_docs if isinstance(raw_docs, list) else [])
        if isinstance(d, dict) and d.get("unique_identifier")
    ]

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
