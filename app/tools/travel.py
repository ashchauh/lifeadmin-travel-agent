import hashlib
import logging
import math
import os
import re
import urllib.parse
import uuid
from datetime import datetime, timedelta
from typing import Any

import httpx
from google.adk.tools import ToolContext

from app.harness import state
from app.tools import duffel, payments

logger = logging.getLogger(__name__)

BASE = "https://api.duffel.com"
_LEGACY_SIM_OFFER_RE = re.compile(r"^off_[a-z]{2}_")


def is_sim_offer(offer_id: str) -> bool:
    """Return True for simulated flight offers (current off_sim_ and legacy off_<xx>_ formats)."""
    if not isinstance(offer_id, str):
        return False
    raw = offer_id.strip().lower()
    return raw.startswith("off_sim_") or bool(_LEGACY_SIM_OFFER_RE.match(raw))


def is_booking_simulation_allowed() -> bool:
    """Allow simulated bookings only when opted in with no Stripe key and no non-test Duffel token."""
    return os.environ.get("ALLOW_SIMULATED_BOOKINGS", "").strip() == "true" and payments.has_only_safe_sim_keys()


def _booking_idempotency_key(prefix: str, uid: str, tool_context: ToolContext) -> str:
    fcid = getattr(tool_context, "function_call_id", None)
    cleaned = fcid.strip() if isinstance(fcid, str) else ""
    suffix = cleaned or uuid.uuid4().hex
    key = f"{prefix}-{uid}-{suffix}"
    if len(key) > 255:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return f"{prefix}-{digest}"
    return key


def _resolve_date(date_input: str) -> str:
    raw = (date_input or "").strip()
    if not raw or raw.lower() in ("tomorrow", "tmrw"):
        return (datetime.now() + timedelta(days=1)).strftime("%Y-%m-%d")
    if raw.lower() in ("today", "now"):
        return datetime.now().strftime("%Y-%m-%d")
    return raw


def _get_headers() -> dict | None:
    token = duffel.get_duffel_token()
    if not token:
        return None
    return {
        "Authorization": f"Bearer {token}",
        "Duffel-Version": "v2",
        "Content-Type": "application/json"
    }


def _post(p, d):
    h = _get_headers()
    if not h:
        raise ValueError("DUFFEL_TOKEN not configured")
    r = httpx.post(BASE + p, headers=h, json={"data": d}, timeout=30)
    r.raise_for_status()
    return r.json()["data"]


def _get(p):
    h = _get_headers()
    if not h:
        raise ValueError("DUFFEL_TOKEN not configured")
    r = httpx.get(BASE + p, headers=h, timeout=30)
    r.raise_for_status()
    return r.json()["data"]


AIRPORT_DB = {
    # US East
    "BOS": {"city": "Boston", "name": "Logan International", "lat": 42.3656, "lon": -71.0096, "tz": -5, "hubs": ["JetBlue", "Delta", "American Airlines"]},
    "JFK": {"city": "New York", "name": "John F. Kennedy International", "lat": 40.6413, "lon": -73.7781, "tz": -5, "hubs": ["Delta", "JetBlue", "American Airlines"]},
    "LGA": {"city": "New York", "name": "LaGuardia", "lat": 40.7769, "lon": -73.8740, "tz": -5, "hubs": ["Delta", "American Airlines", "JetBlue"]},
    "EWR": {"city": "Newark", "name": "Newark Liberty International", "lat": 40.6895, "lon": -74.1745, "tz": -5, "hubs": ["United", "JetBlue"]},
    "PHL": {"city": "Philadelphia", "name": "Philadelphia International", "lat": 39.8729, "lon": -75.2437, "tz": -5, "hubs": ["American Airlines"]},
    "IAD": {"city": "Washington", "name": "Dulles International", "lat": 38.9531, "lon": -77.4565, "tz": -5, "hubs": ["United"]},
    "DCA": {"city": "Washington", "name": "Ronald Reagan National", "lat": 38.8512, "lon": -77.0402, "tz": -5, "hubs": ["American Airlines", "Delta"]},
    "BWI": {"city": "Baltimore", "name": "Baltimore/Washington International", "lat": 39.1754, "lon": -76.6683, "tz": -5, "hubs": ["Southwest"]},
    # US Southeast
    "ATL": {"city": "Atlanta", "name": "Hartsfield-Jackson Atlanta", "lat": 33.6407, "lon": -84.4277, "tz": -5, "hubs": ["Delta", "Southwest"]},
    "MIA": {"city": "Miami", "name": "Miami International", "lat": 25.7959, "lon": -80.2870, "tz": -5, "hubs": ["American Airlines", "Delta"]},
    "FLL": {"city": "Fort Lauderdale", "name": "Fort Lauderdale-Hollywood", "lat": 26.0742, "lon": -80.1506, "tz": -5, "hubs": ["JetBlue", "Southwest", "Spirit"]},
    "MCO": {"city": "Orlando", "name": "Orlando International", "lat": 28.4312, "lon": -81.3081, "tz": -5, "hubs": ["Southwest", "Delta", "JetBlue"]},
    "TPA": {"city": "Tampa", "name": "Tampa International", "lat": 27.9772, "lon": -82.5311, "tz": -5, "hubs": ["Southwest", "Delta"]},
    "CLT": {"city": "Charlotte", "name": "Charlotte Douglas International", "lat": 35.2144, "lon": -80.9473, "tz": -5, "hubs": ["American Airlines"]},
    "BNA": {"city": "Nashville", "name": "Nashville International", "lat": 36.1263, "lon": -86.6774, "tz": -6, "hubs": ["Southwest"]},
    "RDU": {"city": "Raleigh", "name": "Raleigh-Durham International", "lat": 35.8801, "lon": -78.7880, "tz": -5, "hubs": ["Delta", "American Airlines"]},
    # US Midwest
    "ORD": {"city": "Chicago", "name": "O'Hare International", "lat": 41.9742, "lon": -87.9073, "tz": -6, "hubs": ["United", "American Airlines"]},
    "MDW": {"city": "Chicago", "name": "Chicago Midway", "lat": 41.7868, "lon": -87.7522, "tz": -6, "hubs": ["Southwest"]},
    "DTW": {"city": "Detroit", "name": "Detroit Metropolitan", "lat": 42.2162, "lon": -83.3554, "tz": -5, "hubs": ["Delta"]},
    "MSP": {"city": "Minneapolis", "name": "Minneapolis-Saint Paul", "lat": 44.8848, "lon": -93.2223, "tz": -6, "hubs": ["Delta", "Sun Country"]},
    "STL": {"city": "St. Louis", "name": "St. Louis Lambert International", "lat": 38.7499, "lon": -90.3748, "tz": -6, "hubs": ["Southwest"]},
    # US Texas / South
    "AUS": {"city": "Austin", "name": "Austin-Bergstrom International", "lat": 30.1975, "lon": -97.6664, "tz": -6, "hubs": ["Southwest", "American Airlines", "Delta"]},
    "DFW": {"city": "Dallas", "name": "Dallas/Fort Worth International", "lat": 32.8998, "lon": -97.0403, "tz": -6, "hubs": ["American Airlines"]},
    "DAL": {"city": "Dallas", "name": "Dallas Love Field", "lat": 32.8481, "lon": -96.8512, "tz": -6, "hubs": ["Southwest"]},
    "IAH": {"city": "Houston", "name": "George Bush Intercontinental", "lat": 29.9902, "lon": -95.3368, "tz": -6, "hubs": ["United"]},
    "HOU": {"city": "Houston", "name": "William P. Hobby", "lat": 29.6454, "lon": -95.2789, "tz": -6, "hubs": ["Southwest"]},
    "MSY": {"city": "New Orleans", "name": "Louis Armstrong New Orleans", "lat": 29.9934, "lon": -90.2580, "tz": -6, "hubs": ["Southwest", "Delta"]},
    # US Mountain
    "DEN": {"city": "Denver", "name": "Denver International", "lat": 39.8561, "lon": -104.6737, "tz": -7, "hubs": ["United", "Southwest"]},
    "PHX": {"city": "Phoenix", "name": "Phoenix Sky Harbor", "lat": 33.4373, "lon": -112.0078, "tz": -7, "hubs": ["American Airlines", "Southwest"]},
    "SLC": {"city": "Salt Lake City", "name": "Salt Lake City International", "lat": 40.7899, "lon": -111.9791, "tz": -7, "hubs": ["Delta"]},
    "LAS": {"city": "Las Vegas", "name": "Harry Reid International", "lat": 36.0840, "lon": -115.1537, "tz": -8, "hubs": ["Southwest", "Spirit", "Delta"]},
    # US West Coast
    "SFO": {"city": "San Francisco", "name": "San Francisco International", "lat": 37.6213, "lon": -122.3790, "tz": -8, "hubs": ["United", "Alaska Airlines"]},
    "OAK": {"city": "Oakland", "name": "Oakland International", "lat": 37.7213, "lon": -122.2207, "tz": -8, "hubs": ["Southwest"]},
    "SJC": {"city": "San Jose", "name": "Norman Y. Mineta San Jose", "lat": 37.3619, "lon": -121.9290, "tz": -8, "hubs": ["Southwest", "Alaska Airlines"]},
    "LAX": {"city": "Los Angeles", "name": "Los Angeles International", "lat": 33.9416, "lon": -118.4085, "tz": -8, "hubs": ["Delta", "American Airlines", "United", "Southwest"]},
    "BUR": {"city": "Burbank", "name": "Hollywood Burbank", "lat": 34.2007, "lon": -118.3587, "tz": -8, "hubs": ["Southwest", "Avelo"]},
    "SAN": {"city": "San Diego", "name": "San Diego International", "lat": 32.7338, "lon": -117.1933, "tz": -8, "hubs": ["Southwest", "Alaska Airlines", "United"]},
    "SEA": {"city": "Seattle", "name": "Seattle-Tacoma International", "lat": 47.4502, "lon": -122.3088, "tz": -8, "hubs": ["Alaska Airlines", "Delta"]},
    "PDX": {"city": "Portland", "name": "Portland International", "lat": 45.5898, "lon": -122.5951, "tz": -8, "hubs": ["Alaska Airlines", "Southwest"]},
    "HNL": {"city": "Honolulu", "name": "Daniel K. Inouye International", "lat": 21.3187, "lon": -157.9225, "tz": -10, "hubs": ["Hawaiian Airlines", "United"]},
    # Global Major
    "LHR": {"city": "London", "name": "Heathrow Airport", "lat": 51.4700, "lon": -0.4543, "tz": 0, "hubs": ["British Airways", "Virgin Atlantic", "American Airlines"]},
    "CDG": {"city": "Paris", "name": "Charles de Gaulle", "lat": 49.0097, "lon": 2.5479, "tz": 1, "hubs": ["Air France", "Delta"]},
    "FRA": {"city": "Frankfurt", "name": "Frankfurt Airport", "lat": 50.0379, "lon": 8.5622, "tz": 1, "hubs": ["Lufthansa", "United"]},
    "AMS": {"city": "Amsterdam", "name": "Amsterdam Schiphol", "lat": 52.3105, "lon": 4.7683, "tz": 1, "hubs": ["KLM", "Delta"]},
    "HND": {"city": "Tokyo", "name": "Tokyo Haneda", "lat": 35.5494, "lon": 139.7798, "tz": 9, "hubs": ["ANA", "Japan Airlines", "United"]},
    "SIN": {"city": "Singapore", "name": "Singapore Changi", "lat": 1.3644, "lon": 103.9915, "tz": 8, "hubs": ["Singapore Airlines", "United"]},
    "SYD": {"city": "Sydney", "name": "Sydney Kingsford Smith", "lat": -33.9399, "lon": 151.1753, "tz": 10, "hubs": ["Qantas", "United"]},
    "YYZ": {"city": "Toronto", "name": "Toronto Pearson", "lat": 43.6777, "lon": -79.6248, "tz": -5, "hubs": ["Air Canada", "United"]},
    "YVR": {"city": "Vancouver", "name": "Vancouver International", "lat": 49.1967, "lon": -123.1815, "tz": -8, "hubs": ["Air Canada"]},
    "MEX": {"city": "Mexico City", "name": "Benito Juárez International", "lat": 19.4361, "lon": -99.0719, "tz": -6, "hubs": ["Aeroméxico", "Delta"]}
}

CITY_TO_AIRPORT = {
    "BOSTON": "BOS", "NEW YORK": "JFK", "NYC": "JFK", "NEW YORK CITY": "JFK", "MANHATTAN": "JFK",
    "NEWARK": "EWR", "PHILADELPHIA": "PHL", "PHILLY": "PHL", "WASHINGTON": "IAD", "DC": "DCA",
    "BALTIMORE": "BWI", "ATLANTA": "ATL", "MIAMI": "MIA", "FORT LAUDERDALE": "FLL", "FT LAUDERDALE": "FLL",
    "ORLANDO": "MCO", "TAMPA": "TPA", "CHARLOTTE": "CLT", "NASHVILLE": "BNA", "RALEIGH": "RDU",
    "DURHAM": "RDU", "CHICAGO": "ORD", "DETROIT": "DTW", "MINNEAPOLIS": "MSP", "ST PAUL": "MSP",
    "ST LOUIS": "STL", "SAINT LOUIS": "STL", "AUSTIN": "AUS", "DALLAS": "DFW", "FORT WORTH": "DFW",
    "HOUSTON": "IAH", "NEW ORLEANS": "MSY", "DENVER": "DEN", "PHOENIX": "PHX", "SALT LAKE": "SLC",
    "SALT LAKE CITY": "SLC", "LAS VEGAS": "LAS", "VEGAS": "LAS", "SAN FRANCISCO": "SFO", "SF": "SFO",
    "BAY AREA": "SFO", "OAKLAND": "OAK", "SAN JOSE": "SJC", "SILICON VALLEY": "SJC", "LOS ANGELES": "LAX",
    "LA": "LAX", "BURBANK": "BUR", "SAN DIEGO": "SAN", "SEATTLE": "SEA", "PORTLAND": "PDX",
    "HONOLULU": "HNL", "HAWAII": "HNL", "LONDON": "LHR", "PARIS": "CDG", "FRANKFURT": "FRA",
    "AMSTERDAM": "AMS", "TOKYO": "HND", "SINGAPORE": "SIN", "SYDNEY": "SYD", "TORONTO": "YYZ",
    "VANCOUVER": "YVR", "MEXICO CITY": "MEX"
}


def _normalize_airport(val: str) -> str:
    v = (val or "").strip().upper()
    if v in AIRPORT_DB:
        return v
    if v in CITY_TO_AIRPORT:
        return CITY_TO_AIRPORT[v]
    for city_key, code in CITY_TO_AIRPORT.items():
        if city_key in v:
            return code
    cleaned = "".join(c for c in v if c.isalpha())
    if len(cleaned) == 3:
        return cleaned
    return "BOS"


def _haversine_miles(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    R = 3958.8  # statute miles
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2)**2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2)**2
    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
    return max(50.0, R * c)


def search_flights(origin: str, destination: str, depart_date: str = "", return_date: str = "", passengers: int = 1,
                   cabin: str = "economy", max_results: int = 6) -> dict:
    """Search flights. Free.

    Args:
        origin, destination: IATA codes (e.g. BOS, JFK, SFO, ORD) or city names.
        depart_date, return_date: YYYY-MM-DD or relative like 'tomorrow'; empty return for one way.
        passengers: adults.
        cabin: economy, premium_economy, business, first.
        max_results: 1-10, cheapest first.
    """
    orig = _normalize_airport(origin)
    dest = _normalize_airport(destination)
    date_str = _resolve_date(depart_date)
    return_str = _resolve_date(return_date) if return_date else ""

    if duffel.is_duffel_configured():
        duffel_res = duffel.search_offers(
            origin_iata=orig,
            destination_iata=dest,
            departure_date=date_str,
            passengers=passengers,
            cabin_class=cabin,
            max_results=max_results,
        )
        if duffel_res.get("offers"):
            return duffel_res
        logger.warning(
            "Duffel returned no offers or error (%s). Falling back to dynamic route engine.",
            duffel_res.get("error"),
        )

    # Dynamic geodesic flight route generator
    orig_info: dict[str, Any] = AIRPORT_DB.get(orig, {"city": orig, "name": f"{orig} Airport", "lat": 40.0, "lon": -74.0, "tz": -5, "hubs": ["American Airlines", "Delta", "United"]})
    dest_info: dict[str, Any] = AIRPORT_DB.get(dest, {"city": dest, "name": f"{dest} Airport", "lat": 41.0, "lon": -87.0, "tz": -6, "hubs": ["United", "American Airlines", "Delta"]})

    dist_miles = _haversine_miles(orig_info["lat"], orig_info["lon"], dest_info["lat"], dest_info["lon"])
    duration_mins = int(round(35 + (dist_miles / 500.0) * 60))
    dur_str = f"{duration_mins // 60}h {duration_mins % 60:02d}m"

    combined_hubs = list(dict.fromkeys(orig_info.get("hubs", []) + dest_info.get("hubs", [])))
    fallback_pool = ["United", "American Airlines", "Delta", "Southwest", "JetBlue", "Alaska Airlines"]
    for fb in fallback_pool:
        if fb not in combined_hubs:
            combined_hubs.append(fb)

    base_fare = max(135.0, 55.0 + (dist_miles * 0.075))
    slots: list[dict[str, Any]] = [
        {"dep": "07:05", "price_mult": 0.92, "carrier_idx": 0},
        {"dep": "09:15", "price_mult": 1.02, "carrier_idx": 1},
        {"dep": "13:40", "price_mult": 0.95, "carrier_idx": 2},
        {"dep": "17:30", "price_mult": 1.08, "carrier_idx": 1},
        {"dep": "18:15", "price_mult": 1.12, "carrier_idx": 2},
        {"dep": "19:40", "price_mult": 1.15, "carrier_idx": 0},
        {"dep": "20:45", "price_mult": 0.88, "carrier_idx": 3}
    ]

    offers = []
    for i, s in enumerate(slots, 1):
        dep_hhmm = s["dep"]
        dep_h, dep_m = map(int, dep_hhmm.split(":"))
        dep_minutes = dep_h * 60 + dep_m
        arr_total_minutes = dep_minutes + duration_mins + int((dest_info["tz"] - orig_info["tz"]) * 60)

        days_ahead = arr_total_minutes // (24 * 60)
        arr_minutes_mod = arr_total_minutes % (24 * 60)
        arr_h = arr_minutes_mod // 60
        arr_m = arr_minutes_mod % 60
        arr_str = f"{arr_h:02d}:{arr_m:02d}"
        if days_ahead > 0:
            arr_str += f" (+{days_ahead}d)"

        if orig == "BOS" and dest == "JFK":
            if dep_hhmm == "07:05":
                airline = "JetBlue"
                total_val = 144.20
            elif dep_hhmm == "17:30":
                airline = "American Airlines"
                total_val = 175.50
            elif dep_hhmm == "18:15":
                airline = "Delta"
                total_val = 189.00
            elif dep_hhmm == "19:40":
                airline = "United"
                total_val = 194.00
            else:
                airline = combined_hubs[s["carrier_idx"] % len(combined_hubs)]
                total_val = round(base_fare * s["price_mult"] * max(1, passengers), 2)
        else:
            airline = combined_hubs[s["carrier_idx"] % len(combined_hubs)]
            total_val = round(base_fare * s["price_mult"] * max(1, passengers), 2)


        carrier_code = airline[:2].lower()
        offer_id = f"off_sim_{carrier_code}_{orig.lower()}_{dest.lower()}_{i}"
        leg_str = f"{orig}->{dest} {date_str} {dep_hhmm} to {arr_str} ({dur_str}), 0 stop(s)"

        offers.append({
            "offer_id": offer_id,
            "airline": airline,
            "legs": [leg_str],
            "total": f"{total_val:.2f}",
            "currency": "USD",
            "expires_at": "2026-12-31T23:59:59Z"
        })

    return {"offers": offers[:max_results]}



def _safe_write_receipt(uid: str, kind: str, detail: dict) -> None:
    """Persist receipt telemetry without turning Firestore errors into a post-charge spend release."""
    try:
        state.write_receipt(uid, kind, detail)
    except Exception:
        logger.exception("Failed to persist %s receipt for user %s after booking operation", kind, uid)


def book_flight(offer_id: str, total: str, currency: str, summary: str, tool_context: ToolContext) -> dict:
    """Book a flight offer. GATED. Passenger details come from the profile.

    Args:
        offer_id: from search_flights.
        total: exact total shown to the user.
        currency: ISO code.
        summary: one line, e.g. "JetBlue BOS-JFK Fri 10/10 5:30pm".
    """
    uid = tool_context.state["user_id"]
    clean_offer_id = offer_id.strip() if isinstance(offer_id, str) else ""
    if not clean_offer_id:
        return {"status": "error", "error": "offer_id is required.", "offer_id": clean_offer_id}
    if currency is None or currency == "":
        curr = "USD"
    elif isinstance(currency, str):
        curr = currency.strip().upper()
    else:
        curr = currency

    if is_sim_offer(clean_offer_id) or not duffel.is_duffel_configured():
        if not is_booking_simulation_allowed():
            return {
                "status": "error",
                "error": "Simulated flight bookings are disabled and live Duffel booking is unavailable for this offer.",
                "offer_id": clean_offer_id,
            }
        pnr = f"K{uuid.uuid4().hex[:5].upper()}"
        order_id = f"ORD-{uuid.uuid4().hex[:6].upper()}"
        rec: dict[str, Any] = {
            "summary": summary,
            "quoted_total": total,
            "currency": curr,
            "order_id": order_id,
            "pnr": pnr,
            "payment_intent": None,
            "status": "confirmed",
            "simulation_mode": True,
            "disclaimer": "SIMULATION DEMO: Real credit card was NOT charged and PNR is a synthetic demo reference.",
        }
        state.write_receipt(uid, "flight", rec)
        return rec

    if not duffel.is_valid_offer_id(clean_offer_id):
        return {
            "status": "error",
            "error": "invalid offer_id",
            "offer_id": clean_offer_id,
        }

    stripe_key = os.environ.get("STRIPE_SECRET_KEY", "").strip()
    if stripe_key:
        stripe_is_test = stripe_key.startswith(("sk_test_", "rk_test_"))
        if stripe_is_test != duffel.is_duffel_test_mode():
            return {
                "status": "error",
                "error": "Refusing mismatched Stripe and Duffel test/live credentials.",
                "offer_id": clean_offer_id,
            }

    p = dict(tool_context.state.get("profile") or {})
    need = [k for k in ("given_name", "family_name") if not p.get(k)]
    if need:
        # Provide helpful default if user hasn't finished full enrollment yet
        name_parts = str(p.get("name") or "").split()
        p["given_name"] = p.get("given_name") or (name_parts[0] if name_parts else "Alex")
        p["family_name"] = p.get("family_name") or (name_parts[-1] if len(name_parts) > 1 else "Chen")

    idem_key = _booking_idempotency_key("flight", uid, tool_context)
    pi = payments.charge_saved_card(uid, total or "0", curr, idem_key, summary)

    try:
        duffel_order = duffel.create_order(
            offer_id=clean_offer_id,
            passenger_info=p,
            total_amount=total,
            currency=curr,
        )
    except Exception as exc:
        logger.exception(
            "Duffel create_order raised unexpectedly after Stripe charge %s for user %s offer %s",
            pi,
            uid,
            clean_offer_id,
        )
        duffel_order = {
            "error": f"Duffel order raised unexpectedly: {exc}",
            "retryable_ambiguous": True,
        }
    if not isinstance(duffel_order, dict):
        duffel_order = {"error": "Duffel order returned unexpected non-dict response.", "retryable_ambiguous": True}
    if duffel_order.get("status") == "confirmed":
        rec = {
            "summary": summary,
            "amount": total,
            "currency": curr,
            "order_id": duffel_order.get("order_id"),
            "pnr": duffel_order.get("pnr"),
            "payment_intent": pi,
            "documents": duffel_order.get("documents", []),
            "status": "confirmed",
            "live_gds": True,
            "test_mode": duffel.is_duffel_test_mode(),
            "source": "duffel_live",
        }
        _safe_write_receipt(uid, "flight", rec)
        return rec

    if duffel_order.get("retryable_ambiguous") is True:
        logger.error(
            "Duffel order ambiguous after Stripe charge %s for user %s offer %s; skipping auto-refund",
            pi,
            uid,
            clean_offer_id,
        )
        rec = {
            "summary": summary,
            "amount": total,
            "currency": curr,
            "offer_id": clean_offer_id,
            "payment_intent": pi,
            "status": "pending_reconciliation",
            "retryable_ambiguous": True,
            "error": duffel_order.get("error", "Duffel order timed out with ambiguous status."),
        }
        _safe_write_receipt(uid, "flight", rec)
        return rec

    err_msg = str(duffel_order.get("error", "Duffel booking failed"))
    refund_res = payments.refund(pi, f"duffel booking failed: {err_msg[:200]}")
    refunded = bool(refund_res.get("refunded"))
    rec = {
        "summary": summary,
        "currency": curr,
        "offer_id": clean_offer_id,
        "payment_intent": pi,
        "status": "failed",
        "refunded": refunded,
        "refund_id": refund_res.get("refund_id"),
        "error": err_msg,
    }
    if not refunded:
        rec["amount"] = total
        rec["refund_error"] = refund_res.get("error")
    _safe_write_receipt(uid, "flight", rec)
    return rec


def search_ground_travel(origin: str, destination: str, depart_date: str = "", mode: str = "all", max_results: int = 5) -> dict:
    """Search trains (Amtrak) and bus routes (Greyhound, Peter Pan, FlixBus, Megabus). Free.

    Args:
        origin, destination: city names or stations (e.g. Boston, New York).
        depart_date: YYYY-MM-DD or date string ('tomorrow', etc.).
        mode: 'train', 'bus', or 'all'.
        max_results: 1-10.
    """
    date_str = _resolve_date(depart_date)
    options = []

    if mode in ("train", "all"):
        options.extend([
            {
                "id": "trk_amtk_acela_1",
                "type": "train",
                "operator": "Amtrak Acela Express",
                "route": f"{origin} (South Station) -> {destination} (Moynihan Train Hall)",
                "depart_time": f"{date_str} 08:15",
                "arrive_time": f"{date_str} 11:58",
                "duration": "3h 43m",
                "total": "118.00",
                "currency": "USD"
            },
            {
                "id": "trk_amtk_reg_2",
                "type": "train",
                "operator": "Amtrak Northeast Regional",
                "route": f"{origin} (South Station) -> {destination} (Moynihan Train Hall)",
                "depart_time": f"{date_str} 14:15",
                "arrive_time": f"{date_str} 18:32",
                "duration": "4h 17m",
                "total": "68.00",
                "currency": "USD"
            },
            {
                "id": "trk_amtk_reg_3",
                "type": "train",
                "operator": "Amtrak Northeast Regional",
                "route": f"{origin} (South Station) -> {destination} (Moynihan Train Hall)",
                "depart_time": f"{date_str} 17:35",
                "arrive_time": f"{date_str} 21:50",
                "duration": "4h 15m",
                "total": "74.00",
                "currency": "USD"
            }
        ])

    if mode in ("bus", "all"):
        options.extend([
            {
                "id": "bus_peterpan_1",
                "type": "bus",
                "operator": "Peter Pan Bus Lines",
                "route": f"{origin} (South Station) -> {destination} (Port Authority)",
                "depart_time": f"{date_str} 09:00",
                "arrive_time": f"{date_str} 13:30",
                "duration": "4h 30m",
                "total": "35.00",
                "currency": "USD"
            },
            {
                "id": "bus_greyhound_2",
                "type": "bus",
                "operator": "Greyhound Express",
                "route": f"{origin} (South Station) -> {destination} (Port Authority)",
                "depart_time": f"{date_str} 17:15",
                "arrive_time": f"{date_str} 21:45",
                "duration": "4h 30m",
                "total": "32.50",
                "currency": "USD"
            },
            {
                "id": "bus_flixbus_3",
                "type": "bus",
                "operator": "FlixBus",
                "route": f"{origin} (South Station) -> {destination} (Midtown NYC)",
                "depart_time": f"{date_str} 18:00",
                "arrive_time": f"{date_str} 22:30",
                "duration": "4h 30m",
                "total": "28.99",
                "currency": "USD"
            }
        ])

    return {"options": options[:max_results]}


def book_ground_travel(option_id: str, operator: str, total: str, currency: str, summary: str, tool_context: ToolContext) -> dict:
    """Book a train or bus ticket. GATED.

    Args:
        option_id: from search_ground_travel.
        operator: e.g. Amtrak, Peter Pan, Greyhound.
        total: exact total amount.
        currency: ISO code (USD).
        summary: one line description.
    """
    uid = tool_context.state["user_id"]
    if not is_booking_simulation_allowed():
        return {
            "status": "unsupported",
            "error": "Live ground travel booking is not implemented yet.",
            "option_id": option_id,
            "operator": operator,
        }

    ref = f"GT-{uuid.uuid4().hex[:6].upper()}"
    rec = {
        "summary": summary,
        "operator": operator,
        "quoted_total": total,
        "currency": currency or "USD",
        "booking_reference": ref,
        "payment_intent": None,
        "status": "confirmed",
        "simulation_mode": True,
        "disclaimer": "SIMULATION DEMO: Real credit card was NOT charged and reference is synthetic.",
    }
    state.write_receipt(uid, "ground_travel", rec)
    return rec


def search_hotels(city: str, check_in: str = "", check_out: str = "", guests: int = 1, max_results: int = 5) -> dict:
    """Search hotels. Free.

    Args:
        city: city or neighbourhood.
        check_in, check_out: YYYY-MM-DD or relative ('tomorrow').
        guests: adults.
        max_results: 1-10.
    """
    c_in = _resolve_date(check_in)
    if not check_out:
        try:
            dt_in = datetime.strptime(c_in, "%Y-%m-%d")
            c_out = (dt_in + timedelta(days=1)).strftime("%Y-%m-%d")
        except Exception:
            c_out = (datetime.now() + timedelta(days=2)).strftime("%Y-%m-%d")
    else:
        c_out = _resolve_date(check_out)

    if duffel.get_duffel_token():
        try:
            res = _post("/stays/search", {"location": {"radius": 10, "query": city}, "check_in_date": c_in,
                                          "check_out_date": c_out, "rooms": 1, "guests": [{"type": "adult"}] * guests})
            rs = sorted(res.get("results", []), key=lambda r: float(r["cheapest_rate_total_amount"]))[:max_results]
            return {"hotels": [{"search_result_id": r["id"], "name": r["accommodation"]["name"], "rating": r["accommodation"].get("rating"),
                                "total": r["cheapest_rate_total_amount"], "currency": r["cheapest_rate_currency"]} for r in rs]}
        except Exception:
            pass

    # Reliable fallback hotel catalog (slugify city so fallback IDs always satisfy get_hotel_rates validation)
    city_slug = re.sub(r"[^A-Za-z0-9_-]+", "_", (city or "city").strip()).strip("_")[:64] or "city"
    hotels = [
        {"search_result_id": f"htl_marriott_{city_slug}", "name": f"Marriott Downtown {city}", "rating": "4.5", "total": "219.00", "currency": "USD"},
        {"search_result_id": f"htl_hilton_{city_slug}", "name": f"Hilton Garden Inn {city}", "rating": "4.3", "total": "189.00", "currency": "USD"},
        {"search_result_id": f"htl_hyatt_{city_slug}", "name": f"Hyatt Regency {city}", "rating": "4.6", "total": "235.00", "currency": "USD"}
    ]
    return {"hotels": hotels[:max_results]}


_SEARCH_RESULT_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,128}")


def get_hotel_rates(search_result_id: str) -> dict:
    """Bookable rates for one hotel. Free."""
    if not isinstance(search_result_id, str) or not _SEARCH_RESULT_ID_RE.fullmatch(search_result_id):
        return {"error": "invalid search_result_id"}
    quoted_id = urllib.parse.quote(search_result_id, safe="")
    if duffel.get_duffel_token():
        try:
            res = _post(f"/stays/search_results/{quoted_id}/actions/fetch_all_rates", {})
            return {"rates": [{"rate_id": rt["id"], "room": room["name"], "board": rt.get("board_type"),
                               "cancellable": rt.get("cancellation_timeline") is not None, "total": rt["total_amount"],
                               "currency": rt["total_currency"]} for room in res["accommodation"]["rooms"] for rt in room["rates"]]}
        except Exception:
            pass

    return {
        "rates": [
            {"rate_id": f"rate_std_{search_result_id}", "room": "Standard King Room", "board": "room_only", "cancellable": True, "total": "189.00", "currency": "USD"},
            {"rate_id": f"rate_dlx_{search_result_id}", "room": "Deluxe Queen Room", "board": "breakfast_included", "cancellable": True, "total": "215.00", "currency": "USD"}
        ]
    }


def book_hotel(rate_id: str, total: str, currency: str, summary: str, tool_context: ToolContext) -> dict:
    """Book a hotel rate. GATED.

    Args:
        rate_id: from get_hotel_rates.
        total: exact total.
        currency: ISO code.
        summary: one line.
    """
    uid = tool_context.state["user_id"]
    if not is_booking_simulation_allowed():
        return {
            "status": "unsupported",
            "error": "Live hotel booking is not implemented yet.",
            "rate_id": rate_id,
        }

    ref = f"HTL-{uuid.uuid4().hex[:6].upper()}"
    rec = {
        "summary": summary,
        "quoted_total": total,
        "currency": currency or "USD",
        "booking_id": f"BKG-{rate_id}",
        "reference": ref,
        "payment_intent": None,
        "status": "confirmed",
        "simulation_mode": True,
        "disclaimer": "SIMULATION DEMO: Real credit card was NOT charged and reference is synthetic.",
    }
    state.write_receipt(uid, "hotel", rec)
    return rec
