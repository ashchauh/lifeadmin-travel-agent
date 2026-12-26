"""Location: geocoding (Open-Meteo, free) and nearby businesses / providers (Google Places API, key required)."""
import os
import httpx

PLACES_KEY = os.environ.get("GOOGLE_PLACES_API_KEY", "")


def _places_key() -> str:
    key = (os.environ.get("GOOGLE_PLACES_API_KEY") or PLACES_KEY or "").strip()
    return "" if key == "placeholder-places-key" else key


def geocode(place: str) -> dict:
    """Turn a place name or address into coordinates and timezone. Free to call.

    Args:
        place: e.g. "Framingham, MA" or "Denver".
    """
    try:
        r = httpx.get("https://geocoding-api.open-meteo.com/v1/search", params={"name": place, "count": 1}, timeout=10)
        r.raise_for_status()
    except httpx.HTTPError as exc:
        if isinstance(exc, httpx.HTTPStatusError):
            return {"error": f"Geocoding service returned HTTP {exc.response.status_code}"}
        return {"error": "Location service temporarily unavailable."}
    res = r.json().get("results") or []
    if not res:
        return {"error": f"Could not geocode '{place}'"}
    x = res[0]
    return {"name": x["name"], "admin": x.get("admin1"), "country": x.get("country"),
            "latitude": x["latitude"], "longitude": x["longitude"], "timezone": x.get("timezone")}


def search_nearby(query: str, latitude: float, longitude: float, radius_m: int = 8000, max_results: int = 5) -> dict:
    """Find businesses or providers near a point: dentists, cleaners, restaurants, vets, cobblers. Free to call.

    Args:
        query: what to look for, e.g. "dentist accepting Delta Dental", "house cleaning service".
        latitude, longitude: centre of the search.
        radius_m: search radius in metres.
        max_results: 1-10.
    """
    key = _places_key()
    if not key:
        return {"error": "Google Places API key not configured; ask the user for a specific business name instead."}
    try:
        r = httpx.post("https://places.googleapis.com/v1/places:searchText",
                       headers={"X-Goog-Api-Key": key,
                                "X-Goog-FieldMask": "places.id,places.displayName,places.formattedAddress,places.rating,"
                                                    "places.userRatingCount,places.nationalPhoneNumber,places.websiteUri,"
                                                    "places.currentOpeningHours.openNow,places.location"},
                       json={"textQuery": query, "maxResultCount": min(max_results, 10),
                             "locationBias": {"circle": {"center": {"latitude": latitude, "longitude": longitude}, "radius": radius_m}}},
                       timeout=15)
        r.raise_for_status()
    except httpx.HTTPError as exc:
        if isinstance(exc, httpx.HTTPStatusError):
            return {"error": f"Places service returned HTTP {exc.response.status_code}"}
        return {"error": "Location service temporarily unavailable."}
    out = []
    for p in r.json().get("places", []):
        out.append({"place_id": p["id"], "name": p["displayName"]["text"], "address": p.get("formattedAddress"),
                    "rating": p.get("rating"), "reviews": p.get("userRatingCount"), "phone": p.get("nationalPhoneNumber"),
                    "website": p.get("websiteUri"), "open_now": (p.get("currentOpeningHours") or {}).get("openNow"),
                    "lat": p["location"]["latitude"], "lon": p["location"]["longitude"]})
    return {"places": out}


def travel_time(origin: str, destination: str, mode: str = "driving") -> dict:
    """Estimated travel time between two addresses via Google Routes. Free to call.

    Args:
        origin: address or "lat,lon".
        destination: address or "lat,lon".
        mode: driving, walking, transit, bicycling.
    """
    key = _places_key()
    if not key:
        return {"error": "Google Maps key not configured."}
    mode_map = {"driving": "DRIVE", "walking": "WALK", "transit": "TRANSIT", "bicycling": "BICYCLE"}
    try:
        r = httpx.post("https://routes.googleapis.com/directions/v2:computeRoutes",
                       headers={"X-Goog-Api-Key": key, "X-Goog-FieldMask": "routes.duration,routes.distanceMeters"},
                       json={"origin": {"address": origin}, "destination": {"address": destination},
                             "travelMode": mode_map.get(mode, "DRIVE")}, timeout=15)
        r.raise_for_status()
    except httpx.HTTPError as exc:
        if isinstance(exc, httpx.HTTPStatusError):
            return {"error": f"Routes service returned HTTP {exc.response.status_code}"}
        return {"error": "Location service temporarily unavailable."}
    routes = r.json().get("routes") or []
    if not routes:
        return {"error": "No route found"}
    secs = int(routes[0]["duration"].rstrip("s"))
    return {"minutes": round(secs / 60), "km": round(routes[0]["distanceMeters"] / 1000, 1)}
