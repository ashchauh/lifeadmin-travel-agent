"""Open-Meteo: free, no key. Used for context (pack an umbrella, flight delay risk, outdoor bookings)."""
import httpx

CODES = {0: "clear", 1: "mostly clear", 2: "partly cloudy", 3: "overcast", 45: "fog", 48: "fog", 51: "drizzle",
         53: "drizzle", 55: "drizzle", 61: "light rain", 63: "rain", 65: "heavy rain", 71: "light snow", 73: "snow",
         75: "heavy snow", 80: "showers", 81: "showers", 82: "heavy showers", 95: "thunderstorm", 96: "thunderstorm", 99: "thunderstorm"}


def current_and_next_days(lat: float, lon: float, days: int = 3) -> dict:
    r = httpx.get("https://api.open-meteo.com/v1/forecast", params={
        "latitude": lat, "longitude": lon, "current": "temperature_2m,weather_code,wind_speed_10m",
        "daily": "weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max",
        "temperature_unit": "fahrenheit", "wind_speed_unit": "mph", "forecast_days": days, "timezone": "auto"}, timeout=10)
    r.raise_for_status()
    j = r.json()
    cur = j["current"]
    daily = [{"date": d, "sky": CODES.get(c, "unknown"), "high": hi, "low": lo, "rain_pct": pp}
             for d, c, hi, lo, pp in zip(j["daily"]["time"], j["daily"]["weather_code"], j["daily"]["temperature_2m_max"],
                                         j["daily"]["temperature_2m_min"], j["daily"]["precipitation_probability_max"], strict=False)]
    summary = f"now {round(cur['temperature_2m'])}F {CODES.get(cur['weather_code'], '')}; " + \
              "; ".join(f"{d['date'][5:]}: {d['sky']} {round(d['low'])}-{round(d['high'])}F rain {d['rain_pct']}%" for d in daily)
    return {"current": cur, "daily": daily, "summary": summary}


def get_weather(latitude: float, longitude: float, days: int = 3) -> dict:
    """Weather now and for the next few days at a location. Free to call.

    Args:
        latitude: decimal degrees.
        longitude: decimal degrees.
        days: 1-7 forecast days.
    """
    return current_and_next_days(latitude, longitude, min(max(days, 1), 7))
