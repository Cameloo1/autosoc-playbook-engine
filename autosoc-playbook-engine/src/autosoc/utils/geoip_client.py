"""
Mocked GeoIP lookup client for IP address geolocation.

This module provides a simple, mocked GeoIP helper using static in-memory data.
It is suitable for demos and unit tests, not production use. All lookups are
deterministic and do not require network access.

The module provides geographic information (country, city, coordinates) for
IP addresses based on a static mapping. Unknown IPs return a safe default
structure with "Unknown" placeholders.
"""

from __future__ import annotations

from functools import lru_cache
from typing import TypedDict


class GeoInfo(TypedDict, total=False):
    """Geographic information for an IP address."""

    country: str
    city: str
    lat: float
    lon: float


# Static in-memory GeoIP database
# This is a small sample mapping for demo purposes
_GEO_DB: dict[str, GeoInfo] = {
    "203.0.113.10": {"country": "US", "city": "New York", "lat": 40.7128, "lon": -74.0060},
    "203.0.113.20": {"country": "US", "city": "Los Angeles", "lat": 34.0522, "lon": -118.2437},
    "203.0.113.30": {"country": "GB", "city": "London", "lat": 51.5074, "lon": -0.1278},
    "203.0.113.40": {"country": "DE", "city": "Berlin", "lat": 52.5200, "lon": 13.4050},
    "203.0.113.50": {"country": "FR", "city": "Paris", "lat": 48.8566, "lon": 2.3522},
    "203.0.113.60": {"country": "JP", "city": "Tokyo", "lat": 35.6762, "lon": 139.6503},
    "203.0.113.70": {"country": "AU", "city": "Sydney", "lat": -33.8688, "lon": 151.2093},
    "203.0.113.80": {"country": "CA", "city": "Toronto", "lat": 43.6532, "lon": -79.3832},
    "203.0.113.90": {"country": "BR", "city": "São Paulo", "lat": -23.5505, "lon": -46.6333},
    "198.51.100.10": {"country": "US", "city": "Chicago", "lat": 41.8781, "lon": -87.6298},
    "198.51.100.20": {"country": "US", "city": "Miami", "lat": 25.7617, "lon": -80.1918},
    "198.51.100.30": {"country": "NL", "city": "Amsterdam", "lat": 52.3676, "lon": 4.9041},
    "198.51.100.40": {"country": "SG", "city": "Singapore", "lat": 1.3521, "lon": 103.8198},
    "192.0.2.10": {"country": "US", "city": "San Francisco", "lat": 37.7749, "lon": -122.4194},
    "192.0.2.20": {"country": "US", "city": "Seattle", "lat": 47.6062, "lon": -122.3321},
    "192.0.2.30": {"country": "IE", "city": "Dublin", "lat": 53.3498, "lon": -6.2603},
    "192.0.2.40": {"country": "CH", "city": "Zurich", "lat": 47.3769, "lon": 8.5417},
    "185.220.100.123": {"country": "RU", "city": "Moscow", "lat": 55.7558, "lon": 37.6173},
    "45.146.164.200": {"country": "CN", "city": "Beijing", "lat": 39.9042, "lon": 116.4074},
    "103.152.112.162": {"country": "IN", "city": "Mumbai", "lat": 19.0760, "lon": 72.8777},
    "203.0.113.45": {"country": "CA", "city": "Toronto", "lat": 43.6532, "lon": -79.3832},
    "185.220.100.50": {"country": "RU", "city": "Saint Petersburg", "lat": 59.9343, "lon": 30.3351},
    "198.51.100.200": {"country": "US", "city": "Chicago", "lat": 41.8781, "lon": -87.6298},
    "192.0.2.150": {"country": "US", "city": "New York", "lat": 40.7128, "lon": -74.0060},
    "203.0.113.99": {"country": "US", "city": "Los Angeles", "lat": 34.0522, "lon": -118.2437},
    "198.51.100.99": {"country": "US", "city": "Seattle", "lat": 47.6062, "lon": -122.3321},
    "203.0.113.75": {"country": "US", "city": "San Francisco", "lat": 37.7749, "lon": -122.4194},
    "192.0.2.100": {"country": "US", "city": "Miami", "lat": 25.7617, "lon": -80.1918},
    "192.168.1.50": {"country": "US", "city": "New York", "lat": 40.7128, "lon": -74.0060},
    "192.168.1.100": {"country": "US", "city": "San Francisco", "lat": 37.7749, "lon": -122.4194},
    "10.0.0.100": {"country": "GB", "city": "London", "lat": 51.5074, "lon": -0.1278},
    "1.2.3.4": {"country": "US", "city": "New York", "lat": 40.7128, "lon": -74.0060},
}


@lru_cache(maxsize=1000)
def get_geo(ip: str) -> GeoInfo:
    """
    Return geographic information for the given IP address.

    This function looks up the IP in a static in-memory mapping and returns
    country, city, and coordinates. If the IP is not known, it returns a
    default structure with "Unknown" placeholders and zero coordinates.

    Args:
        ip: The IP address to look up (e.g., "203.0.113.10").

    Returns:
        A GeoInfo dictionary containing:
        - country: Country code or "Unknown"
        - city: City name or "Unknown"
        - lat: Latitude (float) or 0.0
        - lon: Longitude (float) or 0.0

    Examples:
        >>> get_geo("203.0.113.10")
        {'country': 'US', 'city': 'New York', 'lat': 40.7128, 'lon': -74.0060}
        >>> get_geo("1.2.3.4")
        {'country': 'Unknown', 'city': 'Unknown', 'lat': 0.0, 'lon': 0.0}
    """
    if not ip or not isinstance(ip, str):
        return {"country": "Unknown", "city": "Unknown", "lat": 0.0, "lon": 0.0}

    ip = ip.strip()
    geo_info = _GEO_DB.get(ip)

    if geo_info:
        return geo_info

    # Return default for unknown IPs
    return {"country": "Unknown", "city": "Unknown", "lat": 0.0, "lon": 0.0}

