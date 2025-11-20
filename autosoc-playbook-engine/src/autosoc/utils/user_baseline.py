"""
Mocked user baseline information for behavior analysis.

This module exposes a simple baseline model for users that includes:
- Known countries the user has logged in from
- Known devices the user has used
- Last login location and timestamp

All data is mocked and loaded from a local JSON file for demo purposes.
This baseline information is used by playbooks such as "impossible travel"
and other identity-related playbooks to detect anomalous user behavior.

The module is safe to use even if the baseline JSON file is missing, and
will return sensible defaults (empty history) for unknown users.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import TypedDict

import json

from autosoc.config import get_settings


class LastLoginInfo(TypedDict):
    """Information about a user's last login."""

    ip: str
    country: str
    city: str
    timestamp: str  # ISO 8601 string format


class UserBaseline(TypedDict):
    """Baseline profile for a user."""

    user_id: str
    known_countries: list[str]
    known_devices: list[str]
    last_login: LastLoginInfo


def _load_json(path: Path) -> dict[str, object]:
    """
    Load JSON data from a file path.

    If the file does not exist or is invalid, returns an empty dict.
    This function is safe to call even if the file is missing.

    Args:
        path: Path to the JSON file to load.

    Returns:
        A dictionary containing the JSON data, or an empty dict if the file
        doesn't exist or cannot be parsed.
    """
    if not path.exists():
        return {}

    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return {}


@lru_cache()
def _load_user_baselines() -> dict[str, UserBaseline]:
    """
    Load user baseline data from JSON file.

    The JSON file should be structured as:
    {
        "user_id": {
            "user_id": "user_id",
            "known_countries": ["US", "CA"],
            "known_devices": ["Windows 10", "iPhone 14"],
            "last_login": {
                "ip": "203.0.113.10",
                "country": "US",
                "city": "New York",
                "timestamp": "2025-01-01T12:00:00Z"
            }
        }
    }

    Returns:
        Dictionary mapping user_id strings to UserBaseline objects.
        Returns an empty dict if the file doesn't exist or is invalid.
    """
    settings = get_settings()
    # Use ALERTS_FOLDER parent to locate baselines directory
    # Default to ./examples/baselines/users.json if not configured
    baseline_path = settings.ALERTS_FOLDER.parent / "baselines" / "users.json"

    data = _load_json(baseline_path)

    # Validate and normalize the structure
    result: dict[str, UserBaseline] = {}

    for user_id, user_data in data.items():
        if not isinstance(user_id, str) or not isinstance(user_data, dict):
            continue

        # Extract known_countries
        known_countries: list[str] = []
        if "known_countries" in user_data and isinstance(user_data["known_countries"], list):
            known_countries = [str(c) for c in user_data["known_countries"] if c]

        # Extract known_devices
        known_devices: list[str] = []
        if "known_devices" in user_data and isinstance(user_data["known_devices"], list):
            known_devices = [str(d) for d in user_data["known_devices"] if d]

        # Extract last_login
        last_login_data = user_data.get("last_login", {})
        if not isinstance(last_login_data, dict):
            last_login_data = {}

        last_login: LastLoginInfo = {
            "ip": str(last_login_data.get("ip", "")),
            "country": str(last_login_data.get("country", "Unknown")),
            "city": str(last_login_data.get("city", "Unknown")),
            "timestamp": str(last_login_data.get("timestamp", "")),
        }

        result[user_id] = {
            "user_id": user_id,
            "known_countries": known_countries,
            "known_devices": known_devices,
            "last_login": last_login,
        }

    return result


def get_user_baseline(user_id: str) -> UserBaseline:
    """
    Return the baseline profile for a given user_id.

    This function loads user baseline data from a JSON file and returns the
    profile for the specified user. If the user is not found in the baselines,
    it returns a default baseline indicating no prior history (empty countries,
    empty devices, and unknown last login).

    Args:
        user_id: The user identifier to look up (e.g., "alice@example.com").

    Returns:
        A UserBaseline dictionary containing:
        - user_id: The user identifier
        - known_countries: List of country codes the user has logged in from
        - known_devices: List of device identifiers the user has used
        - last_login: LastLoginInfo with IP, country, city, and timestamp

    Examples:
        >>> baseline = get_user_baseline("alice@example.com")
        >>> baseline["known_countries"]
        ['US', 'CA']
        >>> baseline = get_user_baseline("unknown@example.com")
        >>> baseline["known_countries"]
        []
    """
    if not user_id or not isinstance(user_id, str):
        user_id = ""

    user_id = user_id.strip()
    baselines = _load_user_baselines()

    if user_id in baselines:
        return baselines[user_id]

    # Return default baseline for unknown users
    return {
        "user_id": user_id,
        "known_countries": [],
        "known_devices": [],
        "last_login": {
            "ip": "",
            "country": "Unknown",
            "city": "Unknown",
            "timestamp": "",
        },
    }

