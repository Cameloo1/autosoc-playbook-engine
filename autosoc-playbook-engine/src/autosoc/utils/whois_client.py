"""
WHOIS client for domain registration information.

This module provides utilities to retrieve WHOIS-like data for domains using
mocked data from WHOIS_DATA_FILE. All data is backed by JSON files in
./examples/ti/ as specified in Settings.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any, Dict

import json

from autosoc.config import get_settings

settings = get_settings()


@lru_cache()
def _load_json(path: Path) -> Dict[str, Any]:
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
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return {}


def get_whois(domain: str) -> Dict[str, Any]:
    """
    Return WHOIS-like data for a domain from a mocked dataset.

    This function loads WHOIS data from settings.WHOIS_DATA_FILE.

    Expected JSON structure:
    {
      "example.com": {
        "registrar": "Example Registrar",
        "creation_date": "2010-01-01",
        "updated_date": "2023-01-01",
        "country": "US",
        "org": "Example Org",
        "is_privacy_protected": false
      }
    }

    Args:
        domain: The domain name to check (e.g., "example.com").

    Returns:
        A dictionary with WHOIS information:
        - registrar: str - Registrar name
        - creation_date: str | None - Domain creation date
        - updated_date: str | None - Last update date
        - country: str | None - Country code
        - org: str | None - Organization name
        - is_privacy_protected: bool - Whether privacy protection is enabled

    Note:
        If the domain is not present, returns a reasonable default structure
        with "Unknown" values and None for dates.
    """
    if not domain or not isinstance(domain, str):
        return {
            "registrar": "Unknown",
            "creation_date": None,
            "updated_date": None,
            "country": None,
            "org": None,
            "is_privacy_protected": False,
        }

    data = _load_json(settings.WHOIS_DATA_FILE)
    normalized_domain = domain.lower().strip()

    if normalized_domain in data:
        entry = data[normalized_domain]
        if isinstance(entry, dict):
            return {
                "registrar": str(entry.get("registrar", "Unknown")),
                "creation_date": entry.get("creation_date"),
                "updated_date": entry.get("updated_date"),
                "country": entry.get("country"),
                "org": entry.get("org"),
                "is_privacy_protected": bool(entry.get("is_privacy_protected", False)),
            }

    # Default: unknown WHOIS data
    return {
        "registrar": "Unknown",
        "creation_date": None,
        "updated_date": None,
        "country": None,
        "org": None,
        "is_privacy_protected": False,
    }

