"""
DomainTools client for domain risk profile enrichment.

This module provides utilities to retrieve DomainTools-like risk profiles for
domains using mocked data from DOMAINTOOLS_DATA_FILE. All data is backed by
JSON files in ./examples/ti/ as specified in Settings.

This is intentionally a mock implementation - no real external API calls are made.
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


def get_domaintools_profile(domain: str) -> Dict[str, Any]:
    """
    Return a DomainTools-like risk profile for the given domain from mocked data.

    This function loads DomainTools-style risk profile data from
    settings.DOMAINTOOLS_DATA_FILE.

    Expected JSON structure:
    {
      "example.com": {
        "risk_score": 85,
        "proximity_score": 70,
        "is_parking": false,
        "is_malware_hosting": false,
        "is_phishing_hosting": true
      }
    }

    Args:
        domain: The domain name to check (e.g., "example.com").

    Returns:
        A dictionary with DomainTools-like risk profile:
        - risk_score: int - Risk score (0-100)
        - proximity_score: int - Proximity score (0-100)
        - is_parking: bool - Whether domain is parked
        - is_malware_hosting: bool - Whether domain hosts malware
        - is_phishing_hosting: bool - Whether domain hosts phishing content

    Note:
        If the domain has no entry, returns a safe default with low risk scores
        and all flags set to False.
    """
    if not domain or not isinstance(domain, str):
        return {
            "risk_score": 0,
            "proximity_score": 0,
            "is_parking": False,
            "is_malware_hosting": False,
            "is_phishing_hosting": False,
        }

    data = _load_json(settings.DOMAINTOOLS_DATA_FILE)
    normalized_domain = domain.lower().strip()

    if normalized_domain in data:
        entry = data[normalized_domain]
        if isinstance(entry, dict):
            return {
                "risk_score": int(entry.get("risk_score", 0)),
                "proximity_score": int(entry.get("proximity_score", 0)),
                "is_parking": bool(entry.get("is_parking", False)),
                "is_malware_hosting": bool(entry.get("is_malware_hosting", False)),
                "is_phishing_hosting": bool(entry.get("is_phishing_hosting", False)),
            }

    # Default: safe profile with low risk
    return {
        "risk_score": 0,
        "proximity_score": 0,
        "is_parking": False,
        "is_malware_hosting": False,
        "is_phishing_hosting": False,
    }

