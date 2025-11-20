"""
Mocked threat intelligence client for domain and IP reputation checks.

This module exposes a simple, mocked threat intelligence interface used by playbooks
for enrichment. All data is deterministic and loaded from local JSON files or
in-memory structures. This is intentional to make the project demo-friendly and
testable without requiring external API access.

The module provides:
- Domain reputation checks (benign/suspicious/malicious)
- IP reputation checks with ASN type classification
- Domain age lookups

All functions are safe to call even if JSON files are missing, and will return
sensible defaults (e.g., "benign" reputation) for unknown indicators.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal, TypedDict

import json

from autosoc.config import get_settings


class DomainReputation(TypedDict):
    """Reputation information for a domain."""

    reputation: Literal["benign", "suspicious", "malicious"]


class IPReputation(TypedDict):
    """Reputation information for an IP address."""

    reputation: Literal["benign", "suspicious", "malicious"]
    asn_type: Literal["residential", "hosting", "vpn", "unknown"]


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
def _load_known_bad_domains() -> dict[str, str]:
    """
    Load known bad domains from JSON file.

    Returns a dictionary mapping domain names (lowercase) to reputation strings
    ("malicious" or "suspicious").

    Returns:
        Dictionary mapping domain strings to reputation strings.
    """
    settings = get_settings()
    data = _load_json(settings.KNOWN_BAD_DOMAINS_FILE)

    # Normalize to lowercase and ensure string values
    result: dict[str, str] = {}
    for key, value in data.items():
        if isinstance(key, str) and isinstance(value, str):
            result[key.lower()] = value.lower()

    return result


@lru_cache()
def _load_known_bad_ips() -> dict[str, str]:
    """
    Load known bad IPs from JSON file.

    Returns a dictionary mapping IP addresses to reputation strings
    ("malicious" or "suspicious").

    Returns:
        Dictionary mapping IP strings to reputation strings.
    """
    settings = get_settings()
    data = _load_json(settings.KNOWN_BAD_IPS_FILE)

    # Ensure string keys and values
    result: dict[str, str] = {}
    for key, value in data.items():
        if isinstance(key, str) and isinstance(value, str):
            result[key] = value.lower()

    return result


@lru_cache()
def _load_vpn_asns() -> set[str]:
    """
    Load VPN ASN numbers from JSON file.

    Returns a set of ASN strings (e.g., "AS12345") associated with VPN providers.

    Returns:
        Set of ASN strings.
    """
    settings = get_settings()
    data = _load_json(settings.VPN_ASNS_FILE)

    # Handle different JSON structures: list, dict keys, or dict with "asns" key
    asns: set[str] = set()

    if isinstance(data, list):
        asns = {str(item) for item in data if item}
    elif isinstance(data, dict):
        # Could be {"asns": [...]} or {"AS12345": {...}, ...}
        if "asns" in data and isinstance(data["asns"], list):
            asns = {str(item) for item in data["asns"] if item}
        else:
            # Assume keys are ASNs
            asns = {str(key) for key in data.keys() if key}

    return asns


@lru_cache()
def _load_hosting_asns() -> set[str]:
    """
    Load hosting ASN numbers from JSON file.

    Returns a set of ASN strings (e.g., "AS12345") associated with hosting providers.

    Returns:
        Set of ASN strings.
    """
    settings = get_settings()
    data = _load_json(settings.HOSTING_ASNS_FILE)

    # Handle different JSON structures: list, dict keys, or dict with "asns" key
    asns: set[str] = set()

    if isinstance(data, list):
        asns = {str(item) for item in data if item}
    elif isinstance(data, dict):
        # Could be {"asns": [...]} or {"AS12345": {...}, ...}
        if "asns" in data and isinstance(data["asns"], list):
            asns = {str(item) for item in data["asns"] if item}
        else:
            # Assume keys are ASNs
            asns = {str(key) for key in data.keys() if key}

    return asns


@lru_cache()
def _load_domain_age_map() -> dict[str, int]:
    """
    Load domain age mappings from JSON file.

    Returns a dictionary mapping domain names (lowercase) to age in days.

    Returns:
        Dictionary mapping domain strings to integer days.
    """
    settings = get_settings()
    data = _load_json(settings.DOMAIN_AGE_FILE)

    # Normalize to lowercase and ensure integer values
    result: dict[str, int] = {}
    for key, value in data.items():
        if isinstance(key, str):
            try:
                result[key.lower()] = int(value)
            except (ValueError, TypeError):
                continue

    return result


def check_domain(domain: str) -> DomainReputation:
    """
    Check the reputation of a domain.

    This function looks up the domain in the known-bad-domains map and returns
    its reputation. If the domain is not found, it defaults to "benign".

    Args:
        domain: The domain name to check (e.g., "example.com").

    Returns:
        A DomainReputation dictionary with a "reputation" field set to
        "benign", "suspicious", or "malicious".
    """
    if not domain or not isinstance(domain, str):
        return {"reputation": "benign"}

    normalized = domain.lower().strip()
    known_bad = _load_known_bad_domains()

    reputation_str = known_bad.get(normalized, "benign")

    # Normalize reputation to valid literal
    if reputation_str in ("malicious", "suspicious"):
        return {"reputation": reputation_str}
    else:
        return {"reputation": "benign"}


def check_ip(ip: str) -> IPReputation:
    """
    Check the reputation of an IP address and determine its ASN type.

    This function looks up the IP in the known-bad-IPs map for reputation,
    and determines the ASN type based on VPN/hosting ASN lists. For simplicity,
    this implementation uses a basic heuristic: if an IP is associated with
    a VPN or hosting ASN (based on the JSON data structure), it will be
    classified accordingly.

    Note: In a real implementation, you would need to map IPs to ASNs first.
    For this mocked version, we assume the JSON structure may include ASN
    information, or we default to "residential" for unknown IPs.

    Args:
        ip: The IP address to check (e.g., "203.0.113.10").

    Returns:
        An IPReputation dictionary with "reputation" and "asn_type" fields.
    """
    if not ip or not isinstance(ip, str):
        return {"reputation": "benign", "asn_type": "unknown"}

    ip = ip.strip()
    
    # Load raw JSON data to handle both simple string mappings and nested objects
    settings = get_settings()
    ip_data = _load_json(settings.KNOWN_BAD_IPS_FILE)
    
    # Determine reputation - handle both simple string and nested object formats
    reputation_str = "benign"
    if isinstance(ip_data, dict) and ip in ip_data:
        ip_entry = ip_data[ip]
        if isinstance(ip_entry, dict):
            # Nested object format: {"reputation": "malicious", "asn": "AS12345"}
            reputation_str = str(ip_entry.get("reputation", "benign")).lower()
        elif isinstance(ip_entry, str):
            # Simple string format: "malicious"
            reputation_str = ip_entry.lower()
        else:
            # Fallback to simple mapping
            known_bad = _load_known_bad_ips()
            reputation_str = known_bad.get(ip, "benign").lower()
    else:
        # Fallback to simple mapping
        known_bad = _load_known_bad_ips()
        reputation_str = known_bad.get(ip, "benign").lower()
    
    # Normalize reputation
    if reputation_str not in ("malicious", "suspicious"):
        reputation_str = "benign"

    # For ASN type, we need to determine if this IP belongs to VPN/hosting ASNs
    vpn_asns = _load_vpn_asns()
    hosting_asns = _load_hosting_asns()

    # Default ASN type
    asn_type: Literal["residential", "hosting", "vpn", "unknown"] = "residential"

    # Check if the IP data structure indicates ASN type
    if isinstance(ip_data, dict) and ip in ip_data:
        ip_entry = ip_data[ip]
        if isinstance(ip_entry, dict):
            # Check if the entry has ASN information
            if "asn" in ip_entry:
                asn_str = str(ip_entry["asn"])
                if asn_str in vpn_asns:
                    asn_type = "vpn"
                elif asn_str in hosting_asns:
                    asn_type = "hosting"
            elif "asn_type" in ip_entry:
                # Direct ASN type in the data
                asn_type_str = str(ip_entry["asn_type"]).lower()
                if asn_type_str == "vpn":
                    asn_type = "vpn"
                elif asn_type_str == "hosting":
                    asn_type = "hosting"
                elif asn_type_str == "residential":
                    asn_type = "residential"
                elif asn_type_str == "unknown":
                    asn_type = "unknown"

    return {"reputation": reputation_str, "asn_type": asn_type}


def domain_age_days(domain: str) -> int:
    """
    Get the age of a domain in days.

    This function looks up the domain in the domain-age map and returns
    the number of days since registration. If the domain is not found,
    it returns a default value of 365 days.

    Args:
        domain: The domain name to check (e.g., "example.com").

    Returns:
        The age of the domain in days. Returns 365 if the domain is not
        found in the mapping.
    """
    if not domain or not isinstance(domain, str):
        return 365

    normalized = domain.lower().strip()
    age_map = _load_domain_age_map()

    return age_map.get(normalized, 365)

