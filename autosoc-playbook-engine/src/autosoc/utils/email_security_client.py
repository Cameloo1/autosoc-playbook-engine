"""
Email security client for SPF/DKIM/DMARC and DNS enrichment.

This module provides utilities to compute or mock email authentication results
(SPF, DKIM, DMARC) and DNS-related information for sender domains and source IPs.
All data is backed by JSON files in ./examples/ti/ as specified in Settings.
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


def get_email_auth_results(domain: str) -> Dict[str, Any]:
    """
    Get email authentication results (SPF/DKIM/DMARC) for a domain.

    This function loads email authentication data from a JSON file. The data
    structure maps domain names to authentication results.

    Expected JSON structure:
    {
      "example.com": {
        "spf_pass": true,
        "dkim_pass": true,
        "dmarc_pass": true,
        "policy": "quarantine"
      }
    }

    Args:
        domain: The domain name to check (e.g., "example.com").

    Returns:
        A dictionary with email authentication results:
        - spf_pass: bool
        - dkim_pass: bool
        - dmarc_pass: bool
        - policy: "none" | "quarantine" | "reject"

    Note:
        If the domain is not found in the JSON map, returns default values
        indicating no authentication passed.
    """
    if not domain or not isinstance(domain, str):
        return {
            "spf_pass": False,
            "dkim_pass": False,
            "dmarc_pass": False,
            "policy": "none",
        }

    # Try to load from a dedicated email auth file if it exists
    # For now, we'll use DNS_RECORDS_FILE as a fallback or create a pattern
    # that can work with email_auth_results.json if it exists
    email_auth_file = settings.DNS_RECORDS_FILE.parent / "email_auth_results.json"
    
    # If email_auth_results.json doesn't exist, we'll check DNS_RECORDS_FILE
    # for email auth data embedded in it
    if not email_auth_file.exists():
        email_auth_file = settings.DNS_RECORDS_FILE

    data = _load_json(email_auth_file)
    normalized_domain = domain.lower().strip()

    # Check if the data has email_auth nested structure or direct domain mapping
    if normalized_domain in data:
        entry = data[normalized_domain]
        if isinstance(entry, dict):
            # Check if it has email auth fields directly
            if "spf_pass" in entry or "email_auth" in entry:
                auth_data = entry.get("email_auth", entry)
                return {
                    "spf_pass": bool(auth_data.get("spf_pass", False)),
                    "dkim_pass": bool(auth_data.get("dkim_pass", False)),
                    "dmarc_pass": bool(auth_data.get("dmarc_pass", False)),
                    "policy": str(auth_data.get("policy", "none")).lower(),
                }

    # Default: no authentication passed
    return {
        "spf_pass": False,
        "dkim_pass": False,
        "dmarc_pass": False,
        "policy": "none",
    }


def get_reverse_dns(ip: str) -> Dict[str, Any]:
    """
    Get reverse DNS (PTR) record information for an IP address.

    This function looks up reverse DNS data from a JSON file. The data structure
    maps IP addresses to PTR record information.

    Expected JSON structure:
    {
      "203.0.113.10": {
        "ptr_record": "mail.example.com",
        "matches_sender_domain": true
      }
    }

    Args:
        ip: The IP address to check (e.g., "203.0.113.10").

    Returns:
        A dictionary with reverse DNS information:
        - ptr_record: str | None - The PTR record value
        - matches_sender_domain: bool - Whether PTR matches sender domain

    Note:
        If the IP is not found, returns default values indicating no PTR record.
    """
    if not ip or not isinstance(ip, str):
        return {"ptr_record": None, "matches_sender_domain": False}

    # Use DNS_RECORDS_FILE or a dedicated reverse_dns.json file
    reverse_dns_file = settings.DNS_RECORDS_FILE.parent / "reverse_dns.json"
    
    if not reverse_dns_file.exists():
        reverse_dns_file = settings.DNS_RECORDS_FILE

    data = _load_json(reverse_dns_file)
    ip = ip.strip()

    if ip in data:
        entry = data[ip]
        if isinstance(entry, dict):
            return {
                "ptr_record": entry.get("ptr_record"),
                "matches_sender_domain": bool(entry.get("matches_sender_domain", False)),
            }

    # Default: no PTR record
    return {"ptr_record": None, "matches_sender_domain": False}


def get_dns_records(domain: str) -> Dict[str, Any]:
    """
    Get DNS records (MX, SPF, DMARC, DKIM selectors) for a domain.

    This function loads DNS record data from settings.DNS_RECORDS_FILE.

    Expected JSON structure:
    {
      "example.com": {
        "mx_records": ["mx1.example.com", "mx2.example.com"],
        "spf_record_present": true,
        "dmarc_record_present": true,
        "dkim_selectors": ["selector1", "selector2"]
      }
    }

    Args:
        domain: The domain name to check (e.g., "example.com").

    Returns:
        A dictionary with DNS record information:
        - mx_records: List[str] - List of MX record hostnames
        - spf_record_present: bool - Whether SPF record exists
        - dmarc_record_present: bool - Whether DMARC record exists
        - dkim_selectors: List[str] - List of DKIM selector names

    Note:
        If the domain is not found, returns default values indicating no records.
    """
    if not domain or not isinstance(domain, str):
        return {
            "mx_records": [],
            "spf_record_present": False,
            "dmarc_record_present": False,
            "dkim_selectors": [],
        }

    data = _load_json(settings.DNS_RECORDS_FILE)
    normalized_domain = domain.lower().strip()

    if normalized_domain in data:
        entry = data[normalized_domain]
        if isinstance(entry, dict):
            return {
                "mx_records": list(entry.get("mx_records", [])),
                "spf_record_present": bool(entry.get("spf_record_present", False)),
                "dmarc_record_present": bool(entry.get("dmarc_record_present", False)),
                "dkim_selectors": list(entry.get("dkim_selectors", [])),
            }

    # Default: no DNS records
    return {
        "mx_records": [],
        "spf_record_present": False,
        "dmarc_record_present": False,
        "dkim_selectors": [],
    }

