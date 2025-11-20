"""
Mocked asset baseline information for host criticality assessment.

This module exposes a simple baseline model for hosts that includes:
- Host criticality (low, medium, high)
- Host type (workstation, server, domain_controller, etc.)

All data is mocked and loaded from a local JSON file for demo purposes.
This baseline information is used by playbooks such as "outbound_beacon"
to assess the risk impact of threats on different host types.

The module is safe to use even if the baseline JSON file is missing, and
will return sensible defaults (low criticality) for unknown hosts.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import TypedDict

import json

from autosoc.config import get_settings


class HostProfile(TypedDict):
    """Baseline profile for a host."""

    host_id: str
    criticality: str  # "low", "medium", "high"
    host_type: str  # "workstation", "server", "domain_controller", "database_server", etc.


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
def _load_host_profiles() -> dict[str, HostProfile]:
    """
    Load host baseline data from JSON file.

    The JSON file should be structured as:
    {
        "host_id": {
            "host_id": "host_id",
            "criticality": "high",
            "host_type": "domain_controller"
        },
        ...
    }

    Returns:
        Dictionary mapping host_id strings to HostProfile dictionaries.
    """
    settings = get_settings()
    # For now, use a hardcoded path relative to examples
    # In a real system, this would be configurable
    config_file = Path(__file__).resolve()
    project_root = config_file.parent.parent.parent.parent
    baseline_file = project_root / "examples" / "ti" / "host_profiles.json"

    data = _load_json(baseline_file)

    result: dict[str, HostProfile] = {}
    for key, value in data.items():
        if isinstance(key, str) and isinstance(value, dict):
            host_id = str(value.get("host_id", key))
            criticality = str(value.get("criticality", "low"))
            host_type = str(value.get("host_type", "workstation"))
            result[host_id] = {
                "host_id": host_id,
                "criticality": criticality,
                "host_type": host_type,
            }

    return result


def get_host_profile(host_id: str) -> HostProfile | None:
    """
    Get the baseline profile for a host.

    Args:
        host_id: The host identifier (e.g., "WORKSTATION-001", "DC-PRIMARY-01").

    Returns:
        A HostProfile dictionary if found, or None if the host is unknown.
        Returns None for empty or invalid host_id inputs.
    """
    if not host_id or not isinstance(host_id, str):
        return None

    host_id = host_id.strip()
    if not host_id:
        return None

    profiles = _load_host_profiles()
    return profiles.get(host_id)

