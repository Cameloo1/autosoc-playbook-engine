"""
File-based alert ingestion module.

This module provides utilities for reading JSON alert files from the filesystem
and persisting them as Alert ORM records in the database.
"""

import json
import logging
from pathlib import Path
from typing import Dict, List

from sqlalchemy.orm import Session

from autosoc.logging_config import get_logger
from autosoc.models import Alert

logger = get_logger(__name__)


def load_alerts_from_folder(folder: Path, alert_type: str) -> List[Dict]:
    """
    Load all JSON alert files from a folder and attach alert_type metadata.

    Args:
        folder: Path to the folder containing JSON alert files.
        alert_type: The type of alert to attach to each loaded record.

    Returns:
        A list of dictionaries, each representing a parsed alert with
        alert_type and optional _source_file metadata attached.
    """
    # Ensure folder is a Path object
    if isinstance(folder, str):
        folder = Path(folder)

    alerts = []

    # Check if folder exists and is a directory
    if not folder.exists():
        logger.warning(f"Folder does not exist: {folder}")
        return alerts

    if not folder.is_dir():
        logger.warning(f"Path is not a directory: {folder}")
        return alerts

    # Iterate over all JSON files in the folder (non-recursive)
    for json_file in folder.glob("*.json"):
        try:
            # Read and parse JSON file
            with open(json_file, "r", encoding="utf-8") as f:
                data = json.load(f)

            # Ensure data is a dictionary
            if not isinstance(data, dict):
                logger.warning(
                    f"File {json_file.name} does not contain a JSON object, skipping"
                )
                continue

            # Attach alert_type only if not already present
            if "alert_type" not in data:
                data["alert_type"] = alert_type

            # Attach source file metadata for debugging
            data["_source_file"] = json_file.name

            alerts.append(data)

        except json.JSONDecodeError as e:
            logger.warning(
                f"Failed to parse JSON from {json_file.name}: {e}, skipping"
            )
            continue
        except Exception as e:
            logger.warning(
                f"Unexpected error reading {json_file.name}: {e}, skipping"
            )
            continue

    return alerts


def create_alerts_from_files(
    db: Session,
    folder: Path,
    alert_type: str,
) -> int:
    """
    Load alerts from JSON files in a folder and persist them as Alert ORM records.

    This function reads all JSON files from the specified folder, creates Alert
    objects with status="NEW", and commits them to the database in a single
    transaction.

    Args:
        db: SQLAlchemy database session.
        folder: Path to the folder containing JSON alert files.
        alert_type: The type of alert to assign to all created Alert records.

    Returns:
        The number of alerts successfully created and persisted.

    Raises:
        Exception: Re-raises any unexpected exceptions after rolling back the transaction.
    """
    # Load alerts from folder
    alert_dicts = load_alerts_from_folder(folder, alert_type)

    if not alert_dicts:
        logger.info(f"No alerts found in {folder}")
        return 0

    try:
        # Create Alert objects for each loaded alert
        alerts_to_create = []
        for alert_dict in alert_dicts:
            # Create Alert object with required fields
            # Use the alert_type parameter (not just from dict) to ensure consistency
            alert = Alert(
                alert_type=alert_type,
                raw_data=alert_dict,  # Store entire dict as JSON
                status="NEW",
                # score, severity, enriched_data left as None/default
            )
            alerts_to_create.append(alert)

        # Add all alerts to session
        db.add_all(alerts_to_create)

        # Commit once for efficiency
        db.commit()

        logger.info(
            f"Successfully created {len(alerts_to_create)} alerts of type '{alert_type}' from {folder}"
        )

        return len(alerts_to_create)

    except Exception as e:
        # Roll back on any error
        db.rollback()
        logger.error(
            f"Failed to create alerts from {folder}: {e}",
            exc_info=True,
        )
        # Re-raise the exception so caller can handle it
        raise

