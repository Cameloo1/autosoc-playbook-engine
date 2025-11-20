"""
Playbook runner service for the AutoSOC Playbook Engine.

This module provides a central registry for playbooks and functions to run
playbooks for individual alerts or all pending alerts. It serves as the
orchestration layer between alerts and their corresponding playbook implementations.
"""

from typing import Dict, Optional, Type

from sqlalchemy.orm import Session

from autosoc.logging_config import get_logger
from autosoc.models import Alert
from autosoc.playbooks.base import BasePlaybook
from autosoc.playbooks.brute_force import BruteForcePlaybook
from autosoc.playbooks.impossible_travel import ImpossibleTravelPlaybook
from autosoc.playbooks.outbound_beacon import OutboundBeaconPlaybook
from autosoc.playbooks.phishing_email import PhishingPlaybook

logger = get_logger(__name__)

# Central registry mapping alert_type strings to playbook classes
# Keys must match the alert_type values stored in Alert.alert_type
# Values must be classes that subclass BasePlaybook
PLAYBOOK_REGISTRY: Dict[str, Type[BasePlaybook]] = {
    "phishing": PhishingPlaybook,
    "impossible_travel": ImpossibleTravelPlaybook,
    "outbound_beacon": OutboundBeaconPlaybook,
    "brute_force": BruteForcePlaybook,
}


def get_playbook_for_alert_type(alert_type: str) -> Optional[Type[BasePlaybook]]:
    """
    Get the playbook class for a given alert type.

    Args:
        alert_type: The alert type string (e.g., "phishing", "impossible_travel").

    Returns:
        The playbook class if found, None otherwise.
    """
    playbook_cls = PLAYBOOK_REGISTRY.get(alert_type)
    if playbook_cls is None:
        logger.warning(f"No playbook found for alert_type: {alert_type}")
    return playbook_cls


def run_playbook_for_alert(db: Session, alert_id: int) -> Optional[Alert]:
    """
    Load a single alert by ID, run the appropriate playbook (if any),
    commit changes, and return the updated Alert instance.

    Args:
        db: SQLAlchemy database session.
        alert_id: The ID of the alert to process.

    Returns:
        The updated Alert instance on success, None if the alert is not found
        or no playbook is available.
    """
    # Load the alert
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if alert is None:
        logger.warning(f"Alert with id={alert_id} not found")
        return None

    # Determine playbook
    playbook_cls = get_playbook_for_alert_type(alert.alert_type)
    if playbook_cls is None:
        logger.warning(
            f"No playbook available for alert_id={alert_id}, alert_type={alert.alert_type}"
        )
        return None

    try:
        # Instantiate playbook
        playbook = playbook_cls()

        # Run playbook
        logger.info(
            f"Running {playbook_cls.__name__} for alert_id={alert_id}, alert_type={alert.alert_type}"
        )
        playbook.run_playbook(alert=alert, db=db)

        # Commit DB changes
        db.commit()
        db.refresh(alert)

        logger.info(f"Successfully processed alert_id={alert_id}")
        return alert

    except Exception as e:
        # Log error and rollback
        logger.error(
            f"Error running playbook for alert_id={alert_id}, alert_type={alert.alert_type}: {e}",
            exc_info=True,
        )
        try:
            db.rollback()
        except Exception:
            # If rollback fails, session is in bad state - this is OK, we'll return None
            pass
        return None


def run_all_pending_playbooks(
    db: Session,
    alert_type: Optional[str] = None,
) -> int:
    """
    Run playbooks for all pending alerts (status='NEW').

    If alert_type is provided, only process alerts of that type.

    Args:
        db: SQLAlchemy database session.
        alert_type: Optional filter to only process alerts of a specific type.

    Returns:
        The number of alerts successfully processed.
    """
    # Build query for pending alerts
    query = db.query(Alert).filter(Alert.status == "NEW")

    # Apply alert_type filter if provided
    if alert_type is not None:
        query = query.filter(Alert.alert_type == alert_type)
        logger.info(f"Processing pending alerts with alert_type='{alert_type}'")
    else:
        logger.info("Processing all pending alerts")

    # Get alerts in deterministic order (by ID ascending)
    alerts = query.order_by(Alert.id.asc()).all()

    if not alerts:
        logger.info("No pending alerts found")
        return 0

    logger.info(f"Found {len(alerts)} pending alert(s) to process")

    # Process each alert
    processed_count = 0
    skipped_count = 0

    for alert in alerts:
        result = run_playbook_for_alert(db, alert.id)
        if result is not None:
            processed_count += 1
        else:
            skipped_count += 1

    # Log summary
    logger.info(
        f"Playbook execution complete: {processed_count} processed, {skipped_count} skipped"
    )

    return processed_count

