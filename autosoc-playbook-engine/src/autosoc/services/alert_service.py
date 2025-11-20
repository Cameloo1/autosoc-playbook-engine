"""
Service layer for alert management operations.

This module provides functions to query and update alerts in the system.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional, Sequence

from sqlalchemy.orm import Session

from autosoc.models import Alert
from autosoc.logging_config import get_logger

logger = get_logger(__name__)


def get_pending_alerts(
    db: Session,
    alert_type: Optional[str] = None,
    limit: int = 100,
) -> Sequence[Alert]:
    """
    Get pending alerts (status == "NEW").

    Args:
        db: SQLAlchemy database session.
        alert_type: Optional filter by alert type.
        limit: Maximum number of alerts to return (default: 100).

    Returns:
        Sequence of Alert objects, ordered by created_at ascending
        (oldest first).
    """
    query = db.query(Alert).filter(Alert.status == "NEW")

    if alert_type is not None:
        query = query.filter(Alert.alert_type == alert_type)

    alerts = query.order_by(Alert.created_at.asc()).limit(limit).all()

    log_context = {
        "count": len(alerts),
        "limit": limit,
    }
    if alert_type is not None:
        log_context["alert_type"] = alert_type

    logger.info("Retrieved pending alerts", extra=log_context)

    return alerts


def update_alert_status(
    db: Session,
    alert: Alert,
    status: str,
    score: Optional[int] = None,
    severity: Optional[str] = None,
) -> Alert:
    """
    Update the status and optionally score/severity of an alert.

    Also updates the updated_at timestamp.

    Args:
        db: SQLAlchemy database session.
        alert: The alert to update.
        status: New status value.
        score: Optional new score value.
        severity: Optional new severity value.

    Returns:
        The updated Alert instance.
    """
    old_status = alert.status
    old_score = alert.score
    old_severity = alert.severity

    alert.status = status
    alert.updated_at = datetime.utcnow()

    if score is not None:
        alert.score = score

    if severity is not None:
        alert.severity = severity

    db.add(alert)

    log_context = {
        "alert_id": alert.id,
        "old_status": old_status,
        "new_status": status,
    }

    if score is not None:
        log_context["old_score"] = old_score
        log_context["new_score"] = score

    if severity is not None:
        log_context["old_severity"] = old_severity
        log_context["new_severity"] = severity

    logger.info("Alert status updated", extra=log_context)

    return alert

