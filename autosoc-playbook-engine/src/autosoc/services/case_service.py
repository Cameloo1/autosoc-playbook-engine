"""
Service layer for case management operations.

This module provides functions to create, retrieve, update cases, and
manage analyst notes associated with cases.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy.orm import Session

from autosoc.models import Alert, AnalystNote, Case
from autosoc.logging_config import get_logger

logger = get_logger(__name__)


def create_case_for_alert(
    db: Session,
    alert: Alert,
    severity: str,
    owner: Optional[str] = None,
) -> Case:
    """
    Create a new case for an alert.

    Args:
        db: SQLAlchemy database session.
        alert: The alert to create a case for.
        severity: Severity level for the case.
        owner: Optional owner/analyst assigned to the case.

    Returns:
        The newly created Case instance.
    """
    case = Case(
        alert_id=alert.id,
        case_status="NEW",
        severity=severity,
        owner=owner,
        created_at=datetime.utcnow(),
        closed_at=None,
    )

    db.add(case)

    logger.info(
        "Case created for alert",
        extra={
            "alert_id": alert.id,
            "severity": severity,
            "owner": owner,
        },
    )

    return case


def get_or_create_case_for_alert(
    db: Session,
    alert: Alert,
    severity: Optional[str] = None,
    owner: Optional[str] = None,
) -> Case:
    """
    Get an existing case for an alert or create a new one if it doesn't exist.

    Args:
        db: SQLAlchemy database session.
        alert: The alert to get or create a case for.
        severity: Severity level if creating a new case.
                 If None, uses alert.severity or defaults to "medium".
        owner: Optional owner/analyst assigned if creating a new case.

    Returns:
        The existing or newly created Case instance.
    """
    # Query for existing case
    existing_case = db.query(Case).filter(Case.alert_id == alert.id).first()

    if existing_case is not None:
        logger.info(
            "Reusing existing case for alert",
            extra={
                "alert_id": alert.id,
                "case_id": existing_case.id,
            },
        )
        return existing_case

    # Determine severity to use
    case_severity = severity or alert.severity or "medium"

    # Create new case
    new_case = create_case_for_alert(
        db=db,
        alert=alert,
        severity=case_severity,
        owner=owner,
    )
    
    # Commit to get the case ID
    db.commit()
    db.refresh(new_case)

    logger.info(
        "Created new case for alert",
        extra={
            "alert_id": alert.id,
            "case_id": new_case.id,
            "severity": case_severity,
        },
    )

    return new_case


def update_case_status(
    db: Session,
    case: Case,
    new_status: str,
) -> Case:
    """
    Update the status of a case.

    If the new status is "CLOSED" and closed_at is None, sets closed_at
    to the current UTC time.

    Args:
        db: SQLAlchemy database session.
        case: The case to update.
        new_status: The new status value.

    Returns:
        The updated Case instance.
    """
    old_status = case.case_status
    case.case_status = new_status

    # If closing the case, set closed_at timestamp
    if new_status == "CLOSED" and case.closed_at is None:
        case.closed_at = datetime.utcnow()

    db.add(case)

    logger.info(
        "Case status updated",
        extra={
            "case_id": case.id,
            "old_status": old_status,
            "new_status": new_status,
            "alert_id": case.alert_id,
        },
    )

    return case


def add_note(
    db: Session,
    case: Case,
    author: str,
    note: str,
) -> AnalystNote:
    """
    Add an analyst note to a case.

    Args:
        db: SQLAlchemy database session.
        case: The case to add the note to.
        author: Author of the note.
        note: Content of the note.

    Returns:
        The newly created AnalystNote instance.
    """
    analyst_note = AnalystNote(
        case_id=case.id,
        author=author,
        note=note,
        created_at=datetime.utcnow(),
    )

    db.add(analyst_note)

    logger.info(
        "Analyst note added to case",
        extra={
            "case_id": case.id,
            "author": author,
            "note_length": len(note),
        },
    )

    return analyst_note

