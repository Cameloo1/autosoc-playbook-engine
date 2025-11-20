"""
Service layer for logging and simulating security actions.

This module provides functions to log actions taken by playbooks and analysts,
and includes helper functions to simulate common security operations like
quarantining emails, isolating hosts, blocking IPs, and creating tickets.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from sqlalchemy.orm import Session

from autosoc.models import ActionLog, Alert, Case
from autosoc.logging_config import get_logger

logger = get_logger(__name__)


def log_action(
    db: Session,
    alert: Alert,
    case: Optional[Case],
    playbook: str,
    action_type: str,
    details: Optional[dict[str, Any]] = None,
) -> ActionLog:
    """
    Create a new action log entry for an alert and optionally a case.

    Args:
        db: SQLAlchemy database session.
        alert: The alert associated with this action.
        case: Optional case associated with this action.
        playbook: Name of the playbook that triggered this action.
        action_type: Type of action (e.g., "QUARANTINE_EMAIL", "ISOLATE_HOST").
        details: Optional dictionary with action-specific details.

    Returns:
        The newly created ActionLog instance.
    """
    action_log = ActionLog(
        alert_id=alert.id,
        case_id=case.id if case is not None else None,
        playbook=playbook,
        action_type=action_type,
        details=details if details is not None else {},
        timestamp=datetime.utcnow(),
    )

    db.add(action_log)

    log_context = {
        "alert_id": alert.id,
        "playbook": playbook,
        "action_type": action_type,
    }
    if case is not None:
        log_context["case_id"] = case.id

    logger.info("Action logged", extra=log_context)

    return action_log


def simulate_quarantine_email(
    db: Session,
    alert: Alert,
    case: Case,
    playbook: str,
    reason: str,
) -> ActionLog:
    """
    Simulate quarantining an email by creating an action log entry.

    This represents an email being moved to a quarantine mailbox or folder
    by an email security tool.

    Args:
        db: SQLAlchemy database session.
        alert: The alert associated with this action.
        case: The case associated with this action.
        playbook: Name of the playbook that triggered this action.
        reason: Reason for quarantining the email.

    Returns:
        The newly created ActionLog instance.
    """
    details = {
        "reason": reason,
        "alert_id": alert.id,
        "case_id": case.id,
    }

    action_log = log_action(
        db=db,
        alert=alert,
        case=case,
        playbook=playbook,
        action_type="QUARANTINE_EMAIL",
        details=details,
    )

    # Update case status if it's NEW
    if case.case_status == "NEW":
        case.case_status = "IN_PROGRESS"
        db.add(case)

    logger.info(
        "Email quarantined",
        extra={
            "alert_id": alert.id,
            "case_id": case.id,
            "reason": reason,
            "playbook": playbook,
        },
    )

    return action_log


def simulate_isolate_host(
    db: Session,
    alert: Alert,
    case: Case,
    playbook: str,
    host_id: str,
    reason: str,
) -> ActionLog:
    """
    Simulate isolating a host by creating an action log entry.

    This represents an EDR host isolation action.

    Args:
        db: SQLAlchemy database session.
        alert: The alert associated with this action.
        case: The case associated with this action.
        playbook: Name of the playbook that triggered this action.
        host_id: Identifier of the host to isolate.
        reason: Reason for isolating the host.

    Returns:
        The newly created ActionLog instance.
    """
    details = {
        "host_id": host_id,
        "reason": reason,
        "alert_id": alert.id,
        "case_id": case.id,
    }

    action_log = log_action(
        db=db,
        alert=alert,
        case=case,
        playbook=playbook,
        action_type="ISOLATE_HOST",
        details=details,
    )

    # Update case status to CONTAINED since host is isolated
    case.case_status = "CONTAINED"
    db.add(case)

    logger.info(
        "Host isolated",
        extra={
            "alert_id": alert.id,
            "case_id": case.id,
            "host_id": host_id,
            "playbook": playbook,
        },
    )

    return action_log


def simulate_block_ip(
    db: Session,
    alert: Alert,
    case: Case,
    playbook: str,
    ip_address: str,
    reason: str,
) -> ActionLog:
    """
    Simulate blocking an IP address by creating an action log entry.

    This represents a firewall or WAF rule to block an IP.

    Args:
        db: SQLAlchemy database session.
        alert: The alert associated with this action.
        case: The case associated with this action.
        playbook: Name of the playbook that triggered this action.
        ip_address: IP address to block.
        reason: Reason for blocking the IP.

    Returns:
        The newly created ActionLog instance.
    """
    details = {
        "ip_address": ip_address,
        "reason": reason,
        "alert_id": alert.id,
        "case_id": case.id,
    }

    action_log = log_action(
        db=db,
        alert=alert,
        case=case,
        playbook=playbook,
        action_type="BLOCK_IP",
        details=details,
    )

    # Update case status if it's NEW
    if case.case_status == "NEW":
        case.case_status = "IN_PROGRESS"
        db.add(case)

    logger.info(
        "IP address blocked",
        extra={
            "alert_id": alert.id,
            "case_id": case.id,
            "ip_address": ip_address,
            "playbook": playbook,
        },
    )

    return action_log


def simulate_create_ticket(
    db: Session,
    alert: Alert,
    case: Case,
    playbook: str,
    ticket_system: str,
    ticket_id: str,
    summary: str,
) -> ActionLog:
    """
    Simulate creating a ticket in an external system.

    This represents creating a ticket in systems like Jira, ServiceNow, etc.

    Args:
        db: SQLAlchemy database session.
        alert: The alert associated with this action.
        case: The case associated with this action.
        playbook: Name of the playbook that triggered this action.
        ticket_system: Name of the ticket system (e.g., "Jira", "ServiceNow").
        ticket_id: Identifier of the created ticket.
        summary: Summary of the ticket.

    Returns:
        The newly created ActionLog instance.
    """
    details = {
        "ticket_system": ticket_system,
        "ticket_id": ticket_id,
        "summary": summary,
        "alert_id": alert.id,
        "case_id": case.id,
    }

    action_log = log_action(
        db=db,
        alert=alert,
        case=case,
        playbook=playbook,
        action_type="CREATE_TICKET",
        details=details,
    )

    logger.info(
        "Ticket created",
        extra={
            "alert_id": alert.id,
            "case_id": case.id,
            "ticket_system": ticket_system,
            "ticket_id": ticket_id,
            "playbook": playbook,
        },
    )

    return action_log

