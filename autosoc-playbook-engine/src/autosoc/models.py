"""
SQLAlchemy ORM models for core SOC entities.

This module defines the database schema for alerts, cases, action logs, and analyst notes,
with proper relationships and constraints for the mini-SOAR / mini-SOC platform.
"""

from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from sqlalchemy import (
    Column,
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from autosoc.db import Base


class Alert(Base):
    """
    Raw and enriched alert data with triage status.

    Represents a security alert that may be processed by playbooks and
    potentially escalated to a case for investigation.
    """

    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_type = Column(String(64), nullable=False)  # e.g. "phishing", "impossible_travel"
    raw_data = Column(JSON, nullable=False)
    enriched_data = Column(JSON, nullable=True)
    score = Column(Integer, nullable=True)
    severity = Column(String(16), nullable=True)  # "low", "medium", "high", "critical"
    status = Column(String(32), nullable=False, default="NEW")  # "NEW", "IN_PROGRESS", "HANDLED"
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    # Relationships
    case = relationship("Case", back_populates="alert", uselist=False)
    actions = relationship("ActionLog", back_populates="alert", cascade="all, delete-orphan")


class Case(Base):
    """
    Mini-SOC case representing an investigation.

    A case is created from an alert and tracks the investigation status,
    ownership, and associated actions and notes.
    """

    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"), nullable=False)

    case_status = Column(String(32), nullable=False, default="NEW")
    # e.g. "NEW", "IN_PROGRESS", "ESCALATED", "CONTAINED", "CLOSED"

    severity = Column(String(16), nullable=True)
    owner = Column(String(128), nullable=True)  # analyst name / identifier

    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    closed_at = Column(DateTime, nullable=True)

    # Relationships
    alert = relationship("Alert", back_populates="case")
    actions = relationship("ActionLog", back_populates="case", cascade="all, delete-orphan")
    notes = relationship("AnalystNote", back_populates="case", cascade="all, delete-orphan")


class ActionLog(Base):
    """
    Audit trail of playbook and analyst actions.

    Records all automated and manual actions taken on alerts and cases,
    providing a complete history for compliance and investigation purposes.
    """

    __tablename__ = "action_logs"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"), nullable=False)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=True)

    playbook = Column(String(64), nullable=False)  # e.g. "phishing", "impossible_travel"
    action_type = Column(String(64), nullable=False)
    # e.g. "AUTO_CLOSE", "ISOLATE_HOST", "QUARANTINE_EMAIL", "CREATE_TICKET"

    details = Column(JSON, nullable=True)  # Structured action details

    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)

    # Relationships
    alert = relationship("Alert", back_populates="actions")
    case = relationship("Case", back_populates="actions")


class AnalystNote(Base):
    """
    Human notes attached to a case.

    Allows analysts to add contextual information, observations, and
    investigation findings directly to a case for collaboration and documentation.
    """

    __tablename__ = "analyst_notes"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False)

    author = Column(String(128), nullable=False)
    note = Column(Text, nullable=False)

    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    # Relationships
    case = relationship("Case", back_populates="notes")

