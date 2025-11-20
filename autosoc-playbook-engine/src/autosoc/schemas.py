"""
Pydantic schemas for API and UI data exchange.

This module provides strongly-typed request and response models for the FastAPI
endpoints, supporting serialization/deserialization of ORM models and validation
of incoming data.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel


class AlertCreate(BaseModel):
    """
    Schema for creating a new alert.

    Used when programmatically creating an alert via ingestion or API.
    """

    alert_type: str
    raw_data: Dict[str, Any]


class AlertRead(BaseModel):
    """
    Schema for reading alert data from the database.

    Represents the core alert fields without nested relationships.
    """

    id: int
    alert_type: str
    raw_data: Dict[str, Any]
    enriched_data: Optional[Dict[str, Any]]
    score: Optional[int]
    severity: Optional[str]
    status: str
    created_at: datetime
    updated_at: datetime

    class Config:
        orm_mode = True


class CaseRead(BaseModel):
    """
    Schema for reading case data from the database.

    Represents the core case fields without nested relationships.
    """

    id: int
    alert_id: int
    case_status: str
    severity: Optional[str]
    owner: Optional[str]
    created_at: datetime
    closed_at: Optional[datetime]

    class Config:
        orm_mode = True


class ActionLogRead(BaseModel):
    """
    Schema for reading action log entries from the database.

    Represents automated and manual actions taken on alerts and cases.
    """

    id: int
    alert_id: int
    case_id: Optional[int]
    playbook: str
    action_type: str
    details: Optional[Dict[str, Any]]
    timestamp: datetime

    class Config:
        orm_mode = True


class NoteCreate(BaseModel):
    """
    Schema for creating a new analyst note.

    Used by API/UI when an analyst adds a note to a case.
    """

    author: str
    note: str


class NoteRead(BaseModel):
    """
    Schema for reading analyst notes from the database.

    Represents human notes attached to cases for collaboration and documentation.
    """

    id: int
    case_id: int
    author: str
    note: str
    created_at: datetime

    class Config:
        orm_mode = True


class CaseDetail(BaseModel):
    """
    Convenience schema for case details with nested relationships.

    Includes the case itself along with associated notes and actions for
    comprehensive case views in the UI.
    """

    case: CaseRead
    notes: List[NoteRead]
    actions: List[ActionLogRead]

