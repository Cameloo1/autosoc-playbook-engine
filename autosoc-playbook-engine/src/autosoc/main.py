"""
FastAPI application entrypoint for the AutoSOC mini-SOC dashboard.

This module provides both JSON API endpoints and HTML dashboard views for
managing alerts, cases, and playbook execution.
"""

from datetime import datetime
from pathlib import Path
from typing import List, Optional

from fastapi import Depends, FastAPI, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from sqlalchemy.orm import Session

from autosoc import models
from autosoc.config import get_settings
from autosoc.db import get_db
from autosoc.services import alert_service, case_service
from autosoc.services.playbook_runner import run_playbook_for_alert


# Pydantic models for JSON request bodies
class NoteCreateRequest(BaseModel):
    """Request model for creating a note."""

    author: str
    note: str


class StatusUpdateRequest(BaseModel):
    """Request model for updating case status."""

    status: str

# Instantiate FastAPI app
app = FastAPI(title="AutoSOC Playbook Engine")

# Determine base directory and paths
BASE_DIR = Path(__file__).resolve().parent
TEMPLATE_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

# Configure templates
templates = Jinja2Templates(directory=str(TEMPLATE_DIR))

# Mount static files
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# Helper functions for querying
def list_alerts(
    db: Session, status: Optional[str] = None, alert_type: Optional[str] = None
) -> List[models.Alert]:
    """
    List alerts with optional filtering by status and alert_type.

    Args:
        db: Database session.
        status: Optional status filter.
        alert_type: Optional alert type filter.

    Returns:
        List of Alert objects.
    """
    query = db.query(models.Alert)
    if status is not None:
        query = query.filter(models.Alert.status == status)
    if alert_type is not None:
        query = query.filter(models.Alert.alert_type == alert_type)
    return query.order_by(models.Alert.created_at.desc()).all()


def get_alert(db: Session, alert_id: int) -> Optional[models.Alert]:
    """
    Get a single alert by ID.

    Args:
        db: Database session.
        alert_id: Alert ID.

    Returns:
        Alert object or None if not found.
    """
    return db.query(models.Alert).filter(models.Alert.id == alert_id).first()


def list_cases(db: Session, status: Optional[str] = None) -> List[models.Case]:
    """
    List cases with optional filtering by status.

    Args:
        db: Database session.
        status: Optional case status filter.

    Returns:
        List of Case objects.
    """
    query = db.query(models.Case)
    if status is not None:
        query = query.filter(models.Case.case_status == status)
    return query.order_by(models.Case.created_at.desc()).all()


def get_case(db: Session, case_id: int) -> Optional[models.Case]:
    """
    Get a single case by ID.

    Args:
        db: Database session.
        case_id: Case ID.

    Returns:
        Case object or None if not found.
    """
    return db.query(models.Case).filter(models.Case.id == case_id).first()


# ============================================================================
# JSON API Routes
# ============================================================================


@app.get("/api/alerts")
def get_alerts(
    status: Optional[str] = None,
    alert_type: Optional[str] = None,
    db: Session = Depends(get_db),
):
    """
    Get list of alerts with optional filtering.

    Query params:
        status: Optional status filter.
        alert_type: Optional alert type filter.

    Returns:
        List of alert dictionaries.
    """
    alerts = list_alerts(db, status=status, alert_type=alert_type)
    return [
        {
            "id": alert.id,
            "alert_type": alert.alert_type,
            "severity": alert.severity,
            "status": alert.status,
            "score": alert.score,
            "created_at": alert.created_at.isoformat() if alert.created_at else None,
        }
        for alert in alerts
    ]


@app.get("/api/alerts/{alert_id}")
def get_alert_by_id(alert_id: int, db: Session = Depends(get_db)):
    """
    Get a single alert by ID.

    Args:
        alert_id: Alert ID.

    Returns:
        Alert details dictionary.

    Raises:
        HTTPException: 404 if alert not found.
    """
    alert = get_alert(db, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    return {
        "id": alert.id,
        "alert_type": alert.alert_type,
        "raw_data": alert.raw_data,
        "enriched_data": alert.enriched_data,
        "score": alert.score,
        "severity": alert.severity,
        "status": alert.status,
        "created_at": alert.created_at.isoformat() if alert.created_at else None,
        "updated_at": alert.updated_at.isoformat() if alert.updated_at else None,
    }


@app.post("/api/alerts/{alert_id}/run-playbook")
def run_playbook(alert_id: int, db: Session = Depends(get_db)):
    """
    Run the playbook for a specific alert.

    Args:
        alert_id: Alert ID.

    Returns:
        Updated alert details dictionary.

    Raises:
        HTTPException: 404 if alert not found.
    """
    alert = get_alert(db, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    result = run_playbook_for_alert(db, alert_id)
    if result is None:
        raise HTTPException(
            status_code=400, detail="Failed to run playbook for alert"
        )

    # Reload alert from DB
    db.refresh(result)

    return {
        "id": result.id,
        "alert_type": result.alert_type,
        "raw_data": result.raw_data,
        "enriched_data": result.enriched_data,
        "score": result.score,
        "severity": result.severity,
        "status": result.status,
        "created_at": result.created_at.isoformat() if result.created_at else None,
        "updated_at": result.updated_at.isoformat() if result.updated_at else None,
    }


@app.get("/api/cases")
def get_cases(status: Optional[str] = None, db: Session = Depends(get_db)):
    """
    Get list of cases with optional filtering.

    Query params:
        status: Optional case status filter.

    Returns:
        List of case dictionaries.
    """
    cases = list_cases(db, status=status)
    return [
        {
            "id": case.id,
            "alert_id": case.alert_id,
            "case_status": case.case_status,
            "severity": case.severity,
            "owner": case.owner,
            "created_at": case.created_at.isoformat() if case.created_at else None,
            "closed_at": case.closed_at.isoformat() if case.closed_at else None,
        }
        for case in cases
    ]


@app.get("/api/cases/{case_id}")
def get_case_by_id(case_id: int, db: Session = Depends(get_db)):
    """
    Get a single case by ID with related data.

    Args:
        case_id: Case ID.

    Returns:
        Dictionary containing case, alert, actions, and notes.

    Raises:
        HTTPException: 404 if case not found.
    """
    case = get_case(db, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    # Load related data
    alert = case.alert
    actions = sorted(case.actions, key=lambda a: a.timestamp)
    notes = sorted(case.notes, key=lambda n: n.created_at)

    return {
        "case": {
            "id": case.id,
            "alert_id": case.alert_id,
            "case_status": case.case_status,
            "severity": case.severity,
            "owner": case.owner,
            "created_at": case.created_at.isoformat() if case.created_at else None,
            "closed_at": case.closed_at.isoformat() if case.closed_at else None,
        },
        "alert": {
            "id": alert.id,
            "alert_type": alert.alert_type,
            "raw_data": alert.raw_data,
            "enriched_data": alert.enriched_data,
            "score": alert.score,
            "severity": alert.severity,
            "status": alert.status,
            "created_at": alert.created_at.isoformat() if alert.created_at else None,
            "updated_at": alert.updated_at.isoformat() if alert.updated_at else None,
        },
        "actions": [
            {
                "id": action.id,
                "playbook": action.playbook,
                "action_type": action.action_type,
                "details": action.details,
                "timestamp": action.timestamp.isoformat() if action.timestamp else None,
            }
            for action in actions
        ],
        "notes": [
            {
                "id": note.id,
                "author": note.author,
                "note": note.note,
                "created_at": note.created_at.isoformat() if note.created_at else None,
            }
            for note in notes
        ],
    }


@app.post("/api/cases/{case_id}/notes")
def add_case_note(
    case_id: int,
    request_body: NoteCreateRequest,
    db: Session = Depends(get_db),
):
    """
    Add a note to a case.

    Args:
        case_id: Case ID.
        request_body: Note creation request with author and note.

    Returns:
        Created note dictionary.

    Raises:
        HTTPException: 404 if case not found.
    """
    case = get_case(db, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    analyst_note = case_service.add_note(db, case, request_body.author, request_body.note)
    db.commit()
    db.refresh(analyst_note)

    return {
        "id": analyst_note.id,
        "author": analyst_note.author,
        "note": analyst_note.note,
        "created_at": analyst_note.created_at.isoformat()
        if analyst_note.created_at
        else None,
    }


@app.post("/api/cases/{case_id}/status")
def update_case_status_endpoint(
    case_id: int, request_body: StatusUpdateRequest, db: Session = Depends(get_db)
):
    """
    Update case status.

    Args:
        case_id: Case ID.
        request_body: Status update request with new status.

    Returns:
        Updated case dictionary.

    Raises:
        HTTPException: 404 if case not found, 400 if status invalid.
    """
    case = get_case(db, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    valid_statuses = ["NEW", "IN_PROGRESS", "ESCALATED", "CONTAINED", "CLOSED"]
    if request_body.status not in valid_statuses:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid status. Must be one of: {', '.join(valid_statuses)}",
        )

    updated_case = case_service.update_case_status(db, case, request_body.status)
    db.commit()
    db.refresh(updated_case)

    return {
        "id": updated_case.id,
        "alert_id": updated_case.alert_id,
        "case_status": updated_case.case_status,
        "severity": updated_case.severity,
        "owner": updated_case.owner,
        "created_at": updated_case.created_at.isoformat()
        if updated_case.created_at
        else None,
        "closed_at": updated_case.closed_at.isoformat()
        if updated_case.closed_at
        else None,
    }


# ============================================================================
# HTML Dashboard Routes
# ============================================================================


@app.get("/", response_class=HTMLResponse)
def root():
    """Redirect root to dashboard."""
    return RedirectResponse(url="/dashboard", status_code=status.HTTP_302_FOUND)


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(get_db)):
    """
    Render the main dashboard with statistics and recent alerts.

    Args:
        request: FastAPI request object.
        db: Database session.

    Returns:
        Rendered dashboard template.
    """
    # Calculate statistics
    total_alerts = db.query(models.Alert).count()
    open_alerts = db.query(models.Alert).filter(
        models.Alert.status != "HANDLED"
    ).count()
    handled_alerts = db.query(models.Alert).filter(
        models.Alert.status == "HANDLED"
    ).count()

    total_cases = db.query(models.Case).count()
    open_cases = db.query(models.Case).filter(
        models.Case.case_status != "CLOSED"
    ).count()

    # Get recent alerts (last 20)
    recent_alerts = (
        db.query(models.Alert)
        .order_by(models.Alert.created_at.desc())
        .limit(20)
        .all()
    )

    context = {
        "request": request,
        "stats": {
            "total_alerts": total_alerts,
            "open_alerts": open_alerts,
            "handled_alerts": handled_alerts,
            "total_cases": total_cases,
            "open_cases": open_cases,
        },
        "alerts": recent_alerts,
    }

    return templates.TemplateResponse("dashboard.html", context)


@app.get("/cases", response_class=HTMLResponse)
def cases_list(request: Request, status: Optional[str] = None, db: Session = Depends(get_db)):
    """
    Render the cases listing page.

    Args:
        request: FastAPI request object.
        status: Optional case status filter.
        db: Database session.

    Returns:
        Rendered cases template.
    """
    cases = list_cases(db, status=status)

    context = {
        "request": request,
        "cases": cases,
        "filter_status": status,
    }

    return templates.TemplateResponse("cases.html", context)


@app.get("/cases/{case_id}", response_class=HTMLResponse)
def case_detail(case_id: int, request: Request, db: Session = Depends(get_db)):
    """
    Render the case detail page.

    Args:
        case_id: Case ID.
        request: FastAPI request object.
        db: Database session.

    Returns:
        Rendered case detail template.

    Raises:
        HTTPException: 404 if case not found.
    """
    case = get_case(db, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    # Load related data
    alert = case.alert
    actions = sorted(case.actions, key=lambda a: a.timestamp)
    notes = sorted(case.notes, key=lambda n: n.created_at)

    # Build chronological timeline combining alert, actions, and notes
    timeline: list[dict] = []

    # Add alert creation event
    if alert.created_at is not None:
        timeline.append({
            "timestamp": alert.created_at,
            "kind": "alert_created",
            "title": "Alert created",
            "description": f"Alert {alert.id} ({alert.alert_type}) was created.",
        })

    # Add action log events
    for action in actions:
        title = action.action_type.replace("_", " ").title()
        if action.playbook:
            title = f"{title} ({action.playbook})"

        # Format details for description
        description = ""
        if action.details is not None:
            if isinstance(action.details, dict):
                # Try to extract a summary or reason from details
                if "reason" in action.details:
                    description = action.details["reason"]
                elif "summary" in action.details:
                    description = action.details["summary"]
                else:
                    # Fallback: create a readable summary from key details
                    key_items = {k: v for k, v in action.details.items() 
                                if k not in ["score_breakdown", "breakdown"] and v is not None}
                    if key_items:
                        description = ", ".join([f"{k}: {v}" for k, v in list(key_items.items())[:3]])
            else:
                description = str(action.details)

        timeline.append({
            "timestamp": action.timestamp,
            "kind": "action",
            "title": title,
            "description": description,
            "action_type": action.action_type,
            "playbook": action.playbook,
        })

    # Add analyst note events
    for note in notes:
        author = note.author or "Analyst"
        timeline.append({
            "timestamp": note.created_at,
            "kind": "note",
            "title": f"Analyst note by {author}",
            "description": note.note,
            "author": author,
        })

    # Sort timeline by timestamp ascending
    timeline.sort(key=lambda event: event["timestamp"] or datetime.min)

    # Normalize enriched_data for template usage
    enriched = alert.enriched_data or {}

    context = {
        "request": request,
        "case": case,
        "alert": alert,
        "actions": actions,
        "notes": notes,
        "timeline": timeline,
        "enriched": enriched,
    }

    return templates.TemplateResponse("case_detail.html", context)


@app.post("/cases/{case_id}/notes", response_class=HTMLResponse)
def add_note_form(
    case_id: int,
    request: Request,
    author: str = Form(...),
    note: str = Form(...),
    db: Session = Depends(get_db),
):
    """
    Handle form submission for adding a note to a case.

    Args:
        case_id: Case ID.
        request: FastAPI request object.
        author: Note author.
        note: Note content.
        db: Database session.

    Returns:
        Redirect to case detail page.

    Raises:
        HTTPException: 404 if case not found.
    """
    case = get_case(db, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    case_service.add_note(db, case, author, note)
    db.commit()

    return RedirectResponse(url=f"/cases/{case_id}", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/cases/{case_id}/status", response_class=HTMLResponse)
def update_status_form(
    case_id: int,
    request: Request,
    new_status: str = Form(..., alias="status"),
    db: Session = Depends(get_db),
):
    """
    Handle form submission for updating case status.

    Args:
        case_id: Case ID.
        request: FastAPI request object.
        new_status: New status value (form field name is "status").
        db: Database session.

    Returns:
        Redirect to case detail page.

    Raises:
        HTTPException: 404 if case not found, 400 if status invalid.
    """
    case = get_case(db, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    valid_statuses = ["NEW", "IN_PROGRESS", "ESCALATED", "CONTAINED", "CLOSED"]
    if new_status not in valid_statuses:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid status. Must be one of: {', '.join(valid_statuses)}",
        )

    case_service.update_case_status(db, case, new_status)
    db.commit()

    return RedirectResponse(url=f"/cases/{case_id}", status_code=status.HTTP_303_SEE_OTHER)

