from datetime import date, datetime, time, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import SecurityEvent, User
from ..utils.security import get_current_user


router = APIRouter(prefix="/api/events", tags=["Security Events"])


@router.get("")
def list_events(page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=200),
                search: str | None = None, event_id: int | None = None,
                severity: str | None = None, login_status: str | None = None,
                start_date: date | None = None, end_date: date | None = None,
                db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    query = db.query(SecurityEvent)
    if start_date and end_date and start_date > end_date:
        raise HTTPException(422, "start_date must be on or before end_date")
    if search:
        query = query.filter(SecurityEvent.username.ilike(f"%{search}%"))
    if event_id:
        query = query.filter(SecurityEvent.event_id == event_id)
    if severity:
        query = query.filter(SecurityEvent.severity == severity)
    if login_status:
        query = query.filter(SecurityEvent.login_status == login_status)
    if start_date:
        query = query.filter(SecurityEvent.timestamp >= datetime.combine(start_date, time.min))
    if end_date:
        query = query.filter(
            SecurityEvent.timestamp < datetime.combine(end_date + timedelta(days=1), time.min)
        )
    total = query.count()
    events = query.order_by(SecurityEvent.timestamp.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {"items": [{
        "id": event.id, "event_id": event.event_id, "timestamp": event.timestamp,
        "username": event.username, "source_ip": event.source_ip,
        "event_type": event.event_type, "login_status": event.login_status,
        "severity": event.severity,
        "description": f"Windows Event ID {event.event_id}: {event.event_type}",
        "raw_event": event.raw_event,
    } for event in events], "total": total, "page": page, "page_size": page_size}


@router.get("/{event_id}")
def event_detail(event_id: int, db: Session = Depends(get_db),
                 _user: User = Depends(get_current_user)):
    event = db.get(SecurityEvent, event_id)
    if not event:
        raise HTTPException(404, "Security event not found")
    return {"id": event.id, "event_id": event.event_id, "timestamp": event.timestamp,
            "username": event.username, "source_ip": event.source_ip,
            "event_type": event.event_type, "login_status": event.login_status,
            "severity": event.severity,
            "description": f"Windows Event ID {event.event_id}: {event.event_type}",
            "raw_event": event.raw_event}
