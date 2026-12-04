from datetime import date, datetime, time, timedelta
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Alert, Incident, SecurityEvent, User
from ..utils.security import get_current_user


router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/summary")
def summary(start_date: date | None = None, end_date: date | None = None,
            db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    if start_date and end_date and start_date > end_date:
        raise HTTPException(422, "start_date must be on or before end_date")
    events = db.query(SecurityEvent)
    alerts = db.query(Alert)
    incidents = db.query(Incident)
    if start_date:
        events = events.filter(SecurityEvent.timestamp >= datetime.combine(start_date, time.min))
        alerts = alerts.filter(Alert.created_at >= datetime.combine(start_date, time.min))
        incidents = incidents.filter(Incident.created_at >= datetime.combine(start_date, time.min))
    if end_date:
        until = datetime.combine(end_date + timedelta(days=1), time.min)
        events = events.filter(SecurityEvent.timestamp < until)
        alerts = alerts.filter(Alert.created_at < until)
        incidents = incidents.filter(Incident.created_at < until)
    total = events.count()
    successful = events.filter(SecurityEvent.login_status == "Success").count()
    failed = events.filter(SecurityEvent.login_status == "Failed").count()
    critical = alerts.filter(Alert.severity == "Critical").count()
    open_incidents = incidents.filter(Incident.status.in_(["Open", "Investigating"])).count()
    suspicious = alerts.count()
    return {"total_events": total, "successful_logins": successful, "failed_logins": failed,
            "suspicious_activities": suspicious, "critical_alerts": critical,
            "open_incidents": open_incidents}


@router.get("/event-trends")
def event_trends(days: int = Query(30, ge=1, le=365),
                 start_date: date | None = None, end_date: date | None = None,
                 db: Session = Depends(get_db),
                 _user: User = Depends(get_current_user)):
    if start_date and end_date and start_date > end_date:
        raise HTTPException(422, "start_date must be on or before end_date")
    start = start_date or date.today() - timedelta(days=days - 1)
    end = end_date or date.today()
    if (end - start).days > 365:
        raise HTTPException(422, "Date range cannot exceed 366 days")
    cutoff = datetime.combine(start, time.min)
    until = datetime.combine(end + timedelta(days=1), time.min)
    events = db.query(SecurityEvent).filter(
        SecurityEvent.timestamp >= cutoff,
        SecurityEvent.timestamp < until,
    ).all()
    totals = Counter(event.timestamp.date().isoformat() for event in events)
    successful = Counter(event.timestamp.date().isoformat() for event in events
                         if event.login_status == "Success")
    failed = Counter(event.timestamp.date().isoformat() for event in events
                     if event.login_status == "Failed")
    return [
        {"date": (start + timedelta(days=offset)).isoformat(),
         "events": totals[(start + timedelta(days=offset)).isoformat()],
         "successful": successful[(start + timedelta(days=offset)).isoformat()],
         "failed": failed[(start + timedelta(days=offset)).isoformat()]}
        for offset in range((end - start).days + 1)
    ]


@router.get("/severity-distribution")
def severity_distribution(start_date: date | None = None, end_date: date | None = None,
                         db: Session = Depends(get_db),
                         _user: User = Depends(get_current_user)):
    query = db.query(Alert.severity, func.count(Alert.id))
    if start_date:
        query = query.filter(Alert.created_at >= datetime.combine(start_date, time.min))
    if end_date:
        query = query.filter(Alert.created_at < datetime.combine(end_date + timedelta(days=1), time.min))
    rows = query.group_by(Alert.severity).all()
    return [{"severity": severity or "Informational", "count": count} for severity, count in rows]


@router.get("/top-ips")
def top_ips(start_date: date | None = None, end_date: date | None = None,
            db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    query = db.query(SecurityEvent.source_ip, func.count(SecurityEvent.id)).filter(
        SecurityEvent.source_ip.isnot(None)
    )
    if start_date:
        query = query.filter(SecurityEvent.timestamp >= datetime.combine(start_date, time.min))
    if end_date:
        query = query.filter(SecurityEvent.timestamp < datetime.combine(end_date + timedelta(days=1), time.min))
    rows = query.group_by(SecurityEvent.source_ip).order_by(func.count(SecurityEvent.id).desc()).limit(10).all()
    return [{"source_ip": ip, "count": count} for ip, count in rows]


@router.get("/analytics")
def analytics(db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    failed_users = db.query(SecurityEvent.username, func.count(SecurityEvent.id)).filter(
        SecurityEvent.login_status == "Failed",
        SecurityEvent.username.isnot(None),
    ).group_by(SecurityEvent.username).order_by(func.count(SecurityEvent.id).desc()).limit(10).all()
    incident_counts = db.query(Incident.status, func.count(Incident.id)).group_by(Incident.status).all()
    return {
        "top_failed_usernames": [
            {"username": username, "count": count} for username, count in failed_users
        ],
        "incident_resolution": [
            {"status": status, "count": count} for status, count in incident_counts
        ],
    }
