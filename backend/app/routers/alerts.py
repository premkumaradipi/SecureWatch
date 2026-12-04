from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Alert, AuditLog, User
from ..schemas.alert import AlertStatusUpdate
from ..utils.security import get_current_user


router = APIRouter(prefix="/api/alerts", tags=["Alerts"])


@router.get("")
def list_alerts(page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=200),
                search: str | None = None, severity: str | None = None, status: str | None = None,
                db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    query = db.query(Alert)
    if search:
        query = query.filter(Alert.title.ilike(f"%{search}%") | Alert.username.ilike(f"%{search}%"))
    if severity:
        query = query.filter(Alert.severity == severity)
    if status:
        query = query.filter(Alert.status == status)
    total = query.count()
    items = query.order_by(Alert.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {"items": items, "total": total, "page": page, "page_size": page_size}


@router.get("/{alert_id}")
def alert_detail(alert_id: int, db: Session = Depends(get_db),
                 _user: User = Depends(get_current_user)):
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found")
    return alert


@router.patch("/{alert_id}/status")
def update_status(alert_id: int, payload: AlertStatusUpdate, db: Session = Depends(get_db),
                  current_user: User = Depends(get_current_user)):
    valid = {"New", "Under Investigation", "Resolved", "False Positive"}
    if payload.status not in valid:
        raise HTTPException(400, "Invalid alert status")
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found")
    alert.status = payload.status
    if payload.note:
        notes = list(alert.investigation_notes or [])
        notes.append({"note": payload.note, "timestamp": __import__("datetime").datetime.utcnow().isoformat(),
                      "analyst": current_user.name})
        alert.investigation_notes = notes
    db.add(AuditLog(user_id=current_user.id, action="updated alert status",
                    entity_type="alert", entity_id=alert.id))
    db.commit()
    db.refresh(alert)
    return alert
