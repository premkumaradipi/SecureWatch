from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Alert, AuditLog, Incident, IncidentHistory, User
from ..schemas.incident import IncidentCreate, IncidentNote, IncidentUpdate
from ..utils.security import get_current_user


router = APIRouter(prefix="/api/incidents", tags=["Incidents"])


@router.post("")
def create_incident(payload: IncidentCreate, db: Session = Depends(get_db),
                    current_user: User = Depends(get_current_user)):
    alert = db.get(Alert, payload.alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found")
    if db.query(Incident).filter(Incident.alert_id == payload.alert_id).first():
        raise HTTPException(409, "An incident already exists for this alert")
    incident = Incident(alert_id=payload.alert_id, assigned_to=payload.assigned_to,
                        title=payload.title, description=payload.description,
                        status="Open", investigation_notes=[])
    db.add(incident)
    db.flush()
    db.add(IncidentHistory(incident_id=incident.id, from_status=None, to_status="Open",
                           changed_by=current_user.id))
    db.add(AuditLog(user_id=current_user.id, action="created incident",
                    entity_type="incident", entity_id=incident.id))
    db.commit()
    db.refresh(incident)
    return incident


@router.get("")
def list_incidents(db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    return db.query(Incident).order_by(Incident.created_at.desc()).all()


@router.get("/assignees")
def list_assignees(db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    users = db.query(User).order_by(User.name.asc()).all()
    return [{"id": user.id, "name": user.name, "email": user.email, "role": user.role}
            for user in users]


@router.get("/{incident_id}")
def incident_detail(incident_id: int, db: Session = Depends(get_db),
                    _user: User = Depends(get_current_user)):
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(404, "Incident not found")
    history = db.query(IncidentHistory).filter(
        IncidentHistory.incident_id == incident_id
    ).order_by(IncidentHistory.created_at.desc()).all()
    return {"incident": incident, "history": history}


@router.patch("/{incident_id}")
def update_incident(incident_id: int, payload: IncidentUpdate, db: Session = Depends(get_db),
                    current_user: User = Depends(get_current_user)):
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(404, "Incident not found")
    valid = {"Open", "Investigating", "Resolved", "Closed"}
    if payload.status and payload.status not in valid:
        raise HTTPException(400, "Invalid incident status")
    old_status = incident.status
    if payload.assigned_to is not None:
        incident.assigned_to = payload.assigned_to
    if payload.description is not None:
        incident.description = payload.description
    if payload.status:
        incident.status = payload.status
    if payload.investigation_notes:
        notes = list(incident.investigation_notes or [])
        notes.append({"note": payload.investigation_notes,
                      "timestamp": datetime.utcnow().isoformat(),
                      "analyst": current_user.name})
        incident.investigation_notes = notes
    if payload.status and payload.status != old_status:
        db.add(IncidentHistory(incident_id=incident.id, from_status=old_status,
                               to_status=payload.status, changed_by=current_user.id))
    db.add(AuditLog(user_id=current_user.id, action="updated incident",
                    entity_type="incident", entity_id=incident.id))
    db.commit()
    db.refresh(incident)
    return incident


@router.post("/{incident_id}/notes")
def add_note(incident_id: int, payload: IncidentNote, db: Session = Depends(get_db),
             current_user: User = Depends(get_current_user)):
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(404, "Incident not found")
    notes = list(incident.investigation_notes or [])
    notes.append({"note": payload.note, "timestamp": datetime.utcnow().isoformat(),
                  "analyst": current_user.name})
    incident.investigation_notes = notes
    db.commit()
    db.refresh(incident)
    return incident
