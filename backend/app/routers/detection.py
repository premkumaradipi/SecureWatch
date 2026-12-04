from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import SecurityEvent, User
from ..services.threat_detector import RULES, run_detection
from ..utils.security import get_current_user


router = APIRouter(prefix="/api/detection", tags=["Threat Detection"])


@router.get("/rules")
def rules(_user: User = Depends(get_current_user)):
    return RULES


@router.post("/run")
def run(db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    events = db.query(SecurityEvent).all()
    created = run_detection(db, events)
    db.commit()
    return {"detected_alerts": len(created), "evaluated_events": len(events)}
