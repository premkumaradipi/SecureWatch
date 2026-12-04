from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import AuditLog, Setting, User
from ..utils.security import get_current_user, require_admin


class DetectionSettings(BaseModel):
    failed_count: int = Field(ge=2, le=100)
    failed_window_minutes: int = Field(ge=1, le=1440)
    sequence_window_minutes: int = Field(ge=1, le=1440)


class TrustedIPs(BaseModel):
    ips: list[str] = []


router = APIRouter(prefix="/api/settings", tags=["Settings"])


def upsert(db: Session, key: str, value: dict):
    setting = db.query(Setting).filter(Setting.key == key).first()
    if setting:
        setting.value = value
    else:
        db.add(Setting(key=key, value=value))


@router.get("")
def get_settings(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    thresholds = db.query(Setting).filter(Setting.key == "detection_thresholds").first()
    trusted = db.query(Setting).filter(Setting.key == "trusted_ips").first()
    return {
        "profile": {"id": current_user.id, "name": current_user.name,
                    "email": current_user.email, "role": current_user.role},
        "detection": thresholds.value if thresholds else {
            "failed_count": 5, "failed_window_minutes": 5, "sequence_window_minutes": 30},
        "trusted_ips": trusted.value.get("ips", []) if trusted else ["127.0.0.1", "::1"],
    }


@router.patch("/detection-rules")
def detection_rules(payload: DetectionSettings, db: Session = Depends(get_db),
                   current_user: User = Depends(require_admin)):
    upsert(db, "detection_thresholds", payload.model_dump())
    db.add(AuditLog(user_id=current_user.id, action="updated detection thresholds",
                    entity_type="setting", entity_id=None))
    db.commit()
    return payload.model_dump()


@router.patch("/trusted-ips")
def trusted_ips(payload: TrustedIPs, db: Session = Depends(get_db),
                current_user: User = Depends(require_admin)):
    upsert(db, "trusted_ips", {"ips": payload.ips})
    db.add(AuditLog(user_id=current_user.id, action="updated trusted IP list",
                    entity_type="setting", entity_id=None))
    db.commit()
    return {"ips": payload.ips}
