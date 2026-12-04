import hashlib
import json
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File
from sqlalchemy.orm import Session

from ..config import MAX_UPLOAD_SIZE
from ..database import get_db
from ..models import ImportRecord, SecurityEvent, User, AuditLog, Alert
from ..services.log_parser import parse_log
from ..services.threat_detector import run_detection
from ..utils.security import get_current_user


router = APIRouter(prefix="/api/uploads", tags=["Uploads"])


@router.post("")
def upload(file: UploadFile = File(...), db: Session = Depends(get_db),
           current_user: User = Depends(get_current_user)):
    if not file.filename or not file.filename.lower().endswith((".csv", ".json")):
        raise HTTPException(400, "Only CSV and JSON files are supported")
    content = file.file.read(MAX_UPLOAD_SIZE + 1)
    if len(content) > MAX_UPLOAD_SIZE:
        raise HTTPException(413, "File exceeds the 10 MB upload limit")
    if not content:
        raise HTTPException(400, "Uploaded file is empty")
    file_hash = hashlib.sha256(content).hexdigest()
    if db.query(ImportRecord).filter(ImportRecord.file_hash == file_hash).first():
        raise HTTPException(409, "Duplicate import: this file was already uploaded")

    try:
        normalized, failed = parse_log(content, file.filename)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(400, f"Invalid log file: {exc}") from exc

    import_record = ImportRecord(filename=file.filename, file_hash=file_hash,
                                 total_events=len(normalized) + failed,
                                 processed_events=0, failed_records=failed,
                                 status="processing", uploaded_by=current_user.id)
    db.add(import_record)
    db.flush()

    for row in normalized:
        db.add(SecurityEvent(import_id=import_record.id, **row))
    db.flush()

    events = db.query(SecurityEvent).filter(SecurityEvent.import_id == import_record.id).all()
    alert_count_before = db.query(Alert).count()
    run_detection(db, events)
    alert_count_after = db.query(Alert).count()
    import_record.processed_events = len(events)
    import_record.status = "completed" if failed == 0 else "partially_completed"
    db.add(AuditLog(user_id=current_user.id, action="uploaded security log",
                    entity_type="import", entity_id=import_record.id))
    db.commit()
    db.refresh(import_record)
    return {"id": import_record.id, "filename": import_record.filename,
            "imported_events": len(events), "failed_records": failed,
            "detected_alerts": alert_count_after - alert_count_before,
            "status": import_record.status}


@router.get("")
def list_uploads(db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    imports = db.query(ImportRecord).order_by(ImportRecord.created_at.desc()).all()
    return [{"id": item.id, "filename": item.filename, "total_events": item.total_events,
             "processed_events": item.processed_events, "failed_records": item.failed_records,
             "status": item.status, "created_at": item.created_at.isoformat()}
            for item in imports]


@router.get("/{import_id}")
def get_upload(import_id: int, db: Session = Depends(get_db),
               _user: User = Depends(get_current_user)):
    item = db.get(ImportRecord, import_id)
    if not item:
        raise HTTPException(404, "Import not found")
    return {"id": item.id, "filename": item.filename, "total_events": item.total_events,
            "processed_events": item.processed_events, "failed_records": item.failed_records,
            "status": item.status, "created_at": item.created_at.isoformat()}
