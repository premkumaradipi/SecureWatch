import csv
import io
import json
from datetime import datetime
from typing import Any


def _first(row: dict[str, Any], *names: str):
    for name in names:
        if name in row and row[name] not in (None, ""):
            return row[name]
    return None


def parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value
    text = str(value or "").strip()
    if not text:
        raise ValueError("Missing timestamp")
    return datetime.fromisoformat(text.replace("Z", "+00:00")).replace(tzinfo=None)


def normalize_row(row: dict[str, Any]) -> dict[str, Any]:
    event_id_value = _first(row, "event_id", "eventId", "EventID", "EventId", "Id")
    try:
        event_id = int(str(event_id_value).strip())
    except (TypeError, ValueError):
        raise ValueError("Invalid event ID")
    if event_id not in (4624, 4625):
        raise ValueError("Unsupported event ID")

    timestamp = parse_timestamp(_first(row, "timestamp", "TimeCreated", "time", "Date"))
    username = _first(row, "username", "User", "AccountName", "TargetUserName")
    source_ip = _first(row, "source_ip", "SourceIP", "IpAddress", "IP", "SourceAddress")
    username = str(username).strip() if username is not None else None
    source_ip = str(source_ip).strip() if source_ip is not None else None
    login_status = "Success" if event_id == 4624 else "Failed"
    event_type = "Successful Logon" if event_id == 4624 else "Failed Logon"
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "username": username,
        "source_ip": source_ip,
        "event_type": event_type,
        "login_status": login_status,
        "severity": "Informational" if event_id == 4624 else "Low",
        "raw_event": dict(row),
    }


def parse_log(content: bytes, filename: str) -> tuple[list[dict[str, Any]], int]:
    text = content.decode("utf-8-sig")
    rows: list[dict[str, Any]] = []
    if filename.lower().endswith(".json"):
        payload = json.loads(text)
        if isinstance(payload, dict):
            rows = payload.get("events", payload.get("records", [payload]))
        elif isinstance(payload, list):
            rows = payload
        else:
            raise ValueError("JSON must contain an array or object")
    else:
        reader = csv.DictReader(io.StringIO(text))
        rows = list(reader)

    normalized: list[dict[str, Any]] = []
    failed = 0
    for row in rows:
        try:
            normalized.append(normalize_row(row))
        except (ValueError, TypeError, KeyError):
            failed += 1
    if not rows:
        raise ValueError("The uploaded file contains no records")
    return normalized, failed
