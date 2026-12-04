from datetime import datetime
from typing import Any
from pydantic import BaseModel


class AlertResponse(BaseModel):
    id: int
    title: str
    rule_name: str
    severity: str
    username: str | None
    source_ip: str | None
    description: str
    evidence: dict[str, Any]
    status: str
    investigation_notes: list[Any]
    created_at: datetime


class AlertStatusUpdate(BaseModel):
    status: str
    note: str | None = None
