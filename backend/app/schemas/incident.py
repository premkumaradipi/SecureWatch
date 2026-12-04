from datetime import datetime
from typing import Any
from pydantic import BaseModel, Field


class IncidentCreate(BaseModel):
    alert_id: int
    assigned_to: int | None = None
    title: str = Field(min_length=3, max_length=255)
    description: str = ""


class IncidentUpdate(BaseModel):
    assigned_to: int | None = None
    status: str | None = None
    description: str | None = None
    investigation_notes: str | None = None


class IncidentNote(BaseModel):
    note: str = Field(min_length=1, max_length=5000)


class IncidentResponse(BaseModel):
    id: int
    alert_id: int
    assigned_to: int | None
    title: str
    description: str
    status: str
    investigation_notes: list[Any]
    created_at: datetime
    updated_at: datetime
