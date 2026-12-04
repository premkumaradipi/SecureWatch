from datetime import datetime
from typing import Any
from pydantic import BaseModel


class EventResponse(BaseModel):
    id: int
    event_id: int
    timestamp: datetime
    username: str | None
    source_ip: str | None
    event_type: str
    login_status: str
    severity: str
    description: str
    raw_event: dict[str, Any]
