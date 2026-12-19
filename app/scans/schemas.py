import uuid
from datetime import datetime

from pydantic import BaseModel

from app.checks.enums import Tier
from app.scans.enums import Grade, ScanStatus


class ScanSummary(BaseModel):
    id: uuid.UUID
    target_id: uuid.UUID
    tier: Tier
    status: ScanStatus
    score: int | None
    grade: Grade | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class ScanDetail(ScanSummary):
    hostname: str
    error: str | None
    report: None
