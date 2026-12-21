import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel

from app.scans.schemas import ScanSummary


class CreateTargetRequest(BaseModel):
    hostname: str
    authority_confirmed: Literal[True]


class VerificationRecord(BaseModel):
    record_type: str
    record_name: str
    record_value: str


class TargetResponse(BaseModel):
    id: uuid.UUID
    hostname: str
    verified: bool
    verified_at: datetime | None
    created_at: datetime
    verification: VerificationRecord
    latest_scan: ScanSummary | None
