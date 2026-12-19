import uuid
from datetime import datetime

from pydantic import BaseModel


class CreateTargetRequest(BaseModel):
    hostname: str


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
