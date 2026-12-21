import uuid

from pydantic import BaseModel, EmailStr, Field


class PentestEnquiryRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    email: EmailStr
    message: str = Field(min_length=1, max_length=4000)
    company: str | None = Field(default=None, max_length=100)
    hostname: str | None = Field(default=None, max_length=253)
    scan_id: uuid.UUID | None = None


class PentestEnquiryResponse(BaseModel):
    status: str
