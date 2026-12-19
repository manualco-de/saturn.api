from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import service
from app.auth.schemas import RegisterRequest, StatusResponse, VerifyEmailRequest
from app.core.database import get_session
from app.core.email import EmailSender, get_email_sender

router = APIRouter(prefix="/auth", tags=["auth"])

Session = Annotated[AsyncSession, Depends(get_session)]
Sender = Annotated[EmailSender, Depends(get_email_sender)]


@router.post("/register", status_code=202)
async def register(body: RegisterRequest, session: Session, sender: Sender) -> StatusResponse:
    await service.register(session, sender, body.email, body.password)
    return StatusResponse(status="verification_sent")


@router.post("/verify-email")
async def verify_email(body: VerifyEmailRequest, session: Session) -> StatusResponse:
    await service.verify_email(session, body.token)
    return StatusResponse(status="verified")
