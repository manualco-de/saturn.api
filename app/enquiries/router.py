from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.models import User
from app.core.database import get_session
from app.core.deps import optional_user
from app.core.email import EmailSender, get_email_sender
from app.enquiries import service
from app.enquiries.rate_limits import limit_enquiries
from app.enquiries.schemas import PentestEnquiryRequest, PentestEnquiryResponse

router = APIRouter(tags=["enquiries"])


@router.post("/pentest-enquiries", status_code=201, dependencies=[Depends(limit_enquiries)])
async def create_pentest_enquiry(
    body: PentestEnquiryRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
    sender: Annotated[EmailSender, Depends(get_email_sender)],
    user: Annotated[User | None, Depends(optional_user)],
) -> PentestEnquiryResponse:
    await service.submit_enquiry(session, sender, user, body)
    return PentestEnquiryResponse(status="received")
