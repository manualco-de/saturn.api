import logging
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.models import User
from app.core.config import get_settings
from app.core.email import EmailSender
from app.enquiries.emails import enquiry_email
from app.enquiries.models import PentestEnquiry
from app.enquiries.schemas import PentestEnquiryRequest
from app.scans.models import Scan
from app.targets.models import Target

logger = logging.getLogger(__name__)


async def _owned_scan_id(
    session: AsyncSession, user: User | None, scan_id: uuid.UUID | None
) -> uuid.UUID | None:
    if user is None or scan_id is None:
        return None
    return await session.scalar(
        select(Scan.id)
        .join(Target, Scan.target_id == Target.id)
        .where(Scan.id == scan_id, Target.user_id == user.id)
    )


async def submit_enquiry(
    session: AsyncSession, sender: EmailSender, user: User | None, request: PentestEnquiryRequest
) -> None:
    """Stored first so the enquiry survives a failed email. A foreign scan is dropped silently."""
    enquiry = PentestEnquiry(
        user_id=user.id if user else None,
        scan_id=await _owned_scan_id(session, user, request.scan_id),
        name=request.name,
        email=request.email,
        company=request.company,
        hostname=request.hostname,
        message=request.message,
    )
    session.add(enquiry)
    await session.commit()

    recipient = get_settings().enquiries_email
    if not recipient:
        logger.warning("ENQUIRIES_EMAIL is not set; enquiry %s was not emailed", enquiry.id)
        return
    await sender.send(enquiry_email(recipient, enquiry))
