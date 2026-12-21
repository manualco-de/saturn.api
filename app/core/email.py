import logging
from email.message import EmailMessage as MimeMessage
from typing import Protocol

import aiosmtplib
from pydantic import BaseModel

from app.core.config import get_settings

logger = logging.getLogger(__name__)


class EmailMessage(BaseModel):
    to: str
    subject: str
    body: str
    reply_to: str | None = None


class EmailSender(Protocol):
    async def send(self, message: EmailMessage) -> None: ...


class ConsoleEmailSender:
    async def send(self, message: EmailMessage) -> None:
        logger.info("Email to %s: %s\n%s", message.to, message.subject, message.body)


class SmtpEmailSender:
    async def send(self, message: EmailMessage) -> None:
        settings = get_settings()
        mime = MimeMessage()
        mime["From"] = settings.smtp_from
        mime["To"] = message.to
        mime["Subject"] = message.subject
        if message.reply_to:
            mime["Reply-To"] = message.reply_to
        mime.set_content(message.body)
        await aiosmtplib.send(
            mime,
            hostname=settings.smtp_host,
            port=settings.smtp_port,
            username=settings.smtp_username or None,
            password=settings.smtp_password or None,
            start_tls=settings.smtp_starttls,
        )


def get_email_sender() -> EmailSender:
    if get_settings().email_backend == "smtp":
        return SmtpEmailSender()
    return ConsoleEmailSender()
