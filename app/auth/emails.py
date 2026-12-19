from datetime import timedelta

from app.core.config import get_settings
from app.core.email import EmailMessage
from app.core.security import create_signed_token

VERIFY_EMAIL_PURPOSE = "verify_email"


def verification_email(to: str) -> EmailMessage:
    settings = get_settings()
    token = create_signed_token(
        VERIFY_EMAIL_PURPOSE, to, timedelta(hours=settings.email_token_hours)
    )
    link = f"{settings.public_base_url}/verify-email?token={token}"
    return EmailMessage(
        to=to,
        subject="Confirm your Saturn account",
        body=f"Confirm your email address by opening this link:\n\n{link}\n",
    )


def existing_account_email(to: str) -> EmailMessage:
    return EmailMessage(
        to=to,
        subject="You already have a Saturn account",
        body=(
            "Someone tried to register with this email address, but it already has "
            f"a Saturn account. Log in at {get_settings().public_base_url}/login.\n"
        ),
    )
