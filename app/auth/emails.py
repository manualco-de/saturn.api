from datetime import timedelta

from app.auth.models import User
from app.core.config import get_settings
from app.core.email import EmailMessage
from app.core.security import create_signed_token, hash_token

VERIFY_EMAIL_PURPOSE = "verify_email"
RESET_PASSWORD_PURPOSE = "reset_password"
PASSWORD_FINGERPRINT_CLAIM = "pwd"


def password_fingerprint(password_hash: str) -> str:
    """Changes with the password, so a reset token stops working once it has been used."""
    return hash_token(password_hash)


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


def password_reset_email(user: User) -> EmailMessage:
    settings = get_settings()
    token = create_signed_token(
        RESET_PASSWORD_PURPOSE,
        user.email,
        timedelta(minutes=settings.password_reset_token_minutes),
        {PASSWORD_FINGERPRINT_CLAIM: password_fingerprint(user.password_hash)},
    )
    link = f"{settings.public_base_url}/reset-password?token={token}"
    return EmailMessage(
        to=user.email,
        subject="Reset your Saturn password",
        body=(
            f"Reset your password by opening this link:\n\n{link}\n\n"
            "The link works once and expires in one hour. "
            "If you did not ask for it, you can ignore this email.\n"
        ),
    )


def password_changed_email(to: str) -> EmailMessage:
    return EmailMessage(
        to=to,
        subject="Your Saturn password was changed",
        body=(
            "The password for your Saturn account was just changed and you were signed out "
            "everywhere. If this was not you, reset your password again at "
            f"{get_settings().public_base_url}/forgot-password.\n"
        ),
    )
