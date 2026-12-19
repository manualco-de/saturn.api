from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.emails import VERIFY_EMAIL_PURPOSE, existing_account_email, verification_email
from app.auth.models import User
from app.core.email import EmailSender
from app.core.errors import AppError
from app.core.security import InvalidTokenError, hash_password, read_signed_token


async def register(session: AsyncSession, sender: EmailSender, email: str, password: str) -> None:
    """Never reveals whether the email already has an account."""
    existing_id = await session.scalar(select(User.id).where(User.email == email))
    already_registered = existing_id is not None
    if not already_registered:
        session.add(User(email=email, password_hash=hash_password(password)))
        try:
            await session.commit()
        except IntegrityError:
            await session.rollback()
            already_registered = True
    if already_registered:
        await sender.send(existing_account_email(email))
    else:
        await sender.send(verification_email(email))


async def verify_email(session: AsyncSession, token: str) -> None:
    try:
        email = read_signed_token(token, VERIFY_EMAIL_PURPOSE)
    except InvalidTokenError as error:
        raise AppError(400, "invalid_token", "The link is invalid or has expired.") from error
    await session.execute(update(User).where(User.email == email).values(is_email_verified=True))
    await session.commit()
