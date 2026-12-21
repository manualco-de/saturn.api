import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.emails import (
    PASSWORD_FINGERPRINT_CLAIM,
    RESET_PASSWORD_PURPOSE,
    VERIFY_EMAIL_PURPOSE,
    existing_account_email,
    password_changed_email,
    password_fingerprint,
    password_reset_email,
    verification_email,
)
from app.auth.models import RefreshToken, User
from app.core.config import get_settings
from app.core.email import EmailSender
from app.core.errors import AppError
from app.core.security import (
    InvalidTokenError,
    create_access_token,
    hash_password,
    hash_token,
    new_refresh_token,
    read_signed_claims,
    read_signed_token,
    verify_password,
)

# Verified against when the email is unknown, so both failures take the same time.
_DUMMY_PASSWORD_HASH = hash_password("dummy-password-for-timing")


async def register(
    session: AsyncSession, sender: EmailSender, email: str, password: str, terms_version: str
) -> None:
    """Never reveals whether the email already has an account."""
    existing_id = await session.scalar(select(User.id).where(User.email == email))
    already_registered = existing_id is not None
    if not already_registered:
        session.add(
            User(
                email=email,
                password_hash=hash_password(password),
                terms_accepted_at=datetime.now(UTC),
                terms_version=terms_version,
            )
        )
        try:
            await session.commit()
        except IntegrityError:
            await session.rollback()
            already_registered = True
    if already_registered:
        await sender.send(existing_account_email(email))
    else:
        await sender.send(verification_email(email))


async def resend_verification(session: AsyncSession, sender: EmailSender, email: str) -> None:
    """Never reveals whether the email has an account or is already verified."""
    user = await session.scalar(select(User).where(User.email == email))
    if user is not None and not user.is_email_verified:
        await sender.send(verification_email(email))


async def verify_email(session: AsyncSession, token: str) -> None:
    try:
        email = read_signed_token(token, VERIFY_EMAIL_PURPOSE)
    except InvalidTokenError as error:
        raise AppError(400, "invalid_token", "The link is invalid or has expired.") from error
    await session.execute(update(User).where(User.email == email).values(is_email_verified=True))
    await session.commit()


async def request_password_reset(session: AsyncSession, sender: EmailSender, email: str) -> None:
    """Never reveals whether the email has an account."""
    user = await session.scalar(select(User).where(User.email == email))
    if user is not None:
        await sender.send(password_reset_email(user))


async def reset_password(
    session: AsyncSession, sender: EmailSender, token: str, new_password: str
) -> None:
    user = await _user_for_reset_token(session, token)
    user.password_hash = hash_password(new_password)
    user.is_email_verified = True
    await session.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC))
    )
    await session.commit()
    await sender.send(password_changed_email(user.email))


async def _user_for_reset_token(session: AsyncSession, token: str) -> User:
    try:
        claims = read_signed_claims(token, RESET_PASSWORD_PURPOSE)
    except InvalidTokenError as error:
        raise _invalid_reset_token() from error
    user = await session.scalar(select(User).where(User.email == str(claims["sub"])))
    if user is None or claims.get(PASSWORD_FINGERPRINT_CLAIM) != password_fingerprint(
        user.password_hash
    ):
        raise _invalid_reset_token()
    return user


def _invalid_reset_token() -> AppError:
    return AppError(400, "invalid_token", "The link is invalid or has expired.")


async def authenticate(session: AsyncSession, email: str, password: str) -> User:
    user = await session.scalar(select(User).where(User.email == email))
    password_hash = user.password_hash if user else _DUMMY_PASSWORD_HASH
    password_is_correct = verify_password(password, password_hash)
    if user is None or not password_is_correct:
        raise AppError(401, "invalid_credentials", "The email or password is incorrect.")
    return user


async def login(session: AsyncSession, user: User) -> tuple[str, str]:
    """Start a session. Returns the access token and the raw refresh token."""
    family_id = uuid.uuid4()
    raw_refresh_token, token_hash = new_refresh_token()
    expires_at = datetime.now(UTC) + timedelta(days=get_settings().refresh_token_days)
    session.add(
        RefreshToken(
            user_id=user.id, family_id=family_id, token_hash=token_hash, expires_at=expires_at
        )
    )
    await session.commit()
    return create_access_token(user.id, family_id), raw_refresh_token


async def refresh(session: AsyncSession, raw_refresh_token: str) -> tuple[str, str]:
    """Rotate a refresh token. Returns the new access token and raw refresh token.

    Presenting an already revoked token means it was copied, so the whole family is revoked.
    """
    token = await session.scalar(
        select(RefreshToken)
        .where(RefreshToken.token_hash == hash_token(raw_refresh_token))
        .with_for_update()
    )
    now = datetime.now(UTC)
    if token is None or token.expires_at <= now:
        raise _invalid_refresh_token()
    if token.revoked_at is not None:
        await _revoke_family(session, token.family_id)
        await session.commit()
        raise _invalid_refresh_token()
    token.revoked_at = now
    new_raw_token, new_hash = new_refresh_token()
    session.add(
        RefreshToken(
            user_id=token.user_id,
            family_id=token.family_id,
            token_hash=new_hash,
            expires_at=now + timedelta(days=get_settings().refresh_token_days),
        )
    )
    await session.commit()
    return create_access_token(token.user_id, token.family_id), new_raw_token


async def logout(session: AsyncSession, raw_refresh_token: str) -> None:
    """Revoke the token's whole family. An unknown token is ignored: logout always succeeds."""
    token = await session.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw_refresh_token))
    )
    if token is not None:
        await _revoke_family(session, token.family_id)
        await session.commit()


async def _revoke_family(session: AsyncSession, family_id: uuid.UUID) -> None:
    await session.execute(
        update(RefreshToken)
        .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC))
    )


def _invalid_refresh_token() -> AppError:
    return AppError(401, "invalid_refresh_token", "Your session has expired. Sign in again.")
