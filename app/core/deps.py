import uuid
from typing import Annotated

from fastapi import Cookie, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.cookies import ACCESS_COOKIE
from app.auth.models import User
from app.core.database import get_session
from app.core.errors import AppError
from app.core.security import AccessClaims, InvalidTokenError, decode_access_token
from app.scans.models import Scan
from app.targets.models import Target

AccessCookie = Annotated[str | None, Cookie(alias=ACCESS_COOKIE)]


def _not_authenticated() -> AppError:
    return AppError(401, "not_authenticated", "You are not signed in.")


async def current_user(
    session: Annotated[AsyncSession, Depends(get_session)], access_token: AccessCookie = None
) -> User:
    if access_token is None:
        raise _not_authenticated()
    try:
        claims = decode_access_token(access_token)
    except InvalidTokenError as error:
        raise _not_authenticated() from error
    user = await session.get(User, claims.user_id)
    if user is None:
        raise _not_authenticated()
    return user


async def current_verified_user(user: Annotated[User, Depends(current_user)]) -> User:
    if not user.is_email_verified:
        raise AppError(403, "email_not_verified", "Verify your email address first.")
    return user


async def require_admin(user: Annotated[User, Depends(current_user)]) -> User:
    if not user.is_admin:
        raise AppError(403, "admin_required", "Only an admin can do this.")
    return user


def optional_session_id(access_token: AccessCookie = None) -> uuid.UUID | None:
    """The login session of the request, or None when there is no valid session."""
    if access_token is None:
        return None
    try:
        claims: AccessClaims = decode_access_token(access_token)
    except InvalidTokenError:
        return None
    return claims.session_id


async def get_owned_target(
    target_id: uuid.UUID,
    user: Annotated[User, Depends(current_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Target:
    """404 for a missing target and for another user's, so ids are never confirmed."""
    target = await session.scalar(
        select(Target).where(Target.id == target_id, Target.user_id == user.id)
    )
    if target is None:
        raise AppError(404, "target_not_found", "Target not found.")
    return target


async def get_owned_scan(
    scan_id: uuid.UUID,
    user: Annotated[User, Depends(current_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Scan:
    """404 for a missing scan and for one on another user's target."""
    scan = await session.scalar(
        select(Scan)
        .join(Target, Scan.target_id == Target.id)
        .where(Scan.id == scan_id, Target.user_id == user.id)
    )
    if scan is None:
        raise AppError(404, "scan_not_found", "Scan not found.")
    return scan
