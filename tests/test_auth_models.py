import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.models import RefreshToken, User


def make_user(email: str) -> User:
    return User(email=email, password_hash="hash")


async def test_emails_differing_only_in_case_are_duplicates(db_session: AsyncSession) -> None:
    db_session.add(make_user("Owner@Example.com"))
    await db_session.flush()
    db_session.add(make_user("owner@example.com"))

    with pytest.raises(IntegrityError):
        await db_session.flush()


async def test_new_user_defaults_to_unverified_non_admin(db_session: AsyncSession) -> None:
    user = make_user("owner@example.com")
    db_session.add(user)
    await db_session.flush()
    await db_session.refresh(user)

    assert (user.is_email_verified, user.is_admin) == (False, False)


async def test_deleting_a_user_deletes_their_refresh_tokens(db_session: AsyncSession) -> None:
    user = make_user("owner@example.com")
    db_session.add(user)
    await db_session.flush()
    db_session.add(
        RefreshToken(
            user_id=user.id,
            family_id=uuid.uuid4(),
            token_hash="abc",
            expires_at=datetime.now(UTC) + timedelta(days=30),
        )
    )
    await db_session.flush()

    await db_session.delete(user)
    await db_session.flush()

    count = await db_session.scalar(select(func.count()).select_from(RefreshToken))
    assert count == 0
