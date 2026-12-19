import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated

import pytest
from fastapi import Depends, FastAPI
from httpx import AsyncClient, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.cookies import ACCESS_COOKIE, REFRESH_COOKIE
from app.auth.models import RefreshToken, User
from app.core.config import get_settings
from app.core.deps import current_verified_user
from app.core.security import create_access_token, hash_password

PASSWORD = "a-long-enough-password"


async def make_user(session: AsyncSession, verified: bool = True) -> User:
    user = User(
        email="owner@example.com", password_hash=hash_password(PASSWORD), is_email_verified=verified
    )
    session.add(user)
    await session.commit()
    return user


async def login(
    client: AsyncClient, email: str = "owner@example.com", password: str = PASSWORD
) -> Response:
    return await client.post("/api/auth/login", json={"email": email, "password": password})


def access_cookie(user: User, session_id: uuid.UUID | None = None) -> dict[str, str]:
    token = create_access_token(user.id, session_id or uuid.uuid4())
    return {"Cookie": f"{ACCESS_COOKIE}={token}"}


async def test_login_returns_the_user_and_sets_both_cookies(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = await make_user(db_session)

    response = await login(client)

    assert response.status_code == 200
    assert response.json()["id"] == str(user.id)
    assert response.json()["email"] == "owner@example.com"
    assert set(response.json()) == {"id", "email", "is_email_verified", "is_admin", "created_at"}
    cookies = {h.split("=", 1)[0]: h for h in response.headers.get_list("set-cookie")}
    for name, path in ((ACCESS_COOKIE, "/api"), (REFRESH_COOKIE, "/api/auth/refresh")):
        header = cookies[name]
        assert f"Path={path}" in header
        assert "HttpOnly" in header
        assert "Secure" in header
        assert "SameSite=lax" in header
    token = await db_session.scalar(select(RefreshToken))
    assert token is not None
    assert token.user_id == user.id


async def test_wrong_password_and_unknown_email_look_identical(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await make_user(db_session)

    wrong_password = await login(client, password="not-the-password")
    unknown_email = await login(client, email="nobody@example.com")

    assert wrong_password.status_code == unknown_email.status_code == 401
    assert wrong_password.json() == unknown_email.json()
    assert wrong_password.json()["error"]["code"] == "invalid_credentials"


async def test_me_returns_the_user_with_a_valid_cookie(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = await make_user(db_session)

    response = await client.get("/api/auth/me", headers=access_cookie(user))

    assert response.status_code == 200
    assert response.json()["email"] == "owner@example.com"


@pytest.mark.parametrize(
    "make_cookies",
    [
        lambda user: {},
        lambda user: {"Cookie": access_cookie(user)["Cookie"] + "x"},
        lambda user: {"Cookie": f"{ACCESS_COOKIE}=not-a-token"},
    ],
    ids=["missing", "tampered", "garbage"],
)
async def test_me_rejects_a_missing_or_bad_cookie(
    client: AsyncClient, db_session: AsyncSession, make_cookies: Callable[[User], dict[str, str]]
) -> None:
    user = await make_user(db_session)

    response = await client.get("/api/auth/me", headers=make_cookies(user))

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "not_authenticated"


async def test_me_rejects_an_expired_token(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await make_user(db_session)
    monkeypatch.setenv("ACCESS_TOKEN_MINUTES", "-1")
    get_settings.cache_clear()
    cookies = access_cookie(user)

    response = await client.get("/api/auth/me", headers=cookies)

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "not_authenticated"


async def test_me_rejects_a_token_for_a_deleted_user(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = await make_user(db_session)
    cookies = access_cookie(user)
    await db_session.delete(user)
    await db_session.commit()

    response = await client.get("/api/auth/me", headers=cookies)

    assert response.status_code == 401


async def test_logout_revokes_only_the_sessions_family_and_clears_cookies(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = await make_user(db_session)
    session_id, other_id = uuid.uuid4(), uuid.uuid4()
    expires_at = datetime.now(UTC) + timedelta(days=1)
    for family_id in (session_id, session_id, other_id):
        db_session.add(
            RefreshToken(
                user_id=user.id,
                family_id=family_id,
                token_hash=uuid.uuid4().hex,
                expires_at=expires_at,
            )
        )
    await db_session.commit()

    response = await client.post("/api/auth/logout", headers=access_cookie(user, session_id))

    assert response.status_code == 204
    cleared = response.headers.get_list("set-cookie")
    assert any(h.startswith(f"{ACCESS_COOKIE}=") and "Max-Age=0" in h for h in cleared)
    assert any(h.startswith(f"{REFRESH_COOKIE}=") and "Max-Age=0" in h for h in cleared)
    tokens = (await db_session.scalars(select(RefreshToken))).all()
    for token in tokens:
        assert (token.revoked_at is not None) == (token.family_id == session_id)


async def test_logout_without_a_session_still_returns_204(client: AsyncClient) -> None:
    response = await client.post("/api/auth/logout")

    assert response.status_code == 204


async def test_current_verified_user_requires_a_verified_email(
    app: FastAPI, client: AsyncClient, db_session: AsyncSession
) -> None:
    @app.get("/api/verified-only")
    async def verified_only(
        user: Annotated[User, Depends(current_verified_user)],
    ) -> dict[str, str]:
        return {"email": user.email}

    user = await make_user(db_session, verified=False)

    blocked = await client.get("/api/verified-only", headers=access_cookie(user))
    user.is_email_verified = True
    await db_session.commit()
    allowed = await client.get("/api/verified-only", headers=access_cookie(user))

    assert blocked.status_code == 403
    assert blocked.json()["error"]["code"] == "email_not_verified"
    assert allowed.status_code == 200
