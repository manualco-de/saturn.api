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
from app.core.security import create_access_token, decode_access_token, hash_password, hash_token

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
    for name, path in ((ACCESS_COOKIE, "/api"), (REFRESH_COOKIE, "/api/auth")):
        header = cookies[name]
        assert f"Path={path}" in header
        assert "HttpOnly" in header
        assert "SameSite=lax" in header
    token = await db_session.scalar(select(RefreshToken))
    assert token is not None
    assert token.user_id == user.id


@pytest.mark.parametrize("cookie_secure", [True, False])
async def test_secure_flag_follows_the_cookie_secure_setting(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    cookie_secure: bool,
) -> None:
    monkeypatch.setenv("COOKIE_SECURE", str(cookie_secure).lower())
    get_settings.cache_clear()
    await make_user(db_session)

    response = await login(client)

    headers = response.headers.get_list("set-cookie")
    assert len(headers) == 2
    for header in headers:
        assert ("Secure" in header.split("; ")) is cookie_secure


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


async def test_logout_revokes_only_the_tokens_family_and_clears_cookies(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = await make_user(db_session)
    session_id, other_id = uuid.uuid4(), uuid.uuid4()
    await add_refresh_token(db_session, user, "old-token", session_id, revoked=True)
    await add_refresh_token(db_session, user, "session-token", session_id)
    await add_refresh_token(db_session, user, "other-token", other_id)

    response = await client.post("/api/auth/logout", headers=refresh_cookie("session-token"))

    assert response.status_code == 204
    cleared = {h.split("=", 1)[0]: h for h in response.headers.get_list("set-cookie")}
    for name, path in ((ACCESS_COOKIE, "/api"), (REFRESH_COOKIE, "/api/auth")):
        assert "Max-Age=0" in cleared[name]
        assert f"Path={path}" in cleared[name]
    tokens = (await db_session.scalars(select(RefreshToken))).all()
    for token in tokens:
        assert (token.revoked_at is not None) == (token.family_id == session_id)


async def test_logout_with_an_unusable_access_token_still_revokes_the_family(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = await make_user(db_session)
    session_id = uuid.uuid4()
    await add_refresh_token(db_session, user, "session-token", session_id)
    unusable_access = create_access_token(user.id, session_id) + "tampered"
    cookie = f"{ACCESS_COOKIE}={unusable_access}; {REFRESH_COOKIE}=session-token"

    response = await client.post("/api/auth/logout", headers={"Cookie": cookie})
    refreshed = await client.post("/api/auth/refresh", headers=refresh_cookie("session-token"))

    assert response.status_code == 204
    assert refreshed.status_code == 401


async def test_logout_without_a_cookie_still_returns_204(client: AsyncClient) -> None:
    response = await client.post("/api/auth/logout")

    assert response.status_code == 204


async def test_logout_with_an_unknown_token_still_returns_204(client: AsyncClient) -> None:
    response = await client.post("/api/auth/logout", headers=refresh_cookie("unknown-token"))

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


async def add_refresh_token(
    db_session: AsyncSession,
    user: User,
    raw_token: str,
    family_id: uuid.UUID,
    expires_in: timedelta = timedelta(days=1),
    revoked: bool = False,
) -> None:
    now = datetime.now(UTC)
    db_session.add(
        RefreshToken(
            user_id=user.id,
            family_id=family_id,
            token_hash=hash_token(raw_token),
            expires_at=now + expires_in,
            revoked_at=now if revoked else None,
        )
    )
    await db_session.commit()


def refresh_cookie(raw_token: str) -> dict[str, str]:
    return {"Cookie": f"{REFRESH_COOKIE}={raw_token}"}


async def test_refresh_rotates_the_token_within_its_family(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = await make_user(db_session)
    family_id = uuid.uuid4()
    await add_refresh_token(db_session, user, "old-token", family_id)

    response = await client.post("/api/auth/refresh", headers=refresh_cookie("old-token"))

    assert response.status_code == 204
    cookies = {h.split("=", 1)[0] for h in response.headers.get_list("set-cookie")}
    assert cookies == {ACCESS_COOKIE, REFRESH_COOKIE}
    tokens = (await db_session.scalars(select(RefreshToken))).all()
    assert len(tokens) == 2
    assert {t.family_id for t in tokens} == {family_id}
    old = next(t for t in tokens if t.token_hash == hash_token("old-token"))
    new = next(t for t in tokens if t is not old)
    assert old.revoked_at is not None
    assert new.revoked_at is None
    access = next(
        h for h in response.headers.get_list("set-cookie") if h.startswith(f"{ACCESS_COOKIE}=")
    )
    claims = decode_access_token(access.split("=", 1)[1].split(";", 1)[0])
    assert claims.session_id == family_id
    assert claims.user_id == user.id


async def test_reusing_a_rotated_token_revokes_the_whole_family(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = await make_user(db_session)
    other_family = uuid.uuid4()
    await add_refresh_token(db_session, user, "old-token", uuid.uuid4())
    await add_refresh_token(db_session, user, "other-token", other_family)
    await client.post("/api/auth/refresh", headers=refresh_cookie("old-token"))

    replay = await client.post("/api/auth/refresh", headers=refresh_cookie("old-token"))

    assert replay.status_code == 401
    assert replay.json()["error"]["code"] == "invalid_refresh_token"
    db_session.expire_all()
    for token in (await db_session.scalars(select(RefreshToken))).all():
        assert (token.revoked_at is not None) == (token.family_id != other_family)


@pytest.mark.parametrize(
    "cookies",
    [{}, refresh_cookie("unknown-token"), refresh_cookie("expired-token")],
    ids=["missing", "unknown", "expired"],
)
async def test_refresh_rejects_a_missing_unknown_or_expired_token(
    client: AsyncClient, db_session: AsyncSession, cookies: dict[str, str]
) -> None:
    user = await make_user(db_session)
    await add_refresh_token(
        db_session, user, "expired-token", uuid.uuid4(), expires_in=timedelta(seconds=-1)
    )

    response = await client.post("/api/auth/refresh", headers=cookies)

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_refresh_token"


async def test_refresh_fails_after_logout(client: AsyncClient, db_session: AsyncSession) -> None:
    user = await make_user(db_session)
    session_id = uuid.uuid4()
    await add_refresh_token(db_session, user, "session-token", session_id)

    await client.post("/api/auth/logout", headers=refresh_cookie("session-token"))
    response = await client.post("/api/auth/refresh", headers=refresh_cookie("session-token"))

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_refresh_token"
