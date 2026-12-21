import re
from datetime import timedelta

from httpx import AsyncClient, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.cookies import REFRESH_COOKIE
from app.auth.emails import RESET_PASSWORD_PURPOSE, VERIFY_EMAIL_PURPOSE
from app.core.security import create_signed_token
from tests.auth.test_login import PASSWORD, login, make_user
from tests.fakes.email import FakeEmailSender

NEW_PASSWORD = "another-long-password"


async def forgot(client: AsyncClient, email: str = "owner@example.com") -> Response:
    return await client.post("/api/auth/forgot-password", json={"email": email})


async def reset(client: AsyncClient, token: str, password: str = NEW_PASSWORD) -> Response:
    return await client.post(
        "/api/auth/reset-password", json={"token": token, "password": password}
    )


async def request_token(client: AsyncClient, sender: FakeEmailSender) -> str:
    await forgot(client)
    match = re.search(r"reset-password\?token=(\S+)", sender.messages[-1].body)
    assert match is not None
    return match.group(1)


def assert_invalid_token(response: Response) -> None:
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_token"


async def test_forgot_password_emails_a_link_only_when_the_account_exists(
    client: AsyncClient, sender: FakeEmailSender, db_session: AsyncSession
) -> None:
    await make_user(db_session)

    known = await forgot(client)
    assert len(sender.messages) == 1
    assert "/reset-password?token=" in sender.messages[0].body
    sender.messages.clear()
    unknown = await forgot(client, email="nobody@example.com")

    for response in (known, unknown):
        assert (response.status_code, response.json()) == (202, {"status": "reset_sent"})
    assert sender.messages == []


async def test_reset_changes_the_password_verifies_the_email_and_revokes_sessions(
    client: AsyncClient, sender: FakeEmailSender, db_session: AsyncSession
) -> None:
    user = await make_user(db_session, verified=False)
    old_refresh = (await login(client)).cookies[REFRESH_COOKIE]
    token = await request_token(client, sender)
    client.cookies.clear()

    response = await reset(client, token)

    assert (response.status_code, response.json()) == (200, {"status": "password_reset"})
    assert (await login(client, password=NEW_PASSWORD)).status_code == 200
    assert (await login(client, password=PASSWORD)).status_code == 401
    await db_session.refresh(user)
    assert user.is_email_verified is True
    client.cookies.clear()
    client.cookies.set(REFRESH_COOKIE, old_refresh)
    assert (await client.post("/api/auth/refresh")).status_code == 401


async def test_a_token_works_only_once(
    client: AsyncClient, sender: FakeEmailSender, db_session: AsyncSession
) -> None:
    await make_user(db_session)
    token = await request_token(client, sender)

    first = await reset(client, token)
    second = await reset(client, token, password="yet-another-password")

    assert first.status_code == 200
    assert_invalid_token(second)


async def test_expired_tampered_and_wrong_purpose_tokens_are_rejected(
    client: AsyncClient, sender: FakeEmailSender, db_session: AsyncSession
) -> None:
    await make_user(db_session)
    email = "owner@example.com"
    expired = create_signed_token(RESET_PASSWORD_PURPOSE, email, timedelta(seconds=-1))
    verify_token = create_signed_token(VERIFY_EMAIL_PURPOSE, email, timedelta(hours=1))
    valid = await request_token(client, sender)
    header, payload, signature = valid.split(".")
    tampered = ".".join([header, payload, signature[:-2] + "AA"])
    unknown_user = create_signed_token(
        RESET_PASSWORD_PURPOSE, "nobody@example.com", timedelta(hours=1)
    )

    for token in (expired, tampered, verify_token, unknown_user):
        assert_invalid_token(await reset(client, token))


async def test_a_short_password_is_rejected_and_changes_nothing(
    client: AsyncClient, sender: FakeEmailSender, db_session: AsyncSession
) -> None:
    await make_user(db_session)
    token = await request_token(client, sender)

    response = await reset(client, token, password="short")

    assert response.status_code == 422
    assert (await login(client)).status_code == 200


async def test_a_successful_reset_sends_a_notice(
    client: AsyncClient, sender: FakeEmailSender, db_session: AsyncSession
) -> None:
    await make_user(db_session)
    token = await request_token(client, sender)
    sender.messages.clear()

    await reset(client, token)

    assert [message.to for message in sender.messages] == ["owner@example.com"]
    assert "was changed" in sender.messages[0].subject
