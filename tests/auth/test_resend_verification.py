import re

from httpx import AsyncClient, Response
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.emails import VERIFY_EMAIL_PURPOSE
from app.auth.models import User
from app.core.security import read_signed_token
from tests.auth.test_registration import register
from tests.fakes.email import FakeEmailSender


async def resend(client: AsyncClient, email: str = "owner@example.com") -> Response:
    return await client.post("/api/auth/resend-verification", json={"email": email})


async def test_an_unverified_account_gets_one_email_with_a_valid_link(
    client: AsyncClient, sender: FakeEmailSender
) -> None:
    await register(client)
    sender.messages.clear()

    response = await resend(client)

    assert (response.status_code, response.json()) == (202, {"status": "verification_sent"})
    assert len(sender.messages) == 1
    token = re.search(r"verify-email\?token=(\S+)", sender.messages[0].body)
    assert token is not None
    assert read_signed_token(token.group(1), VERIFY_EMAIL_PURPOSE) == "owner@example.com"


async def test_unknown_and_verified_accounts_look_identical_and_send_nothing(
    client: AsyncClient, sender: FakeEmailSender, db_session: AsyncSession
) -> None:
    await register(client)
    await db_session.execute(update(User).values(is_email_verified=True))
    await db_session.commit()
    sender.messages.clear()

    verified = await resend(client)
    unknown = await resend(client, email="nobody@example.com")

    for response in (verified, unknown):
        assert (response.status_code, response.json()) == (202, {"status": "verification_sent"})
    assert sender.messages == []


async def test_the_fourth_request_for_one_address_is_rate_limited(
    client: AsyncClient, sender: FakeEmailSender
) -> None:
    await register(client)

    statuses = [(await resend(client)).status_code for _ in range(3)]
    blocked = await resend(client)

    assert statuses == [202, 202, 202]
    assert blocked.status_code == 429
    assert blocked.json()["error"]["code"] == "rate_limited"
    assert "retry-after" in blocked.headers


async def test_an_unknown_address_is_limited_the_same_way(
    client: AsyncClient, sender: FakeEmailSender
) -> None:
    for _ in range(3):
        await resend(client, email="nobody@example.com")

    assert (await resend(client, email="nobody@example.com")).status_code == 429
