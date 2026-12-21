import re
from collections.abc import Callable
from datetime import timedelta

import pytest
from fastapi import FastAPI
from httpx import AsyncClient, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.emails import VERIFY_EMAIL_PURPOSE
from app.auth.models import User
from app.core.email import get_email_sender
from app.core.security import create_signed_token, read_signed_token
from tests.fakes.email import FakeEmailSender

PASSWORD = "a-long-enough-password"
TERMS = {"accepted_terms": True, "terms_version": "2026-12"}


@pytest.fixture
def sender(app: FastAPI) -> FakeEmailSender:
    fake = FakeEmailSender()
    app.dependency_overrides[get_email_sender] = lambda: fake
    return fake


async def register(
    client: AsyncClient, email: str = "owner@example.com", password: str = PASSWORD
) -> Response:
    return await client.post(
        "/api/auth/register", json={"email": email, "password": password, **TERMS}
    )


async def user_count(session: AsyncSession) -> int:
    return await session.scalar(select(func.count()).select_from(User)) or 0


async def test_registering_a_new_email_stores_a_hash_and_sends_a_valid_link(
    client: AsyncClient, sender: FakeEmailSender, db_session: AsyncSession
) -> None:
    response = await register(client)

    assert response.status_code == 202
    assert response.json() == {"status": "verification_sent"}
    user = await db_session.scalar(select(User))
    assert user is not None
    assert user.password_hash.startswith("$argon2")
    assert PASSWORD not in user.password_hash
    assert len(sender.messages) == 1
    token = re.search(r"verify-email\?token=(\S+)", sender.messages[0].body)
    assert token is not None
    assert read_signed_token(token.group(1), VERIFY_EMAIL_PURPOSE) == "owner@example.com"


async def test_registering_an_existing_email_looks_identical_and_sends_a_notice(
    client: AsyncClient, sender: FakeEmailSender, db_session: AsyncSession
) -> None:
    first = await register(client)
    second = await register(client, email="Owner@Example.com")

    assert (second.status_code, second.json()) == (first.status_code, first.json())
    assert await user_count(db_session) == 1
    assert sender.messages[1].subject == "You already have a Saturn account"


@pytest.mark.parametrize("password", ["x" * 11, "x" * 129])
async def test_password_length_is_validated(
    client: AsyncClient, sender: FakeEmailSender, password: str
) -> None:
    response = await register(client, password=password)

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
    assert "password" in response.json()["error"]["fields"]


async def test_verifying_sets_the_flag_and_can_be_repeated(
    client: AsyncClient, sender: FakeEmailSender, db_session: AsyncSession
) -> None:
    await register(client)
    token = create_signed_token(VERIFY_EMAIL_PURPOSE, "owner@example.com", timedelta(hours=1))

    for _ in range(2):
        response = await client.post("/api/auth/verify-email", json={"token": token})
        assert (response.status_code, response.json()) == (200, {"status": "verified"})

    user = await db_session.scalar(select(User))
    assert user is not None
    await db_session.refresh(user)
    assert user.is_email_verified is True


@pytest.mark.parametrize(
    "make_token",
    [
        lambda: create_signed_token(VERIFY_EMAIL_PURPOSE, "a@example.com", timedelta(seconds=-1)),
        lambda: (
            create_signed_token(VERIFY_EMAIL_PURPOSE, "a@example.com", timedelta(hours=1)) + "x"
        ),
        lambda: create_signed_token("password_reset", "a@example.com", timedelta(hours=1)),
    ],
    ids=["expired", "tampered", "wrong_purpose"],
)
async def test_bad_tokens_are_rejected(client: AsyncClient, make_token: Callable[[], str]) -> None:
    response = await client.post("/api/auth/verify-email", json={"token": make_token()})

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_token"


async def test_registering_stores_the_accepted_terms(
    client: AsyncClient, sender: FakeEmailSender, db_session: AsyncSession
) -> None:
    await register(client)

    user = await db_session.scalar(select(User))
    assert user is not None
    assert user.terms_version == "2026-12"
    assert user.terms_accepted_at is not None


@pytest.mark.parametrize("terms", [{}, {"accepted_terms": False}], ids=["missing", "false"])
async def test_terms_must_be_accepted(
    client: AsyncClient,
    sender: FakeEmailSender,
    db_session: AsyncSession,
    terms: dict[str, bool],
) -> None:
    response = await client.post(
        "/api/auth/register",
        json={
            "email": "owner@example.com",
            "password": PASSWORD,
            "terms_version": "2026-12",
            **terms,
        },
    )

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
    assert "accepted_terms" in response.json()["error"]["fields"]
    assert await user_count(db_session) == 0


async def test_registering_an_existing_email_keeps_its_terms(
    client: AsyncClient, sender: FakeEmailSender, db_session: AsyncSession
) -> None:
    await register(client)
    user = await db_session.scalar(select(User))
    assert user is not None
    accepted_at = user.terms_accepted_at

    response = await client.post(
        "/api/auth/register",
        json={
            "email": "owner@example.com",
            "password": PASSWORD,
            "accepted_terms": True,
            "terms_version": "other",
        },
    )

    assert response.status_code == 202
    await db_session.refresh(user)
    assert (user.terms_version, user.terms_accepted_at) == ("2026-12", accepted_at)
