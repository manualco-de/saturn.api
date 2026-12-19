from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import cli
from tests.checks.test_admin_checks_api import add_user


@pytest.fixture(autouse=True)
def cli_uses_test_session(monkeypatch: pytest.MonkeyPatch, db_session: AsyncSession) -> None:
    @asynccontextmanager
    async def test_session() -> AsyncIterator[AsyncSession]:
        yield db_session

    monkeypatch.setattr(cli, "session_factory", test_session)


async def test_make_admin_sets_is_admin_for_an_existing_email(db_session: AsyncSession) -> None:
    user = await add_user(db_session, "member@example.com", is_admin=False)

    exit_code = await cli.make_admin("member@example.com")

    await db_session.refresh(user)
    assert exit_code == 0
    assert user.is_admin is True


async def test_make_admin_fails_for_an_unknown_email(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = await cli.make_admin("nobody@example.com")

    assert exit_code == 1
    assert "nobody@example.com" in capsys.readouterr().err
