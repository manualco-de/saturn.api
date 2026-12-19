from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine
from sqlalchemy.pool import NullPool

from tests.conftest import TEST_DATABASE_URL

GRANTS_SQL = Path("deploy/postgres/grants.sql").read_text()
ROLES = ("saturn_migrator", "saturn_api", "saturn_worker")
APPLICATION_TABLES = (
    "users",
    "refresh_tokens",
    "targets",
    "checks",
    "scans",
    "scan_jobs",
    "findings",
)
PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "DELETE")


async def apply_grants(connection: AsyncConnection) -> None:
    raw = await connection.get_raw_connection()
    await raw.driver_connection.execute(GRANTS_SQL)  # type: ignore[union-attr]


async def privileges_of(connection: AsyncConnection, role: str, table: str) -> set[str]:
    granted = set()
    for privilege in PRIVILEGES:
        result = await connection.execute(
            text("SELECT has_table_privilege(:role, :table, :privilege)"),
            {"role": role, "table": table, "privilege": privilege},
        )
        if result.scalar_one():
            granted.add(privilege)
    return granted


@pytest.fixture
async def connection() -> AsyncIterator[AsyncConnection]:
    engine = create_async_engine(
        TEST_DATABASE_URL, poolclass=NullPool, isolation_level="AUTOCOMMIT"
    )
    async with engine.connect() as connection:
        for role in ROLES:
            await connection.execute(
                text(
                    f"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') "
                    f"THEN CREATE ROLE {role}; END IF; END $$"
                )
            )
        await apply_grants(connection)
        yield connection
    await engine.dispose()


async def test_worker_has_no_privilege_on_users_or_refresh_tokens(
    connection: AsyncConnection,
) -> None:
    assert await privileges_of(connection, "saturn_worker", "users") == set()
    assert await privileges_of(connection, "saturn_worker", "refresh_tokens") == set()


async def test_worker_has_only_the_privileges_it_needs(connection: AsyncConnection) -> None:
    assert await privileges_of(connection, "saturn_worker", "checks") == {"SELECT"}
    assert await privileges_of(connection, "saturn_worker", "targets") == {"SELECT"}
    assert await privileges_of(connection, "saturn_worker", "scans") == {"SELECT", "UPDATE"}
    assert await privileges_of(connection, "saturn_worker", "scan_jobs") == {"SELECT", "UPDATE"}
    assert await privileges_of(connection, "saturn_worker", "findings") == {"INSERT"}


async def test_worker_cannot_delete_from_any_table(connection: AsyncConnection) -> None:
    for table in APPLICATION_TABLES:
        assert "DELETE" not in await privileges_of(connection, "saturn_worker", table)


@pytest.mark.parametrize("table", APPLICATION_TABLES)
async def test_api_has_full_access_to_every_application_table(
    connection: AsyncConnection, table: str
) -> None:
    assert await privileges_of(connection, "saturn_api", table) == set(PRIVILEGES)


async def test_applying_grants_twice_succeeds(connection: AsyncConnection) -> None:
    await apply_grants(connection)
    await apply_grants(connection)

    assert await privileges_of(connection, "saturn_worker", "users") == set()
