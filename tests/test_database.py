from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from alembic import command
from tests.conftest import alembic_config


async def test_session_runs_a_query(db_session: AsyncSession) -> None:
    result = await db_session.execute(text("SELECT 1"))

    assert result.scalar_one() == 1


async def test_citext_extension_exists_after_migrations(db_session: AsyncSession) -> None:
    result = await db_session.execute(text("SELECT 1 FROM pg_extension WHERE extname = 'citext'"))

    assert result.scalar_one() == 1


def test_migrations_downgrade_to_base_and_upgrade_again() -> None:
    command.downgrade(alembic_config(), "base")
    command.upgrade(alembic_config(), "head")


async def test_rows_written_in_one_test_are_written(db_session: AsyncSession) -> None:
    await db_session.execute(text("CREATE TABLE rollback_probe (id integer)"))
    await db_session.execute(text("INSERT INTO rollback_probe VALUES (1)"))
    await db_session.commit()

    result = await db_session.execute(text("SELECT count(*) FROM rollback_probe"))
    assert result.scalar_one() == 1


async def test_rows_from_the_previous_test_are_not_visible(db_session: AsyncSession) -> None:
    result = await db_session.execute(text("SELECT to_regclass('rollback_probe')"))

    assert result.scalar_one() is None
