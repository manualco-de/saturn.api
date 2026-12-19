import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.checks.models import Check

VALID = {
    "key": "missing-csp",
    "title": "No Content-Security-Policy header",
    "category": "headers",
    "kind": "rule",
    "tier": "passive",
    "severity": "medium",
    "status": "draft",
    "explanation": "Explanation.",
    "fix_prompt": "Fix {url}.",
    "definition": {"type": "header", "name": "Content-Security-Policy", "expect": "present"},
}


async def test_a_valid_check_is_saved_with_version_one(db_session: AsyncSession) -> None:
    check = Check(**VALID)
    db_session.add(check)
    await db_session.flush()
    await db_session.refresh(check)

    assert check.version == 1


@pytest.mark.parametrize("column", ["category", "kind", "tier", "severity", "status"])
async def test_an_unknown_enum_value_is_rejected(db_session: AsyncSession, column: str) -> None:
    db_session.add(Check(**{**VALID, column: "bogus"}))

    with pytest.raises(IntegrityError):
        await db_session.flush()


async def test_keys_are_unique(db_session: AsyncSession) -> None:
    db_session.add(Check(**VALID))
    await db_session.flush()
    db_session.add(Check(**VALID))

    with pytest.raises(IntegrityError):
        await db_session.flush()
