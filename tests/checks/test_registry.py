import logging
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.checks.models import Check
from app.checks.registry import load_checks
from app.checks.rules.header import HeaderRuleCheck

HEADER_RULE = {"type": "header", "name": "X-Frame-Options", "expect": "present"}


def row(key: str, **overrides: Any) -> Check:
    values: dict[str, Any] = {
        "key": key,
        "title": f"Title of {key}",
        "category": "headers",
        "kind": "rule",
        "tier": "passive",
        "severity": "low",
        "status": "enabled",
        "explanation": "Explanation.",
        "fix_prompt": "Fix {url}.",
        "definition": HEADER_RULE,
        "version": 3,
    }
    return Check(**(values | overrides))


async def test_only_enabled_rows_of_the_tier_load_in_key_order(db_session: AsyncSession) -> None:
    db_session.add_all(
        [
            row("b-enabled"),
            row("a-enabled"),
            row("draft", status="draft"),
            row("disabled", status="disabled"),
            row("verified", tier="verified"),
        ]
    )
    await db_session.flush()

    loaded = await load_checks(db_session, "passive")

    assert [item.key for item in loaded] == ["a-enabled", "b-enabled"]


async def test_a_loaded_check_pairs_the_runnable_check_with_a_row_snapshot(
    db_session: AsyncSession,
) -> None:
    db_session.add(row("missing-x-frame-options", severity="medium"))
    await db_session.flush()

    (item,) = await load_checks(db_session, "passive")

    assert isinstance(item.check, HeaderRuleCheck)
    assert (item.version, item.title, item.category, item.severity) == (
        3,
        "Title of missing-x-frame-options",
        "headers",
        "medium",
    )
    assert (item.explanation, item.fix_prompt) == ("Explanation.", "Fix {url}.")


async def test_a_row_with_an_invalid_definition_is_skipped_and_logged(
    db_session: AsyncSession, caplog: pytest.LogCaptureFixture
) -> None:
    db_session.add_all(
        [row("good"), row("broken", definition={"type": "header", "name": "X", "expect": "nope"})]
    )
    await db_session.flush()

    with caplog.at_level(logging.WARNING, logger="app.checks.registry"):
        loaded = await load_checks(db_session, "passive")

    assert [item.key for item in loaded] == ["good"]
    assert "broken" in caplog.text


async def test_a_code_row_without_a_class_is_skipped_and_logged(
    db_session: AsyncSession, caplog: pytest.LogCaptureFixture
) -> None:
    db_session.add(row("tls-certificate", kind="code", definition=None))
    await db_session.flush()

    with caplog.at_level(logging.WARNING, logger="app.checks.registry"):
        loaded = await load_checks(db_session, "passive")

    assert loaded == []
    assert "tls-certificate" in caplog.text
