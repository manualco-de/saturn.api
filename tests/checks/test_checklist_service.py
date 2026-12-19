import pytest
import yaml
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.checks.enums import CheckStatus
from app.checks.models import Check
from app.checks.service import (
    ChecklistError,
    export_checklist,
    import_checklist,
    parse_checklist,
)


def entry(key: str, **overrides: object) -> dict[str, object]:
    return {
        "key": key,
        "title": f"Title of {key}",
        "category": "headers",
        "tier": "passive",
        "severity": "low",
        "explanation": "Explanation.",
        "fix_prompt": "Fix {url}.",
        "definition": {"type": "header", "name": "X-Test", "expect": "present"},
    } | overrides


def checklist_text(*entries: dict[str, object]) -> str:
    return yaml.safe_dump(list(entries), sort_keys=False)


TWO_CHECKS = checklist_text(entry("first-check"), entry("second-check", category="tls"))


async def stored(session: AsyncSession, key: str) -> Check:
    return (await session.scalars(select(Check).where(Check.key == key))).one()


async def test_new_checks_are_created_as_draft_version_one(db_session: AsyncSession) -> None:
    result = await import_checklist(db_session, parse_checklist(TWO_CHECKS))

    assert result.created == ["first-check", "second-check"]
    for key in result.created:
        check = await stored(db_session, key)
        assert (check.status, check.version, check.kind) == ("draft", 1, "rule")


async def test_reimporting_the_same_text_changes_nothing(db_session: AsyncSession) -> None:
    await import_checklist(db_session, parse_checklist(TWO_CHECKS))

    result = await import_checklist(db_session, parse_checklist(TWO_CHECKS))

    assert result.unchanged == ["first-check", "second-check"]
    assert result.created == result.updated == []
    assert (await stored(db_session, "first-check")).version == 1


async def test_a_changed_check_is_updated_and_keeps_its_status(db_session: AsyncSession) -> None:
    await import_checklist(db_session, parse_checklist(TWO_CHECKS))
    (await stored(db_session, "first-check")).status = CheckStatus.ENABLED
    changed = checklist_text(
        entry("first-check", explanation="New words."), entry("second-check", category="tls")
    )

    result = await import_checklist(db_session, parse_checklist(changed))

    check = await stored(db_session, "first-check")
    assert result.updated == ["first-check"]
    assert result.unchanged == ["second-check"]
    assert (check.explanation, check.version, check.status) == ("New words.", 2, "enabled")


async def test_a_code_check_key_is_rejected_and_nothing_is_saved(db_session: AsyncSession) -> None:
    db_session.add(
        Check(**{**entry("code-check"), "kind": "code", "status": "enabled", "definition": None})
    )
    await db_session.flush()
    text = checklist_text(entry("new-check"), entry("code-check"))

    with pytest.raises(ChecklistError) as raised:
        await import_checklist(db_session, parse_checklist(text))

    assert list(raised.value.errors) == ["code-check.key"]
    assert (await db_session.scalars(select(Check).where(Check.key == "new-check"))).first() is None


def test_an_invalid_entry_is_reported_by_key_and_field() -> None:
    text = checklist_text(entry("good-check"), entry("bad-check", severity="huge"))

    with pytest.raises(ChecklistError) as raised:
        parse_checklist(text)

    assert list(raised.value.errors) == ["bad-check.severity"]


def test_an_entry_without_a_key_is_reported_by_index() -> None:
    broken = entry("x")
    del broken["key"]

    with pytest.raises(ChecklistError) as raised:
        parse_checklist(checklist_text(entry("good-check"), broken))

    assert list(raised.value.errors) == ["#1.key"]


def test_a_definition_error_names_the_nested_field() -> None:
    bad = entry("bad-check", definition={"type": "header", "name": "X", "expect": "matches"})

    with pytest.raises(ChecklistError) as raised:
        parse_checklist(checklist_text(bad))

    assert list(raised.value.errors) == ["bad-check.definition.header"]


def test_duplicate_keys_are_reported() -> None:
    with pytest.raises(ChecklistError) as raised:
        parse_checklist(checklist_text(entry("same-key"), entry("same-key")))

    assert "same-key.key" in raised.value.errors


@pytest.mark.parametrize("text", ["key: [unclosed", "key: value"])
def test_invalid_yaml_and_non_lists_are_reported(text: str) -> None:
    with pytest.raises(ChecklistError):
        parse_checklist(text)


async def test_export_then_import_changes_nothing(db_session: AsyncSession) -> None:
    await import_checklist(db_session, parse_checklist(TWO_CHECKS))

    exported = await export_checklist(db_session)
    result = await import_checklist(
        db_session, [doc for text in exported.values() for doc in parse_checklist(text)]
    )

    assert set(exported) == {"headers", "tls"}
    assert result.unchanged == ["first-check", "second-check"]
    assert "status" not in exported["headers"]
