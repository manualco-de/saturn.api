from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

import yaml
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.checks.definitions import CheckDocument
from app.checks.enums import CheckKind, CheckStatus
from app.checks.models import Check
from app.core.errors import AppError

_DOCUMENT_FIELDS = (
    "title",
    "category",
    "tier",
    "severity",
    "explanation",
    "fix_prompt",
    "definition",
)


class ChecklistError(Exception):
    """Every problem found in a checklist, keyed `<key or #index>.<field>`."""

    def __init__(self, errors: dict[str, str]) -> None:
        super().__init__("; ".join(f"{where}: {message}" for where, message in errors.items()))
        self.errors = errors


@dataclass
class ImportResult:
    created: list[str] = field(default_factory=list)
    updated: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)


def parse_checklist(text: str) -> list[CheckDocument]:
    try:
        entries = yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise ChecklistError({"yaml": f"invalid YAML: {error}"}) from error
    if not isinstance(entries, list):
        raise ChecklistError({"yaml": "a checklist must be a list of checks"})

    errors: dict[str, str] = {}
    documents: list[CheckDocument] = []
    seen_keys: set[str] = set()
    for index, entry in enumerate(entries):
        where = _entry_name(entry, index)
        try:
            document = CheckDocument.model_validate(entry)
        except ValidationError as error:
            for problem in error.errors():
                location = ".".join(str(part) for part in problem["loc"]) or "entry"
                errors.setdefault(f"{where}.{location}", problem["msg"])
            continue
        if document.key in seen_keys:
            errors[f"{document.key}.key"] = "duplicate key"
        seen_keys.add(document.key)
        documents.append(document)
    if errors:
        raise ChecklistError(errors)
    return documents


def _entry_name(entry: Any, index: int) -> str:
    key = entry.get("key") if isinstance(entry, dict) else None
    return key if isinstance(key, str) and key else f"#{index}"


async def import_checklist(session: AsyncSession, documents: list[CheckDocument]) -> ImportResult:
    """Create or update checks. Nothing is saved when any document is rejected."""
    existing = await _checks_by_key(session, [document.key for document in documents])
    errors = {
        f"{document.key}.key": "key belongs to a code check"
        for document in documents
        if document.key in existing and existing[document.key].kind != CheckKind.RULE
    }
    if errors:
        raise ChecklistError(errors)

    result = ImportResult()
    for document in documents:
        row = existing.get(document.key)
        values = document.model_dump(mode="json", include=set(_DOCUMENT_FIELDS))
        if row is None:
            session.add(
                Check(
                    key=document.key,
                    kind=CheckKind.RULE,
                    status=CheckStatus.DRAFT,
                    version=1,
                    **values,
                )
            )
            result.created.append(document.key)
        elif any(getattr(row, name) != value for name, value in values.items()):
            for name, value in values.items():
                setattr(row, name, value)
            row.version += 1
            result.updated.append(document.key)
        else:
            result.unchanged.append(document.key)
    await session.commit()
    return result


async def export_checklist(session: AsyncSession) -> dict[str, str]:
    """One YAML text per category, in the format `parse_checklist` reads."""
    rows = await session.scalars(
        select(Check).where(Check.kind == CheckKind.RULE).order_by(Check.key)
    )
    entries_by_category: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        entry = {"key": row.key, **{name: getattr(row, name) for name in _DOCUMENT_FIELDS}}
        entries_by_category[row.category].append(entry)
    return {
        category: yaml.safe_dump(entries, sort_keys=False, allow_unicode=True)
        for category, entries in entries_by_category.items()
    }


async def _checks_by_key(session: AsyncSession, keys: list[str]) -> dict[str, Check]:
    rows = await session.scalars(select(Check).where(Check.key.in_(keys)))
    return {row.key: row for row in rows}


async def list_checks(session: AsyncSession) -> list[Check]:
    rows = await session.scalars(select(Check).order_by(Check.category, Check.key))
    return list(rows)


async def update_check(session: AsyncSession, key: str, changes: dict[str, Any]) -> Check:
    """Apply admin edits. `version` and `updated_at` move only when a value really changes."""
    check = await session.scalar(select(Check).where(Check.key == key))
    if check is None:
        raise AppError(404, "check_not_found", "Check not found.")
    changed = {name: value for name, value in changes.items() if getattr(check, name) != value}
    if changed:
        for name, value in changed.items():
            setattr(check, name, value)
        check.version += 1
        await session.commit()
        await session.refresh(check)
    return check
