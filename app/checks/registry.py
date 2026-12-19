import logging
import uuid
from dataclasses import dataclass

from pydantic import TypeAdapter, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.checks.base import Check
from app.checks.definitions import RuleDefinition
from app.checks.enums import CheckKind, CheckStatus
from app.checks.models import Check as CheckRow
from app.checks.rules.engine import build_rule_check

logger = logging.getLogger(__name__)

_definition_adapter: TypeAdapter[RuleDefinition] = TypeAdapter(RuleDefinition)


@dataclass(frozen=True)
class LoadedCheck:
    """A runnable check with a snapshot of its row, so a scan is unaffected by later edits."""

    check: Check
    check_id: uuid.UUID
    key: str
    version: int
    title: str
    category: str
    severity: str
    explanation: str
    fix_prompt: str


async def load_checks(session: AsyncSession, tier: str) -> list[LoadedCheck]:
    rows = await session.scalars(
        select(CheckRow)
        .where(CheckRow.status == CheckStatus.ENABLED, CheckRow.tier == tier)
        .order_by(CheckRow.key)
    )
    loaded: list[LoadedCheck] = []
    for row in rows:
        check = _build(row)
        if check is not None:
            loaded.append(_snapshot(row, check))
    return loaded


def _build(row: CheckRow) -> Check | None:
    if row.kind == CheckKind.CODE:
        logger.warning("Skipping check %s: no code check class is registered", row.key)
        return None
    try:
        definition = _definition_adapter.validate_python(row.definition)
    except ValidationError as error:
        logger.warning("Skipping check %s: invalid definition: %s", row.key, error)
        return None
    return build_rule_check(row.key, definition)


def _snapshot(row: CheckRow, check: Check) -> LoadedCheck:
    return LoadedCheck(
        check=check,
        check_id=row.id,
        key=row.key,
        version=row.version,
        title=row.title,
        category=row.category,
        severity=row.severity,
        explanation=row.explanation,
        fix_prompt=row.fix_prompt,
    )
