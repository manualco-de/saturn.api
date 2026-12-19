from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.checks import service
from app.checks.schemas import CheckItem, ChecklistImport, ChecklistImportResult, CheckUpdate
from app.core.database import get_session
from app.core.deps import require_admin
from app.core.errors import AppError

router = APIRouter(prefix="/admin/checks", tags=["admin"], dependencies=[Depends(require_admin)])

Session = Annotated[AsyncSession, Depends(get_session)]


@router.get("")
async def list_checks(session: Session) -> list[CheckItem]:
    return [CheckItem.model_validate(check) for check in await service.list_checks(session)]


@router.post("/import")
async def import_checks(body: ChecklistImport, session: Session) -> ChecklistImportResult:
    try:
        documents = service.parse_checklist(body.yaml)
        result = await service.import_checklist(session, documents)
    except service.ChecklistError as error:
        raise AppError(
            422, "invalid_checklist", "The checklist is not valid.", error.errors
        ) from error
    return ChecklistImportResult.model_validate(result)


@router.patch("/{key}")
async def update_check(key: str, body: CheckUpdate, session: Session) -> CheckItem:
    return CheckItem.model_validate(await service.update_check(session, key, body.changes()))
