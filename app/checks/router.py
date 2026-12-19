from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.checks import service
from app.checks.schemas import CheckItem, CheckUpdate
from app.core.database import get_session
from app.core.deps import require_admin

router = APIRouter(prefix="/admin/checks", tags=["admin"], dependencies=[Depends(require_admin)])

Session = Annotated[AsyncSession, Depends(get_session)]


@router.get("")
async def list_checks(session: Session) -> list[CheckItem]:
    return [CheckItem.model_validate(check) for check in await service.list_checks(session)]


@router.patch("/{key}")
async def update_check(key: str, body: CheckUpdate, session: Session) -> CheckItem:
    return CheckItem.model_validate(await service.update_check(session, key, body.changes()))
