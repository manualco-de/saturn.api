from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.models import User
from app.core.database import get_session
from app.core.deps import current_user, current_verified_user, get_owned_scan, get_owned_target
from app.scans import service
from app.scans.models import Scan
from app.scans.schemas import ScanDetail, ScanQuota, ScanSummary
from app.targets.models import Target

router = APIRouter(tags=["scans"])

Session = Annotated[AsyncSession, Depends(get_session)]
CurrentUser = Annotated[User, Depends(current_user)]
VerifiedUser = Annotated[User, Depends(current_verified_user)]
OwnedTarget = Annotated[Target, Depends(get_owned_target)]
OwnedScan = Annotated[Scan, Depends(get_owned_scan)]


@router.post("/targets/{target_id}/scans", status_code=201)
async def start_scan(session: Session, user: VerifiedUser, target: OwnedTarget) -> ScanSummary:
    return service.to_summary(await service.start_scan(session, user, target))


@router.get("/targets/{target_id}/scans")
async def list_scans(session: Session, target: OwnedTarget) -> list[ScanSummary]:
    return [service.to_summary(scan) for scan in await service.list_scans(session, target)]


@router.get("/scans/{scan_id}")
async def get_scan(session: Session, scan: OwnedScan) -> ScanDetail:
    return await service.get_scan_detail(session, scan)


@router.get("/scan-quota")
async def get_scan_quota(session: Session, user: CurrentUser) -> ScanQuota:
    return await service.get_quota(session, user)
