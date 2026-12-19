from datetime import UTC, datetime

from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.models import User
from app.checks.enums import Tier
from app.core.config import get_settings
from app.core.errors import AppError
from app.scans import queue
from app.scans.enums import ScanStatus
from app.scans.models import Scan
from app.scans.schemas import ScanDetail, ScanSummary
from app.targets.models import Target

ACTIVE_STATUSES = (ScanStatus.QUEUED, ScanStatus.RUNNING)


def _user_scans(user: User) -> Select[Scan]:
    return select(Scan).join(Target, Scan.target_id == Target.id).where(Target.user_id == user.id)


async def _ensure_can_start(session: AsyncSession, user: User, target: Target) -> None:
    if target.verified_at is None:
        raise AppError(409, "target_not_verified", "Verify this target before scanning it.")
    active = _user_scans(user).where(Scan.status.in_(ACTIVE_STATUSES)).exists()
    if await session.scalar(select(active)):
        raise AppError(409, "scan_in_progress", "Wait for your current scan to finish.")
    limit = get_settings().free_scans_per_month
    if limit is not None and await _scans_this_month(session, user) >= limit:
        raise AppError(429, "monthly_limit_reached", "You have used all your scans this month.")


async def _scans_this_month(session: AsyncSession, user: User) -> int:
    now = datetime.now(UTC)
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    counted = _user_scans(user).where(Scan.created_at >= month_start).subquery()
    return await session.scalar(select(func.count()).select_from(counted)) or 0


async def start_scan(session: AsyncSession, user: User, target: Target) -> Scan:
    await _ensure_can_start(session, user, target)
    scan = Scan(target_id=target.id, tier=Tier.PASSIVE)
    session.add(scan)
    await session.flush()
    await queue.enqueue(session, scan.id)
    await session.commit()
    await session.refresh(scan)
    return scan


async def list_scans(session: AsyncSession, target: Target) -> list[Scan]:
    result = await session.scalars(
        select(Scan).where(Scan.target_id == target.id).order_by(Scan.created_at.desc())
    )
    return list(result)


def to_summary(scan: Scan) -> ScanSummary:
    return ScanSummary.model_validate(scan, from_attributes=True)


async def get_scan_detail(session: AsyncSession, scan: Scan) -> ScanDetail:
    target = await session.get_one(Target, scan.target_id)
    return ScanDetail(
        **to_summary(scan).model_dump(), hostname=target.hostname, error=scan.error, report=None
    )
