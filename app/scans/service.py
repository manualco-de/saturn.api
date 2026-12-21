from collections import Counter
from dataclasses import asdict
from datetime import UTC, datetime

from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.models import User
from app.checks.enums import Category, Severity, Tier
from app.core.config import get_settings
from app.core.errors import AppError
from app.reporting.prompts import combined_fix_prompt
from app.reporting.summary import CATEGORY_LABELS, build_summary
from app.scans import queue
from app.scans.enums import Grade, ScanStatus
from app.scans.models import Finding, Scan
from app.scans.schemas import (
    CategoryScore,
    FindingOut,
    IncompleteCheck,
    Report,
    ScanDetail,
    ScanQuota,
    ScanSummary,
    SummaryOut,
)
from app.targets.blocklist import BLOCKED_MESSAGE, is_blocked
from app.targets.models import Target

ACTIVE_STATUSES = (ScanStatus.QUEUED, ScanStatus.RUNNING)


def _user_scans(user: User) -> Select[Scan]:
    return select(Scan).join(Target, Scan.target_id == Target.id).where(Target.user_id == user.id)


async def _ensure_can_start(session: AsyncSession, user: User, target: Target) -> None:
    if target.verified_at is None:
        raise AppError(409, "target_not_verified", "Verify this target before scanning it.")
    if is_blocked(target.hostname, get_settings().blocked_hostnames):
        raise AppError(409, "hostname_blocked", BLOCKED_MESSAGE)
    active = _user_scans(user).where(Scan.status.in_(ACTIVE_STATUSES)).exists()
    if await session.scalar(select(active)):
        raise AppError(409, "scan_in_progress", "Wait for your current scan to finish.")
    limit = get_settings().free_scans_per_month
    if limit is not None and await _scans_this_month(session, user) >= limit:
        raise AppError(429, "monthly_limit_reached", "You have used all your scans this month.")


def month_bounds(now: datetime) -> tuple[datetime, datetime]:
    """The first instant of the UTC month containing `now`, and of the month after it."""
    start = now.astimezone(UTC).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if start.month == 12:
        return start, start.replace(year=start.year + 1, month=1)
    return start, start.replace(month=start.month + 1)


async def _scans_this_month(session: AsyncSession, user: User) -> int:
    month_start, _ = month_bounds(datetime.now(UTC))
    counted = _user_scans(user).where(Scan.created_at >= month_start).subquery()
    return await session.scalar(select(func.count()).select_from(counted)) or 0


async def get_quota(session: AsyncSession, user: User) -> ScanQuota:
    limit = get_settings().free_scans_per_month
    used = await _scans_this_month(session, user)
    _, resets_at = month_bounds(datetime.now(UTC))
    remaining = None if limit is None else max(limit - used, 0)
    return ScanQuota(limit=limit, used=used, remaining=remaining, resets_at=resets_at)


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


async def _findings(session: AsyncSession, scan: Scan) -> list[FindingOut]:
    rows = await session.scalars(select(Finding).where(Finding.scan_id == scan.id))
    findings = [FindingOut.model_validate(row, from_attributes=True) for row in rows]
    return sorted(findings, key=lambda f: (list(Severity).index(f.severity), f.title))


def _category_scores(scan: Scan) -> dict[Category, int]:
    stored = scan.category_scores or {}
    return {category: stored[category] for category in Category if category in stored}


def _build_report(scan: Scan, hostname: str, findings: list[FindingOut]) -> Report:
    assert scan.score is not None and scan.grade is not None  # set whenever a scan completes
    category_scores = _category_scores(scan)
    summary = build_summary(
        score=scan.score,
        grade=scan.grade,
        category_scores=category_scores,
        checks_total=scan.checks_total,
        checks_passed=scan.checks_passed,
        findings=findings,
    )
    counts = Counter(f.severity for f in findings)
    return Report(
        score=scan.score,
        grade=Grade(scan.grade),
        checks_total=scan.checks_total,
        checks_passed=scan.checks_passed,
        severity_counts={severity: counts[severity] for severity in Severity},
        category_scores=[
            CategoryScore(category=category, label=CATEGORY_LABELS[category], score=value)
            for category, value in category_scores.items()
        ],
        summary=SummaryOut(**asdict(summary)),
        findings=findings,
        incomplete_checks=[IncompleteCheck(**item) for item in scan.incomplete_checks],
        combined_fix_prompt=combined_fix_prompt(hostname, findings),
    )


async def get_scan_detail(session: AsyncSession, scan: Scan) -> ScanDetail:
    target = await session.get_one(Target, scan.target_id)
    report = None
    if scan.status == ScanStatus.COMPLETED:
        report = _build_report(scan, target.hostname, await _findings(session, scan))
    return ScanDetail(
        **to_summary(scan).model_dump(), hostname=target.hostname, error=scan.error, report=report
    )
