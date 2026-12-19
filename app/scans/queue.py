from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.scans.enums import JobStatus
from app.scans.models import ScanJob

RETRY_DELAY_PER_ATTEMPT = timedelta(seconds=30)
STUCK_GRACE = timedelta(seconds=60)


async def enqueue(session: AsyncSession, scan_id: UUID) -> ScanJob:
    job = ScanJob(scan_id=scan_id)
    session.add(job)
    await session.flush()
    return job


async def claim_next(session: AsyncSession, worker_id: str, now: datetime) -> ScanJob | None:
    """Lock the oldest due pending job. Concurrent workers skip rows another one holds."""
    query = (
        select(ScanJob)
        .where(ScanJob.status == JobStatus.PENDING, ScanJob.run_after <= now)
        .order_by(ScanJob.created_at)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    job = (await session.execute(query)).scalar_one_or_none()
    if job is None:
        return None
    job.status = JobStatus.RUNNING
    job.locked_at = now
    job.locked_by = worker_id
    job.attempts += 1
    await session.flush()
    return job


async def complete(session: AsyncSession, job: ScanJob) -> None:
    job.status = JobStatus.DONE
    _clear_lock(job)
    await session.flush()


async def fail(session: AsyncSession, job: ScanJob, error: str, now: datetime) -> bool:
    """Retry later with a growing delay. Returns True when attempts are used up."""
    job.last_error = error
    final = _give_up_or_retry(job, now)
    await session.flush()
    return final


async def release_stuck(session: AsyncSession, now: datetime) -> int:
    """Free running jobs whose worker went silent for longer than a scan can take."""
    limit = timedelta(seconds=get_settings().scan_total_seconds) + STUCK_GRACE
    query = (
        select(ScanJob)
        .where(ScanJob.status == JobStatus.RUNNING, ScanJob.locked_at < now - limit)
        .with_for_update(skip_locked=True)
    )
    jobs = (await session.execute(query)).scalars().all()
    for job in jobs:
        _give_up_or_retry(job, now)
    await session.flush()
    return len(jobs)


def _give_up_or_retry(job: ScanJob, now: datetime) -> bool:
    _clear_lock(job)
    if job.attempts >= get_settings().job_max_attempts:
        job.status = JobStatus.FAILED
        return True
    job.status = JobStatus.PENDING
    job.run_after = now + RETRY_DELAY_PER_ATTEMPT * job.attempts
    return False


def _clear_lock(job: ScanJob) -> None:
    job.locked_at = None
    job.locked_by = None
