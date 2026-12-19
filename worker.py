"""Worker entry point: claims queued scan jobs and hands them to the runner."""

import asyncio
import logging
import signal
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager, suppress
from datetime import UTC, datetime

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import session_factory
from app.core.dns import DnsResolver
from app.scans import queue
from app.scans.enums import ScanStatus
from app.scans.models import Scan, ScanJob
from app.scans.runner import run_scan

logger = logging.getLogger(__name__)

SCAN_FAILED_MESSAGE = "The scan could not be completed. Please try again later."

type SessionFactory = Callable[[], AbstractAsyncContextManager[AsyncSession]]


async def run_once(
    factory: SessionFactory,
    settings: Settings,
    *,
    resolver: DnsResolver,
    transport: httpx.AsyncBaseTransport | None = None,
) -> bool:
    """Process at most one job. Returns whether there was one."""
    async with factory() as session:
        now = datetime.now(UTC)
        await queue.release_stuck(session, now)
        job = await queue.claim_next(session, settings.worker_id, now)
        await session.commit()
        if job is None:
            return False
        await _process(session, job, settings, resolver, transport)
    return True


async def _process(
    session: AsyncSession,
    job: ScanJob,
    settings: Settings,
    resolver: DnsResolver,
    transport: httpx.AsyncBaseTransport | None,
) -> None:
    try:
        scan = await session.get_one(Scan, job.scan_id)
        await run_scan(session, scan, resolver=resolver, settings=settings, transport=transport)
        await queue.complete(session, job)
    except Exception as error:
        logger.exception("Scan job %s failed", job.id)
        await session.rollback()
        await session.refresh(job)
        await _fail(session, job, error)
    await session.commit()


async def _fail(session: AsyncSession, job: ScanJob, error: Exception) -> None:
    final = await queue.fail(session, job, type(error).__name__, datetime.now(UTC))
    if final:
        scan = await session.get_one(Scan, job.scan_id)
        scan.status = ScanStatus.FAILED
        scan.error = SCAN_FAILED_MESSAGE
        scan.finished_at = datetime.now(UTC)


async def _work_until_stopped(
    settings: Settings, resolver: DnsResolver, stop: asyncio.Event
) -> None:
    while not stop.is_set():
        if await run_once(session_factory, settings, resolver=resolver):
            continue
        with suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), settings.worker_poll_seconds)


async def main() -> None:
    settings = get_settings()
    resolver = DnsResolver(settings.dns_timeout_seconds)
    stop = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)
    logger.info("Worker %s started", settings.worker_id)
    await asyncio.gather(
        *(_work_until_stopped(settings, resolver, stop) for _ in range(settings.worker_concurrency))
    )
    logger.info("Worker %s stopped", settings.worker_id)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(main())
