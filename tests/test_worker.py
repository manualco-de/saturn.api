from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

import worker
from app.auth.models import User
from app.checks.models import Check
from app.core.config import Settings
from app.scans import queue
from app.scans.enums import JobStatus, ScanStatus
from app.scans.models import Scan, ScanJob
from app.targets.models import Target
from tests.fakes.dns import FakeDnsResolver
from worker import SCAN_FAILED_MESSAGE, run_once

RESOLVER = FakeDnsResolver({("example.com", "A"): ["93.184.216.34"]})
SETTINGS = Settings(environment="test")


def factory_for(session: AsyncSession) -> Any:
    @asynccontextmanager
    async def open_session() -> AsyncIterator[AsyncSession]:
        yield session

    return open_session


async def run(session: AsyncSession, transport: httpx.AsyncBaseTransport | None = None) -> bool:
    return await run_once(
        factory_for(session),
        SETTINGS,
        resolver=RESOLVER,  # type: ignore[arg-type]
        transport=transport,
    )


@pytest.fixture
async def queued_scan(db_session: AsyncSession) -> tuple[Scan, ScanJob]:
    user = User(email="owner@example.com", password_hash="hash")
    db_session.add(user)
    await db_session.flush()
    target = Target(user_id=user.id, hostname="example.com", verification_token="token")
    db_session.add(target)
    await db_session.flush()
    scan = Scan(target_id=target.id, tier="passive")
    db_session.add(scan)
    await db_session.flush()
    return scan, await queue.enqueue(db_session, scan.id)


async def test_a_pending_job_runs_the_scan_and_is_marked_done(
    db_session: AsyncSession, queued_scan: tuple[Scan, ScanJob]
) -> None:
    scan, job = queued_scan
    db_session.add(
        Check(
            key="has-hsts",
            title="HSTS",
            category="headers",
            kind="rule",
            tier="passive",
            severity="medium",
            status="enabled",
            explanation="Explanation.",
            fix_prompt="Fix {url}",
            definition={"type": "header", "name": "Strict-Transport-Security", "expect": "present"},
            version=1,
        )
    )
    await db_session.flush()

    processed = await run(db_session, httpx.MockTransport(lambda request: httpx.Response(200)))

    assert processed is True
    assert (job.status, job.locked_by) == (JobStatus.DONE, None)
    assert (scan.status, scan.checks_total, scan.checks_passed) == (ScanStatus.COMPLETED, 1, 0)


async def test_no_pending_job_returns_false_and_changes_nothing(db_session: AsyncSession) -> None:
    assert await run(db_session) is False

    assert list(await db_session.scalars(select(ScanJob))) == []


async def test_a_scan_that_keeps_raising_fails_the_job_and_the_scan_without_a_traceback(
    db_session: AsyncSession,
    queued_scan: tuple[Scan, ScanJob],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan, job = queued_scan

    async def explode(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(worker, "run_scan", explode)

    for _ in range(SETTINGS.job_max_attempts):
        job.run_after = datetime.now(UTC)
        await db_session.flush()
        assert await run(db_session) is True

    assert (job.status, job.attempts) == (JobStatus.FAILED, SETTINGS.job_max_attempts)
    assert scan.status == ScanStatus.FAILED
    assert scan.error == SCAN_FAILED_MESSAGE
    assert "Traceback" not in (scan.error or "")
    assert scan.finished_at is not None
