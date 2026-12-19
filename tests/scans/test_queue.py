from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.auth.models import User
from app.scans.models import Scan, ScanJob
from app.scans.queue import claim_next, complete, enqueue, fail, release_stuck
from app.targets.models import Target
from tests.conftest import TEST_DATABASE_URL

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


async def add_job(session: AsyncSession, target: Target, **values: object) -> ScanJob:
    scan = Scan(target_id=target.id, tier="passive")
    session.add(scan)
    await session.flush()
    job = await enqueue(session, scan.id)
    for name, value in values.items():
        setattr(job, name, value)
    await session.flush()
    return job


@pytest.fixture
async def target(db_session: AsyncSession) -> Target:
    user = User(email="owner@example.com", password_hash="hash")
    db_session.add(user)
    await db_session.flush()
    target = Target(user_id=user.id, hostname="example.com", verification_token="token")
    db_session.add(target)
    await db_session.flush()
    return target


async def test_claim_marks_the_job_running_and_locked(
    db_session: AsyncSession, target: Target
) -> None:
    await add_job(db_session, target, run_after=NOW)

    job = await claim_next(db_session, "worker-1", NOW)

    assert job is not None
    assert (job.status, job.attempts, job.locked_by, job.locked_at) == (
        "running",
        1,
        "worker-1",
        NOW,
    )


async def test_a_job_due_in_the_future_is_not_claimed(
    db_session: AsyncSession, target: Target
) -> None:
    await add_job(db_session, target, run_after=NOW + timedelta(seconds=1))

    assert await claim_next(db_session, "worker-1", NOW) is None


async def test_complete_marks_done_and_clears_the_lock(
    db_session: AsyncSession, target: Target
) -> None:
    await add_job(db_session, target, run_after=NOW)
    job = await claim_next(db_session, "worker-1", NOW)
    assert job is not None

    await complete(db_session, job)

    assert (job.status, job.locked_at, job.locked_by) == ("done", None, None)


async def test_fail_retries_with_a_growing_delay_then_gives_up(
    db_session: AsyncSession, target: Target
) -> None:
    await add_job(db_session, target, run_after=NOW)
    outcomes = []
    for _ in range(3):
        job = await claim_next(db_session, "worker-1", NOW)
        assert job is not None
        final = await fail(db_session, job, "boom", NOW)
        outcomes.append((final, job.status, job.run_after, job.last_error))
        job.run_after = NOW

    assert outcomes == [
        (False, "pending", NOW + timedelta(seconds=30), "boom"),
        (False, "pending", NOW + timedelta(seconds=60), "boom"),
        (True, "failed", NOW, "boom"),
    ]


async def test_release_stuck_frees_only_jobs_locked_too_long(
    db_session: AsyncSession, target: Target
) -> None:
    stuck = await add_job(
        db_session,
        target,
        status="running",
        attempts=1,
        locked_at=NOW - timedelta(minutes=7),
        locked_by="w",
    )
    healthy = await add_job(
        db_session,
        target,
        status="running",
        attempts=1,
        locked_at=NOW - timedelta(minutes=1),
        locked_by="w",
    )

    released = await release_stuck(db_session, NOW)

    assert released == 1
    assert (stuck.status, stuck.locked_by) == ("pending", None)
    assert healthy.status == "running"


async def test_release_stuck_fails_a_job_with_no_attempts_left(
    db_session: AsyncSession, target: Target
) -> None:
    job = await add_job(
        db_session, target, status="running", attempts=3, locked_at=NOW - timedelta(minutes=7)
    )

    await release_stuck(db_session, NOW)

    assert job.status == "failed"


JobSessions = Callable[[int], Awaitable[async_sessionmaker[AsyncSession]]]


@pytest.fixture
async def committed_jobs() -> AsyncIterator[JobSessions]:
    """Real committed rows, so two separate connections can see and lock them."""
    engine = create_async_engine(TEST_DATABASE_URL, poolclass=NullPool)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    user_ids = []

    async def create(job_count: int) -> async_sessionmaker[AsyncSession]:
        async with sessions() as session:
            user = User(email="concurrent@example.com", password_hash="hash")
            session.add(user)
            await session.flush()
            target = Target(user_id=user.id, hostname="example.com", verification_token="token")
            session.add(target)
            await session.flush()
            for _ in range(job_count):
                await add_job(session, target, run_after=NOW)
            await session.commit()
            user_ids.append(user.id)
        return sessions

    yield create
    async with sessions() as session:
        await session.execute(delete(User).where(User.id.in_(user_ids)))
        await session.commit()
    await engine.dispose()


async def test_concurrent_claims_take_different_jobs(committed_jobs: JobSessions) -> None:
    sessions = await committed_jobs(2)
    async with sessions() as first, sessions() as second:
        job_one = await claim_next(first, "worker-1", NOW)
        job_two = await claim_next(second, "worker-2", NOW)

        assert job_one is not None and job_two is not None
        assert job_one.id != job_two.id


async def test_with_one_pending_job_only_one_worker_claims_it(
    committed_jobs: JobSessions,
) -> None:
    sessions = await committed_jobs(1)
    async with sessions() as first, sessions() as second:
        assert await claim_next(first, "worker-1", NOW) is not None
        assert await claim_next(second, "worker-2", NOW) is None
