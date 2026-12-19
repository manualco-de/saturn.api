import pytest
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.models import User
from app.checks.models import Check
from app.scans.models import Finding, Scan, ScanJob
from app.targets.models import Target


@pytest.fixture
async def target(db_session: AsyncSession) -> Target:
    user = User(email="owner@example.com", password_hash="hash")
    db_session.add(user)
    await db_session.flush()
    target = Target(user_id=user.id, hostname="example.com", verification_token="token")
    db_session.add(target)
    await db_session.flush()
    return target


@pytest.fixture
async def check(db_session: AsyncSession) -> Check:
    check = Check(
        key="missing-csp",
        title="No CSP",
        category="headers",
        kind="code",
        tier="passive",
        severity="medium",
        status="enabled",
        explanation="Explanation.",
        fix_prompt="Fix {url}.",
    )
    db_session.add(check)
    await db_session.flush()
    return check


async def add_scan(session: AsyncSession, target: Target, **values: object) -> Scan:
    scan = Scan(target_id=target.id, tier="passive", **values)
    session.add(scan)
    await session.flush()
    return scan


def make_finding(scan: Scan, check: Check | None = None) -> Finding:
    return Finding(
        scan_id=scan.id,
        check_id=check.id if check else None,
        check_key="missing-csp",
        check_version=1,
        title="No CSP",
        category="headers",
        severity="medium",
        explanation="Explanation.",
        fix_prompt="Fix example.com.",
    )


async def count(session: AsyncSession, model: type) -> int:
    return (await session.execute(select(func.count()).select_from(model))).scalar_one()


async def test_a_new_scan_is_queued_and_its_job_pending(
    db_session: AsyncSession, target: Target
) -> None:
    scan = await add_scan(db_session, target)
    job = ScanJob(scan_id=scan.id)
    finding = make_finding(scan)
    db_session.add_all([job, finding])
    await db_session.flush()
    await db_session.refresh(finding)

    assert (scan.status, scan.checks_total, scan.checks_passed) == ("queued", 0, 0)
    assert (job.status, job.attempts) == ("pending", 0)
    assert finding.evidence == []


async def test_deleting_a_target_deletes_its_scans_jobs_and_findings(
    db_session: AsyncSession, target: Target, check: Check
) -> None:
    scan = await add_scan(db_session, target)
    db_session.add_all([ScanJob(scan_id=scan.id), make_finding(scan, check)])
    await db_session.flush()

    await db_session.execute(delete(Target).where(Target.id == target.id))

    assert [await count(db_session, model) for model in (Scan, ScanJob, Finding)] == [0, 0, 0]


async def test_deleting_a_check_keeps_its_findings_with_a_null_check_id(
    db_session: AsyncSession, target: Target, check: Check
) -> None:
    scan = await add_scan(db_session, target)
    finding = make_finding(scan, check)
    db_session.add(finding)
    await db_session.flush()

    await db_session.execute(delete(Check).where(Check.id == check.id))
    await db_session.refresh(finding)

    assert finding.check_id is None
    assert (finding.check_key, finding.check_version, finding.title) == ("missing-csp", 1, "No CSP")


@pytest.mark.parametrize(
    "column, model", [("status", Scan), ("tier", Scan), ("grade", Scan), ("status", ScanJob)]
)
async def test_an_unknown_enum_value_is_rejected(
    db_session: AsyncSession, target: Target, column: str, model: type
) -> None:
    scan = await add_scan(db_session, target)
    row = (
        ScanJob(scan_id=scan.id) if model is ScanJob else Scan(target_id=target.id, tier="passive")
    )
    setattr(row, column, "bogus")
    db_session.add(row)

    with pytest.raises(IntegrityError):
        await db_session.flush()


async def test_an_unknown_finding_severity_is_rejected(
    db_session: AsyncSession, target: Target
) -> None:
    scan = await add_scan(db_session, target)
    finding = make_finding(scan)
    finding.severity = "bogus"
    db_session.add(finding)

    with pytest.raises(IntegrityError):
        await db_session.flush()


async def test_a_scan_has_one_job(db_session: AsyncSession, target: Target) -> None:
    scan = await add_scan(db_session, target)
    db_session.add(ScanJob(scan_id=scan.id))
    await db_session.flush()
    db_session.add(ScanJob(scan_id=scan.id))

    with pytest.raises(IntegrityError):
        await db_session.flush()
