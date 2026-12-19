import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.models import User
from app.core.config import get_settings
from app.scans.enums import JobStatus, ScanStatus
from app.scans.models import Finding, Scan, ScanJob
from app.targets.models import Target
from tests.auth.test_login import access_cookie
from tests.targets.test_targets_api import make_user


async def verified_user(session: AsyncSession, email: str) -> User:
    user = await make_user(session, email)
    user.is_email_verified = True
    await session.commit()
    return user


async def add_target(
    session: AsyncSession, user: User, hostname: str = "www.example.com", verified: bool = True
) -> Target:
    target = Target(
        user_id=user.id,
        hostname=hostname,
        verification_token="token",
        verified_at=datetime.now(UTC) if verified else None,
    )
    session.add(target)
    await session.commit()
    return target


async def add_scan(
    session: AsyncSession,
    target: Target,
    status: ScanStatus = ScanStatus.COMPLETED,
    created_at: datetime | None = None,
) -> Scan:
    scan = Scan(target_id=target.id, tier="passive", status=status)
    if created_at:
        scan.created_at = created_at
    session.add(scan)
    await session.commit()
    return scan


@pytest.fixture
async def owner(db_session: AsyncSession) -> User:
    return await verified_user(db_session, "owner@example.com")


@pytest.fixture
async def other(db_session: AsyncSession) -> User:
    return await verified_user(db_session, "other@example.com")


async def start(client: AsyncClient, user: User, target: Target):  # type: ignore[no-untyped-def]
    return await client.post(f"/api/targets/{target.id}/scans", headers=access_cookie(user))


async def test_starting_a_scan_queues_it_with_one_pending_job(
    client: AsyncClient, db_session: AsyncSession, owner: User
) -> None:
    target = await add_target(db_session, owner)

    response = await start(client, owner, target)

    assert response.status_code == 201
    body = response.json()
    assert body["status"] == "queued"
    assert body["tier"] == "passive"
    assert body["target_id"] == str(target.id)
    jobs = list(await db_session.scalars(select(ScanJob).where(ScanJob.scan_id == body["id"])))
    assert [job.status for job in jobs] == [JobStatus.PENDING]


async def test_unverified_email_cannot_start_a_scan(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    user = await make_user(db_session, "new@example.com")
    target = await add_target(db_session, user)

    response = await start(client, user, target)

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "email_not_verified"


async def test_missing_target_is_not_found(client: AsyncClient, owner: User) -> None:
    response = await client.post(f"/api/targets/{uuid.uuid4()}/scans", headers=access_cookie(owner))

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "target_not_found"


async def test_another_users_target_is_not_found(
    client: AsyncClient, db_session: AsyncSession, owner: User, other: User
) -> None:
    target = await add_target(db_session, other)

    response = await start(client, owner, target)

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "target_not_found"


async def test_unverified_target_conflicts(
    client: AsyncClient, db_session: AsyncSession, owner: User
) -> None:
    target = await add_target(db_session, owner, verified=False)

    response = await start(client, owner, target)

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "target_not_verified"


@pytest.mark.parametrize("status", [ScanStatus.QUEUED, ScanStatus.RUNNING])
async def test_a_queued_or_running_scan_on_any_target_blocks_a_new_one(
    client: AsyncClient, db_session: AsyncSession, owner: User, status: ScanStatus
) -> None:
    busy = await add_target(db_session, owner, "busy.example.com")
    idle = await add_target(db_session, owner, "idle.example.com")
    await add_scan(db_session, busy, status)

    response = await start(client, owner, idle)

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "scan_in_progress"


async def test_another_users_active_scan_does_not_block(
    client: AsyncClient, db_session: AsyncSession, owner: User, other: User
) -> None:
    await add_scan(db_session, await add_target(db_session, other), ScanStatus.RUNNING)
    target = await add_target(db_session, owner)

    assert (await start(client, owner, target)).status_code == 201


async def test_finished_scans_do_not_block(
    client: AsyncClient, db_session: AsyncSession, owner: User
) -> None:
    target = await add_target(db_session, owner)
    await add_scan(db_session, target, ScanStatus.FAILED)

    assert (await start(client, owner, target)).status_code == 201


async def test_no_monthly_limit_by_default(
    client: AsyncClient, db_session: AsyncSession, owner: User
) -> None:
    target = await add_target(db_session, owner)
    for _ in range(3):
        await add_scan(db_session, target)

    assert (await start(client, owner, target)).status_code == 201


async def test_monthly_limit_blocks_once_reached(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FREE_SCANS_PER_MONTH", "2")
    get_settings.cache_clear()
    target = await add_target(db_session, owner)
    await add_scan(db_session, target)
    await add_scan(db_session, target)

    response = await start(client, owner, target)

    assert response.status_code == 429
    assert response.json()["error"]["code"] == "monthly_limit_reached"


async def test_monthly_limit_ignores_scans_from_earlier_months(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FREE_SCANS_PER_MONTH", "1")
    get_settings.cache_clear()
    target = await add_target(db_session, owner)
    await add_scan(db_session, target, created_at=datetime.now(UTC) - timedelta(days=62))

    assert (await start(client, owner, target)).status_code == 201


async def test_history_lists_newest_first(
    client: AsyncClient, db_session: AsyncSession, owner: User
) -> None:
    target = await add_target(db_session, owner)
    now = datetime.now(UTC)
    older = await add_scan(db_session, target, created_at=now - timedelta(days=2))
    newer = await add_scan(db_session, target, created_at=now - timedelta(days=1))

    response = await client.get(f"/api/targets/{target.id}/scans", headers=access_cookie(owner))

    assert response.status_code == 200
    assert [scan["id"] for scan in response.json()] == [str(newer.id), str(older.id)]


async def test_history_of_another_users_target_is_not_found(
    client: AsyncClient, db_session: AsyncSession, owner: User, other: User
) -> None:
    target = await add_target(db_session, other)

    response = await client.get(f"/api/targets/{target.id}/scans", headers=access_cookie(owner))

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "target_not_found"


async def test_scan_detail_includes_hostname_and_a_null_report(
    client: AsyncClient, db_session: AsyncSession, owner: User
) -> None:
    scan = await add_scan(db_session, await add_target(db_session, owner), ScanStatus.QUEUED)

    response = await client.get(f"/api/scans/{scan.id}", headers=access_cookie(owner))

    assert response.status_code == 200
    body = response.json()
    assert body["hostname"] == "www.example.com"
    assert body["report"] is None
    assert body["error"] is None


async def test_scan_of_another_user_is_not_found(
    client: AsyncClient, db_session: AsyncSession, owner: User, other: User
) -> None:
    scan = await add_scan(db_session, await add_target(db_session, other))

    response = await client.get(f"/api/scans/{scan.id}", headers=access_cookie(owner))

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "scan_not_found"


async def add_completed_scan(session: AsyncSession, owner: User) -> Scan:
    scan = await add_scan(session, await add_target(session, owner))
    scan.score, scan.grade = 42, "F"
    scan.checks_total, scan.checks_passed = 21, 14
    scan.category_scores = {"secrets": 75, "tls": 100, "headers": 88}
    await session.commit()
    return scan


def add_finding(session: AsyncSession, scan: Scan, title: str, severity: str, **fields) -> None:  # type: ignore[no-untyped-def]
    session.add(
        Finding(
            scan_id=scan.id,
            check_key=title.lower().replace(" ", "-"),
            check_version=1,
            title=title,
            category=fields.get("category", "headers"),
            severity=severity,
            explanation=f"{title} is a problem. It is bad.",
            fix_prompt=f"Fix {title}.",
            evidence=fields.get("evidence", []),
        )
    )


async def get_report(client: AsyncClient, owner: User, scan: Scan) -> dict:  # type: ignore[type-arg]
    response = await client.get(f"/api/scans/{scan.id}", headers=access_cookie(owner))
    assert response.status_code == 200
    return dict(response.json()["report"])


async def test_completed_scan_returns_the_full_report(
    client: AsyncClient, db_session: AsyncSession, owner: User
) -> None:
    scan = await add_completed_scan(db_session, owner)
    add_finding(db_session, scan, "Zebra header", "medium")
    add_finding(db_session, scan, "Stripe key", "critical", category="secrets")
    add_finding(db_session, scan, "Alpha header", "medium")
    await db_session.commit()

    report = await get_report(client, owner, scan)

    assert report["score"] == 42
    assert report["grade"] == "F"
    assert (report["checks_total"], report["checks_passed"]) == (21, 14)
    assert report["severity_counts"] == {
        "critical": 1,
        "high": 0,
        "medium": 2,
        "low": 0,
        "info": 0,
    }
    titles = [f["title"] for f in report["findings"]]
    assert titles == ["Stripe key", "Alpha header", "Zebra header"]
    assert set(report["findings"][0]) == {
        "id",
        "check_key",
        "title",
        "category",
        "severity",
        "explanation",
        "fix_prompt",
        "evidence",
    }
    assert set(report["summary"]) == {
        "headline",
        "counts",
        "top_priorities",
        "strongest_area",
        "weakest_area",
        "not_covered",
    }
    assert report["summary"]["top_priorities"][0] == "Stripe key: Stripe key is a problem."
    assert report["combined_fix_prompt"].startswith("My site at https://www.example.com")
    assert "1. Stripe key: Fix Stripe key." in report["combined_fix_prompt"]


async def test_category_scores_follow_the_fixed_order_with_labels(
    client: AsyncClient, db_session: AsyncSession, owner: User
) -> None:
    scan = await add_completed_scan(db_session, owner)

    report = await get_report(client, owner, scan)

    assert report["category_scores"] == [
        {"category": "tls", "label": "TLS", "score": 100},
        {"category": "headers", "label": "security headers", "score": 88},
        {"category": "secrets", "label": "secrets in front-end code", "score": 75},
    ]


async def test_evidence_is_a_list_of_string_valued_objects(
    client: AsyncClient, db_session: AsyncSession, owner: User
) -> None:
    scan = await add_completed_scan(db_session, owner)
    evidence = [{"url": "https://www.example.com/app.js", "match": "sk_l…9fQ2"}]
    add_finding(db_session, scan, "Stripe key", "critical", evidence=evidence)
    await db_session.commit()

    report = await get_report(client, owner, scan)

    assert report["findings"][0]["evidence"] == evidence


@pytest.mark.parametrize("status", [ScanStatus.QUEUED, ScanStatus.RUNNING, ScanStatus.FAILED])
async def test_unfinished_scans_have_no_report(
    client: AsyncClient, db_session: AsyncSession, owner: User, status: ScanStatus
) -> None:
    scan = await add_scan(db_session, await add_target(db_session, owner), status)

    response = await client.get(f"/api/scans/{scan.id}", headers=access_cookie(owner))

    assert response.json()["report"] is None


async def test_completed_scan_without_findings_has_an_empty_combined_prompt(
    client: AsyncClient, db_session: AsyncSession, owner: User
) -> None:
    scan = await add_completed_scan(db_session, owner)

    report = await get_report(client, owner, scan)

    assert report["findings"] == []
    assert report["combined_fix_prompt"] == ""
    assert report["severity_counts"] == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/api/targets/{id}/scans"),
        ("GET", "/api/targets/{id}/scans"),
        ("GET", "/api/scans/{id}"),
    ],
)
async def test_routes_require_a_session(client: AsyncClient, method: str, path: str) -> None:
    response = await client.request(method, path.format(id=uuid.uuid4()))

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "not_authenticated"
