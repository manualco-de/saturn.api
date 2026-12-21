import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.models import User
from app.checks.base import Evidence, ScanContext
from app.checks.models import Check
from app.checks.registry import LoadedCheck
from app.core.config import Settings
from app.reporting.scoring import score_scan
from app.scans import runner
from app.scans.enums import ScanStatus
from app.scans.models import Finding, Scan
from app.scans.runner import BLOCKED_ADDRESS_ERROR, run_scan
from app.targets.models import Target
from tests.fakes.dns import FakeDnsResolver

PUBLIC_DNS = {("example.com", "A"): ["93.184.216.34"]}


def header_row(key: str, header: str, **overrides: Any) -> Check:
    values: dict[str, Any] = {
        "key": key,
        "title": f"Title of {key}",
        "category": "headers",
        "kind": "rule",
        "tier": "passive",
        "severity": "medium",
        "status": "enabled",
        "explanation": "Explanation.",
        "fix_prompt": "Fix {hostname} at {url}: {evidence}",
        "definition": {"type": "header", "name": header, "expect": "present"},
        "version": 2,
    }
    return Check(**(values | overrides))


type Behaviour = Callable[[], Awaitable[list[Evidence]]]


class FakeCheck:
    def __init__(self, key: str, behaviour: Behaviour) -> None:
        self.key = key
        self._behaviour = behaviour

    async def run(self, context: ScanContext) -> list[Evidence]:
        return await self._behaviour()


def loaded(key: str, behaviour: Behaviour, category: str = "headers") -> LoadedCheck:
    return LoadedCheck(
        check=FakeCheck(key, behaviour),
        check_id=None,  # type: ignore[arg-type]
        key=key,
        version=1,
        title=key,
        category=category,
        severity="low",
        explanation="Explanation.",
        fix_prompt="Fix {url}",
    )


def use_checks(monkeypatch: pytest.MonkeyPatch, *checks: LoadedCheck) -> None:
    async def fake_load_checks(session: AsyncSession, tier: str) -> list[LoadedCheck]:
        return list(checks)

    monkeypatch.setattr(runner, "load_checks", fake_load_checks)


@pytest.fixture
async def scan(db_session: AsyncSession) -> Scan:
    user = User(email="owner@example.com", password_hash="hash")
    db_session.add(user)
    await db_session.flush()
    target = Target(user_id=user.id, hostname="example.com", verification_token="token")
    db_session.add(target)
    await db_session.flush()
    scan = Scan(target_id=target.id, tier="passive")
    db_session.add(scan)
    await db_session.flush()
    return scan


def settings(**overrides: Any) -> Settings:
    return Settings(environment="test", **overrides)


def transport(requests: list[httpx.Request], headers: dict[str, str] | None = None) -> Any:
    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, headers=headers or {})

    return httpx.MockTransport(handle)


async def run(
    session: AsyncSession,
    scan: Scan,
    dns: dict[tuple[str, str], list[str]] | None = None,
    requests: list[httpx.Request] | None = None,
    **setting_overrides: Any,
) -> None:
    await run_scan(
        session,
        scan,
        resolver=FakeDnsResolver(PUBLIC_DNS if dns is None else dns),  # type: ignore[arg-type]
        settings=settings(**setting_overrides),
        transport=transport(requests if requests is not None else []),
    )


async def findings_of(session: AsyncSession, scan: Scan) -> list[Finding]:
    return list(await session.scalars(select(Finding).where(Finding.scan_id == scan.id)))


async def test_a_failing_check_becomes_one_finding_and_the_scan_is_scored(
    db_session: AsyncSession, scan: Scan
) -> None:
    passing = header_row("has-server", "Server")
    failing = header_row("has-hsts", "Strict-Transport-Security")
    db_session.add_all([passing, failing])
    await db_session.flush()
    requests: list[httpx.Request] = []
    await run_scan(
        db_session,
        scan,
        resolver=FakeDnsResolver(PUBLIC_DNS),  # type: ignore[arg-type]
        settings=settings(),
        transport=transport(requests, headers={"Server": "nginx"}),
    )

    (finding,) = await findings_of(db_session, scan)
    assert (finding.check_id, finding.check_key, finding.check_version) == (
        failing.id,
        failing.key,
        2,
    )
    assert (finding.title, finding.category, finding.severity, finding.explanation) == (
        failing.title,
        "headers",
        "medium",
        "Explanation.",
    )
    assert finding.evidence == [
        {"url": "https://example.com/", "header": "Strict-Transport-Security (missing)"}
    ]
    assert finding.fix_prompt == (
        "Fix example.com at https://example.com/: "
        "url: https://example.com/; header: Strict-Transport-Security (missing)"
    )
    expected = score_scan([finding_scored(finding)], ["headers"])  # type: ignore[list-item]
    assert (scan.status, scan.checks_total, scan.checks_passed) == (ScanStatus.COMPLETED, 2, 1)
    assert (scan.score, scan.grade) == (expected.score, expected.grade)
    assert scan.category_scores == {"headers": expected.category_scores["headers"]}  # type: ignore[index]
    assert scan.started_at is not None and scan.finished_at is not None
    assert {r.url.host for r in requests} == {"93.184.216.34"}


def finding_scored(finding: Finding) -> runner._Scored:
    return runner._Scored(finding.severity, finding.category)  # type: ignore[arg-type]


async def test_a_check_that_raises_is_skipped(
    db_session: AsyncSession, scan: Scan, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def explode() -> list[Evidence]:
        raise RuntimeError("boom")

    async def pass_() -> list[Evidence]:
        return []

    use_checks(monkeypatch, loaded("explodes", explode), loaded("passes", pass_))

    await run(db_session, scan)

    assert (scan.status, scan.checks_total, scan.checks_passed) == (ScanStatus.COMPLETED, 1, 1)
    assert scan.error is None


async def test_checks_that_raise_or_time_out_are_recorded_as_incomplete(
    db_session: AsyncSession, scan: Scan, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def explode() -> list[Evidence]:
        raise RuntimeError("boom")

    async def sleeps() -> list[Evidence]:
        await asyncio.sleep(5)
        return []

    async def pass_() -> list[Evidence]:
        return []

    use_checks(
        monkeypatch,
        loaded("explodes", explode, category="tls"),
        loaded("sleeps", sleeps),
        loaded("passes", pass_),
    )

    await run(db_session, scan, check_timeout_seconds=0.05)

    assert scan.status == ScanStatus.COMPLETED
    assert scan.incomplete_checks == [
        {"check_key": "explodes", "title": "explodes", "category": "tls"},
        {"check_key": "sleeps", "title": "sleeps", "category": "headers"},
    ]


async def test_an_incomplete_check_does_not_change_the_score(
    db_session: AsyncSession, scan: Scan, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fail() -> list[Evidence]:
        return [{"url": "https://example.com/"}]

    async def explode() -> list[Evidence]:
        raise RuntimeError("boom")

    use_checks(monkeypatch, loaded("fails", fail))
    await run(db_session, scan)
    baseline = (scan.score, scan.grade, scan.category_scores, scan.checks_total)

    use_checks(monkeypatch, loaded("fails", fail), loaded("explodes", explode))
    await run(db_session, scan)

    assert (scan.score, scan.grade, scan.category_scores, scan.checks_total) == baseline
    assert len(scan.incomplete_checks) == 1


async def test_a_check_slower_than_the_check_timeout_is_skipped(
    db_session: AsyncSession, scan: Scan, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def sleeps() -> list[Evidence]:
        await asyncio.sleep(5)
        return []

    use_checks(monkeypatch, loaded("sleeps", sleeps))

    await run(db_session, scan, check_timeout_seconds=0.05)

    assert (scan.status, scan.checks_total) == (ScanStatus.COMPLETED, 0)
    assert [item["check_key"] for item in scan.incomplete_checks] == ["sleeps"]


async def test_when_the_total_limit_is_reached_finished_checks_are_kept(
    db_session: AsyncSession, scan: Scan, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def quick() -> list[Evidence]:
        return []

    async def slow() -> list[Evidence]:
        await asyncio.sleep(5)
        return []

    use_checks(monkeypatch, loaded("quick", quick), loaded("slow", slow))

    await run(db_session, scan, scan_total_seconds=1, check_timeout_seconds=10)

    assert (scan.status, scan.checks_total, scan.checks_passed) == (ScanStatus.COMPLETED, 1, 1)
    assert [item["check_key"] for item in scan.incomplete_checks] == ["slow"]


async def test_a_private_address_fails_the_scan_without_any_request(
    db_session: AsyncSession, scan: Scan
) -> None:
    requests: list[httpx.Request] = []

    await run(db_session, scan, dns={("example.com", "A"): ["10.0.0.1"]}, requests=requests)

    assert (scan.status, scan.error) == (ScanStatus.FAILED, BLOCKED_ADDRESS_ERROR)
    assert scan.finished_at is not None
    assert requests == []


async def test_draft_and_disabled_checks_never_run(db_session: AsyncSession, scan: Scan) -> None:
    db_session.add_all(
        [
            header_row("draft", "X-Draft", status="draft"),
            header_row("disabled", "X-Disabled", status="disabled"),
            header_row("enabled", "X-Enabled"),
        ]
    )
    await db_session.flush()

    await run(db_session, scan)

    assert [f.check_key for f in await findings_of(db_session, scan)] == ["enabled"]
    assert scan.checks_total == 1


async def test_a_check_with_seven_evidence_items_keeps_five(
    db_session: AsyncSession, scan: Scan, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def many() -> list[Evidence]:
        return [{"cookie": f"c{number}"} for number in range(7)]

    use_checks(monkeypatch, loaded("many", many))

    await run(db_session, scan)

    (finding,) = await findings_of(db_session, scan)
    assert finding.evidence == [{"cookie": f"c{number}"} for number in range(5)]
    assert "https://example.com" in finding.fix_prompt
