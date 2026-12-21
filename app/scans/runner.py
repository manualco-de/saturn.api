"""Runs one queued scan: pins the target's IP, runs the enabled checks, stores the findings."""

import asyncio
import logging
from datetime import UTC, datetime
from typing import NamedTuple

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.checks.base import Evidence, ScanContext
from app.checks.enums import Category, Severity
from app.checks.registry import LoadedCheck, load_checks
from app.core.config import Settings
from app.core.dns import DnsResolver
from app.core.http import BlockedAddressError, GuardedClient, resolve_target
from app.reporting.prompts import describe_evidence, render_fix_prompt
from app.reporting.scoring import score_scan
from app.scans.enums import ScanStatus
from app.scans.models import Finding, Scan
from app.targets.models import Target

logger = logging.getLogger(__name__)

PASSIVE_METHODS = ("GET", "HEAD")
MAX_EVIDENCE_ITEMS = 5
BLOCKED_ADDRESS_ERROR = "The hostname resolves to a private or reserved address."


class _Completed(NamedTuple):
    loaded: LoadedCheck
    evidence: list[Evidence]


class _Outcome(NamedTuple):
    completed: list[_Completed]
    incomplete: list[LoadedCheck]


class _Scored(NamedTuple):
    severity: Severity
    category: Category


async def run_scan(
    session: AsyncSession,
    scan: Scan,
    *,
    resolver: DnsResolver,
    settings: Settings,
    transport: httpx.AsyncBaseTransport | None = None,
) -> None:
    target = await session.get_one(Target, scan.target_id)
    scan.status = ScanStatus.RUNNING
    scan.started_at = datetime.now(UTC)
    await session.commit()

    try:
        pinned_ip = await resolve_target(resolver, target.hostname)
    except BlockedAddressError:
        await _finish(session, scan, ScanStatus.FAILED, error=BLOCKED_ADDRESS_ERROR)
        return

    checks = await load_checks(session, scan.tier)
    async with GuardedClient(
        hostname=target.hostname,
        pinned_ip=pinned_ip,
        resolver=resolver,
        allowed_methods=PASSIVE_METHODS,
        follow_cross_host=True,
        transport=transport,
    ) as client:
        context = ScanContext(
            hostname=target.hostname, pinned_ip=pinned_ip, client=client, resolver=resolver
        )
        outcome = await _run_checks(checks, context, settings)

    _record_results(session, scan, outcome, context)
    await _finish(session, scan, ScanStatus.COMPLETED)


async def _run_checks(
    checks: list[LoadedCheck], context: ScanContext, settings: Settings
) -> _Outcome:
    """Run the checks, a few at a time. Checks that raise or run out of time are incomplete."""
    slots = asyncio.Semaphore(settings.scan_check_concurrency)
    tasks = [
        asyncio.create_task(_run_check(loaded, context, slots, settings.check_timeout_seconds))
        for loaded in checks
    ]
    _, unfinished = await asyncio.wait(tasks, timeout=settings.scan_total_seconds)
    for task in unfinished:
        task.cancel()
    if unfinished:
        logger.warning("Scan time limit reached, %d checks did not finish", len(unfinished))
    await asyncio.gather(*unfinished, return_exceptions=True)
    completed: list[_Completed] = []
    incomplete: list[LoadedCheck] = []
    for loaded, task in zip(checks, tasks, strict=True):
        result = None if task in unfinished else task.result()
        if result is None:
            incomplete.append(loaded)
        else:
            completed.append(result)
    return _Outcome(completed, incomplete)


async def _run_check(
    loaded: LoadedCheck, context: ScanContext, slots: asyncio.Semaphore, timeout_seconds: float
) -> _Completed | None:
    """A check that raises or times out is skipped: it must never fail the scan."""
    async with slots:
        try:
            evidence = await asyncio.wait_for(loaded.check.run(context), timeout_seconds)
        except Exception:
            logger.warning("Skipping check %s: it did not complete", loaded.key, exc_info=True)
            return None
    return _Completed(loaded, evidence)


def _record_results(
    session: AsyncSession, scan: Scan, outcome: _Outcome, context: ScanContext
) -> None:
    completed = outcome.completed
    failed = [result for result in completed if result.evidence]
    for result in failed:
        session.add(_finding(scan, result, context))
    score = score_scan(
        (_Scored(Severity(r.loaded.severity), Category(r.loaded.category)) for r in failed),
        (Category(r.loaded.category) for r in completed),
    )
    scan.checks_total = len(completed)
    scan.checks_passed = len(completed) - len(failed)
    scan.incomplete_checks = [
        {"check_key": loaded.key, "title": loaded.title, "category": loaded.category}
        for loaded in outcome.incomplete
    ]
    scan.score = score.score
    scan.grade = score.grade
    scan.category_scores = {
        str(category): value for category, value in score.category_scores.items()
    }


def _finding(scan: Scan, result: _Completed, context: ScanContext) -> Finding:
    loaded = result.loaded
    evidence = result.evidence[:MAX_EVIDENCE_ITEMS]
    fix_prompt = render_fix_prompt(
        loaded.fix_prompt,
        url=evidence[0].get("url", context.base_url),
        hostname=context.hostname,
        stack=context.stack,
        evidence=describe_evidence(evidence),
    )
    return Finding(
        scan_id=scan.id,
        check_id=loaded.check_id,
        check_key=loaded.key,
        check_version=loaded.version,
        title=loaded.title,
        category=loaded.category,
        severity=loaded.severity,
        explanation=loaded.explanation,
        fix_prompt=fix_prompt,
        evidence=evidence,
    )


async def _finish(
    session: AsyncSession, scan: Scan, status: ScanStatus, error: str | None = None
) -> None:
    scan.status = status
    scan.error = error
    scan.finished_at = datetime.now(UTC)
    await session.commit()
