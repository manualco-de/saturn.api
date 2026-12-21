import secrets
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.errors import AppError
from app.scans.models import Scan
from app.scans.service import to_summary
from app.targets.blocklist import BLOCKED_MESSAGE, is_blocked
from app.targets.hostnames import InvalidHostnameError, normalise_hostname
from app.targets.models import Target
from app.targets.schemas import TargetResponse, VerificationRecord
from app.targets.verification import TxtResolver, check_ownership, record_name, record_value


def verification_record(target: Target) -> VerificationRecord:
    return VerificationRecord(
        record_type="TXT",
        record_name=record_name(target.hostname),
        record_value=record_value(target.verification_token),
    )


def to_response(target: Target, latest_scan: Scan | None) -> TargetResponse:
    return TargetResponse(
        id=target.id,
        hostname=target.hostname,
        verified=target.verified_at is not None,
        verified_at=target.verified_at,
        created_at=target.created_at,
        verification=verification_record(target),
        latest_scan=to_summary(latest_scan) if latest_scan else None,
    )


async def latest_scans(session: AsyncSession, targets: Sequence[Target]) -> dict[uuid.UUID, Scan]:
    """The newest scan of each target, in one query however many targets there are."""
    result = await session.scalars(
        select(Scan)
        .ext(distinct_on(Scan.target_id))
        .where(Scan.target_id.in_([target.id for target in targets]))
        .order_by(Scan.target_id, Scan.created_at.desc())
    )
    return {scan.target_id: scan for scan in result}


async def target_response(session: AsyncSession, target: Target) -> TargetResponse:
    return to_response(target, (await latest_scans(session, [target])).get(target.id))


async def target_responses(
    session: AsyncSession, targets: Sequence[Target]
) -> list[TargetResponse]:
    scans = await latest_scans(session, targets)
    return [to_response(target, scans.get(target.id)) for target in targets]


async def create_target(session: AsyncSession, user_id: uuid.UUID, raw_hostname: str) -> Target:
    try:
        hostname = normalise_hostname(raw_hostname)
    except InvalidHostnameError as error:
        raise AppError(
            422, "invalid_hostname", "The hostname is not valid.", {"hostname": str(error)}
        ) from error
    if is_blocked(hostname, get_settings().blocked_hostnames):
        raise AppError(422, "hostname_blocked", BLOCKED_MESSAGE, {"hostname": BLOCKED_MESSAGE})
    target = Target(
        user_id=user_id,
        hostname=hostname,
        verification_token=secrets.token_urlsafe(24),
        authority_confirmed_at=datetime.now(UTC),
    )
    session.add(target)
    try:
        await session.commit()
    except IntegrityError as error:
        await session.rollback()
        raise AppError(409, "target_exists", "You have already added this hostname.") from error
    return target


async def list_targets(session: AsyncSession, user_id: uuid.UUID) -> list[Target]:
    result = await session.scalars(
        select(Target).where(Target.user_id == user_id).order_by(Target.created_at.desc())
    )
    return list(result)


async def delete_target(session: AsyncSession, target: Target) -> None:
    await session.delete(target)
    await session.commit()


async def verify(session: AsyncSession, resolver: TxtResolver, target: Target) -> Target:
    """Make verified_at reflect the latest check; a failed check clears it."""
    if await check_ownership(resolver, target):
        target.verified_at = target.verified_at or datetime.now(UTC)
        await session.commit()
        return target
    target.verified_at = None
    await session.commit()
    raise AppError(
        422,
        "verification_failed",
        f"We could not find the TXT record {record_name(target.hostname)} "
        f"with the value {record_value(target.verification_token)}.",
    )
