import secrets
import uuid

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import AppError
from app.targets.hostnames import InvalidHostnameError, normalise_hostname
from app.targets.models import Target
from app.targets.schemas import TargetResponse, VerificationRecord

VERIFICATION_RECORD_PREFIX = "_saturn-verify"


def verification_record(target: Target) -> VerificationRecord:
    return VerificationRecord(
        record_type="TXT",
        record_name=f"{VERIFICATION_RECORD_PREFIX}.{target.hostname}",
        record_value=f"saturn-verify={target.verification_token}",
    )


def to_response(target: Target) -> TargetResponse:
    return TargetResponse(
        id=target.id,
        hostname=target.hostname,
        verified=target.verified_at is not None,
        verified_at=target.verified_at,
        created_at=target.created_at,
        verification=verification_record(target),
    )


async def create_target(session: AsyncSession, user_id: uuid.UUID, raw_hostname: str) -> Target:
    try:
        hostname = normalise_hostname(raw_hostname)
    except InvalidHostnameError as error:
        raise AppError(
            422, "invalid_hostname", "The hostname is not valid.", {"hostname": str(error)}
        ) from error
    target = Target(
        user_id=user_id, hostname=hostname, verification_token=secrets.token_urlsafe(24)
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
