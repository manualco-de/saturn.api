from typing import Annotated

from fastapi import APIRouter, Depends, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.models import User
from app.core.database import get_session
from app.core.deps import current_user, get_owned_target
from app.core.dns import DnsResolver, get_dns_resolver
from app.targets import service
from app.targets.models import Target
from app.targets.schemas import CreateTargetRequest, TargetResponse

router = APIRouter(prefix="/targets", tags=["targets"])

Session = Annotated[AsyncSession, Depends(get_session)]
CurrentUser = Annotated[User, Depends(current_user)]
Resolver = Annotated[DnsResolver, Depends(get_dns_resolver)]
OwnedTarget = Annotated[Target, Depends(get_owned_target)]


@router.get("")
async def list_targets(session: Session, user: CurrentUser) -> list[TargetResponse]:
    return await service.target_responses(session, await service.list_targets(session, user.id))


@router.post("", status_code=201)
async def create_target(
    body: CreateTargetRequest, session: Session, user: CurrentUser
) -> TargetResponse:
    return await service.target_response(
        session, await service.create_target(session, user.id, body.hostname)
    )


@router.get("/{target_id}")
async def get_target(target: OwnedTarget, session: Session) -> TargetResponse:
    return await service.target_response(session, target)


@router.post("/{target_id}/verify")
async def verify_target(
    target: OwnedTarget, session: Session, resolver: Resolver
) -> TargetResponse:
    return await service.target_response(session, await service.verify(session, resolver, target))


@router.delete("/{target_id}", status_code=204)
async def delete_target(target: OwnedTarget, session: Session) -> Response:
    await service.delete_target(session, target)
    return Response(status_code=204)
