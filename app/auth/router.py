from typing import Annotated

from fastapi import APIRouter, Cookie, Depends, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import service
from app.auth.cookies import REFRESH_COOKIE, clear_auth_cookies, set_auth_cookies
from app.auth.models import User
from app.auth.rate_limits import (
    limit_email_request,
    limit_login,
    limit_password_reset,
    limit_registration,
)
from app.auth.schemas import (
    EmailRequest,
    LoginRequest,
    RegisterRequest,
    ResetPasswordRequest,
    StatusResponse,
    UserResponse,
    VerifyEmailRequest,
)
from app.core.database import get_session
from app.core.deps import current_user
from app.core.email import EmailSender, get_email_sender

router = APIRouter(prefix="/auth", tags=["auth"])

Session = Annotated[AsyncSession, Depends(get_session)]
Sender = Annotated[EmailSender, Depends(get_email_sender)]


@router.post("/register", status_code=202, dependencies=[Depends(limit_registration)])
async def register(body: RegisterRequest, session: Session, sender: Sender) -> StatusResponse:
    await service.register(session, sender, body.email, body.password, body.terms_version)
    return StatusResponse(status="verification_sent")


@router.post("/resend-verification", status_code=202, dependencies=[Depends(limit_email_request)])
async def resend_verification(
    body: EmailRequest, session: Session, sender: Sender
) -> StatusResponse:
    await service.resend_verification(session, sender, body.email)
    return StatusResponse(status="verification_sent")


@router.post("/verify-email")
async def verify_email(body: VerifyEmailRequest, session: Session) -> StatusResponse:
    await service.verify_email(session, body.token)
    return StatusResponse(status="verified")


@router.post("/forgot-password", status_code=202, dependencies=[Depends(limit_email_request)])
async def forgot_password(body: EmailRequest, session: Session, sender: Sender) -> StatusResponse:
    await service.request_password_reset(session, sender, body.email)
    return StatusResponse(status="reset_sent")


@router.post("/reset-password", dependencies=[Depends(limit_password_reset)])
async def reset_password(
    body: ResetPasswordRequest, session: Session, sender: Sender
) -> StatusResponse:
    await service.reset_password(session, sender, body.token, body.password)
    return StatusResponse(status="password_reset")


@router.post("/login", dependencies=[Depends(limit_login)])
async def login(body: LoginRequest, response: Response, session: Session) -> UserResponse:
    user = await service.authenticate(session, body.email, body.password)
    access_token, refresh_token = await service.login(session, user)
    set_auth_cookies(response, access_token, refresh_token)
    return UserResponse.model_validate(user)


@router.post("/refresh", status_code=204)
async def refresh(
    session: Session, refresh_token: Annotated[str | None, Cookie(alias=REFRESH_COOKIE)] = None
) -> Response:
    access_token, new_refresh_token = await service.refresh(session, refresh_token or "")
    response = Response(status_code=204)
    set_auth_cookies(response, access_token, new_refresh_token)
    return response


@router.post("/logout", status_code=204)
async def logout(
    session: Session, refresh_token: Annotated[str | None, Cookie(alias=REFRESH_COOKIE)] = None
) -> Response:
    if refresh_token is not None:
        await service.logout(session, refresh_token)
    response = Response(status_code=204)
    clear_auth_cookies(response)
    return response


@router.get("/me")
async def me(user: Annotated[User, Depends(current_user)]) -> UserResponse:
    return UserResponse.model_validate(user)
