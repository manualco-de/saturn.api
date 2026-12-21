from fastapi import Request

from app.auth.schemas import EmailRequest, LoginRequest
from app.core.config import get_settings
from app.core.rate_limit import client_ip, enforce_limit, limit_by_ip

limit_registration = limit_by_ip(
    "register-ip",
    limit=lambda: get_settings().register_ip_limit,
    window_seconds=lambda: get_settings().register_window_seconds,
)

limit_password_reset = limit_by_ip(
    "reset-ip",
    limit=lambda: get_settings().reset_ip_limit,
    window_seconds=lambda: get_settings().reset_window_seconds,
)


def limit_login(request: Request, body: LoginRequest) -> None:
    settings = get_settings()
    ip = client_ip(request)
    enforce_limit(
        request,
        "login-ip",
        ip,
        settings.login_ip_limit,
        settings.login_window_seconds,
    )
    enforce_limit(
        request,
        "login-ip-email",
        f"{ip}|{body.email.lower()}",
        settings.login_pair_limit,
        settings.login_window_seconds,
    )


def limit_email_request(request: Request, body: EmailRequest) -> None:
    """Counted whether or not the address has an account, so the limit reveals nothing."""
    settings = get_settings()
    enforce_limit(
        request,
        "email-request-ip",
        client_ip(request),
        settings.email_request_ip_limit,
        settings.email_request_window_seconds,
    )
    enforce_limit(
        request,
        "email-request-address",
        body.email.lower(),
        settings.email_request_address_limit,
        settings.email_request_window_seconds,
    )
