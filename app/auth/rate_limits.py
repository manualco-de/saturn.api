from fastapi import Request

from app.auth.schemas import LoginRequest
from app.core.config import get_settings
from app.core.rate_limit import client_ip, enforce_limit, limit_by_ip

limit_registration = limit_by_ip(
    "register-ip",
    limit=lambda: get_settings().register_ip_limit,
    window_seconds=lambda: get_settings().register_window_seconds,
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
