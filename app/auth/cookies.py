from datetime import timedelta

from fastapi import Response

from app.core.config import get_settings

ACCESS_COOKIE = "saturn_access"
REFRESH_COOKIE = "saturn_refresh"
ACCESS_COOKIE_PATH = "/api"
REFRESH_COOKIE_PATH = "/api/auth/refresh"


def set_auth_cookies(response: Response, access_token: str, refresh_token: str) -> None:
    settings = get_settings()
    _set(
        response,
        ACCESS_COOKIE,
        access_token,
        ACCESS_COOKIE_PATH,
        timedelta(minutes=settings.access_token_minutes),
    )
    _set(
        response,
        REFRESH_COOKIE,
        refresh_token,
        REFRESH_COOKIE_PATH,
        timedelta(days=settings.refresh_token_days),
    )


def clear_auth_cookies(response: Response) -> None:
    for name, path in ((ACCESS_COOKIE, ACCESS_COOKIE_PATH), (REFRESH_COOKIE, REFRESH_COOKIE_PATH)):
        response.delete_cookie(
            name, path=path, secure=get_settings().cookie_secure, httponly=True, samesite="lax"
        )


def _set(response: Response, name: str, value: str, path: str, lifetime: timedelta) -> None:
    response.set_cookie(
        name,
        value,
        max_age=int(lifetime.total_seconds()),
        path=path,
        secure=get_settings().cookie_secure,
        httponly=True,
        samesite="lax",
    )
