from collections.abc import Awaitable, Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.errors import error_response

CSRF_HEADER = "X-Saturn-Csrf"
CSRF_HEADER_VALUE = "1"
STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


class CsrfMiddleware(BaseHTTPMiddleware):
    """SameSite=Lax cookies plus a header a cross-site form cannot send."""

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        needs_header = request.method in STATE_CHANGING_METHODS and request.url.path.startswith(
            "/api"
        )
        if needs_header and request.headers.get(CSRF_HEADER) != CSRF_HEADER_VALUE:
            return error_response(
                403,
                "csrf_header_missing",
                f"The {CSRF_HEADER}: {CSRF_HEADER_VALUE} header is required.",
            )
        return await call_next(request)
