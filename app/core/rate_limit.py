"""Fixed-window rate limiting.

The counters live in process memory. That is correct here because the API runs as a single
process on a single server; scaling it out would need a shared store.
"""

import math
import time
from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Request

from app.core.errors import AppError


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    retry_after_seconds: int


@dataclass
class _Window:
    started_at: float
    hits: int


class RateLimiter:
    def __init__(
        self, limit: int, window_seconds: float, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._limit = limit
        self._window_seconds = window_seconds
        self._clock = clock
        self._windows: dict[str, _Window] = {}

    def hit(self, key: str) -> RateLimitResult:
        now = self._clock()
        window = self._windows.get(key)
        if window is None or now - window.started_at >= self._window_seconds:
            self._drop_expired(now)
            window = self._windows[key] = _Window(started_at=now, hits=0)
        if window.hits >= self._limit:
            remaining = window.started_at + self._window_seconds - now
            return RateLimitResult(allowed=False, retry_after_seconds=math.ceil(remaining))
        window.hits += 1
        return RateLimitResult(allowed=True, retry_after_seconds=0)

    def _drop_expired(self, now: float) -> None:
        self._windows = {
            key: window
            for key, window in self._windows.items()
            if now - window.started_at < self._window_seconds
        }


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def enforce_limit(request: Request, scope: str, key: str, limit: int, window_seconds: int) -> None:
    """Count one request against a named limit, raising 429 when it is exhausted.

    Limiters are kept per application so that each app instance starts with empty counters.
    """
    state = request.app.state
    if not hasattr(state, "rate_limiters"):
        state.rate_limiters = {}
    limiters: dict[str, RateLimiter] = state.rate_limiters
    if scope not in limiters:
        limiters[scope] = RateLimiter(limit, window_seconds)
    limiter = limiters[scope]
    result = limiter.hit(key)
    if not result.allowed:
        raise AppError(
            429,
            "rate_limited",
            "Too many requests. Try again later.",
            headers={"Retry-After": str(result.retry_after_seconds)},
        )


def limit_by_ip(
    scope: str, limit: Callable[[], int], window_seconds: Callable[[], int]
) -> Callable[[Request], None]:
    """A dependency that limits a route per client IP, with values read from settings."""

    def dependency(request: Request) -> None:
        enforce_limit(request, scope, client_ip(request), limit(), window_seconds())

    return dependency
