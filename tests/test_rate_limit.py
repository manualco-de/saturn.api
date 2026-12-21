import pytest
from httpx import AsyncClient

from app.core.config import get_settings
from app.core.rate_limit import RateLimiter
from tests.auth.test_login import login


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_requests_under_the_limit_pass() -> None:
    limiter = RateLimiter(limit=3, window_seconds=60, clock=FakeClock())

    assert all(limiter.hit("a").allowed for _ in range(3))


def test_the_request_over_the_limit_is_refused_with_the_time_left() -> None:
    clock = FakeClock()
    limiter = RateLimiter(limit=2, window_seconds=60, clock=clock)
    limiter.hit("a")
    limiter.hit("a")
    clock.now += 10.5

    result = limiter.hit("a")

    assert not result.allowed
    assert result.retry_after_seconds == 50


def test_the_window_resets_after_it_ends() -> None:
    clock = FakeClock()
    limiter = RateLimiter(limit=1, window_seconds=60, clock=clock)
    limiter.hit("a")
    assert not limiter.hit("a").allowed

    clock.now += 60

    assert limiter.hit("a").allowed


def test_keys_are_counted_separately() -> None:
    limiter = RateLimiter(limit=1, window_seconds=60, clock=FakeClock())
    limiter.hit("a")

    assert limiter.hit("b").allowed


async def test_the_11th_login_for_the_same_ip_and_email_is_refused(client: AsyncClient) -> None:
    for _ in range(10):
        assert (await login(client)).status_code == 401

    response = await login(client)

    assert response.status_code == 429
    assert response.json()["error"]["code"] == "rate_limited"
    assert int(response.headers["retry-after"]) > 0


async def test_another_email_has_its_own_login_allowance(client: AsyncClient) -> None:
    for _ in range(10):
        await login(client)

    response = await login(client, email="other@example.com")

    assert response.status_code == 401


async def test_the_6th_registration_from_one_ip_is_refused(client: AsyncClient) -> None:
    for number in range(5):
        response = await client.post(
            "/api/auth/register",
            json={
                "email": f"user{number}@example.com",
                "password": "a-long-enough-password",
                "accepted_terms": True,
                "terms_version": "2026-12",
            },
        )
        assert response.status_code == 202

    response = await client.post(
        "/api/auth/register",
        json={
            "email": "user6@example.com",
            "password": "a-long-enough-password",
            "accepted_terms": True,
            "terms_version": "2026-12",
        },
    )

    assert response.status_code == 429
    assert response.json()["error"]["code"] == "rate_limited"


async def test_limits_come_from_settings(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LOGIN_PAIR_LIMIT", "1")
    get_settings.cache_clear()
    await login(client)

    assert (await login(client)).status_code == 429
