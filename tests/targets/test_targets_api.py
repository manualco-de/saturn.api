import uuid
from collections.abc import Callable
from datetime import UTC, datetime

import pytest
from fastapi import FastAPI
from httpx import AsyncClient, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.models import User
from app.core.config import get_settings
from app.core.dns import get_dns_resolver
from app.core.security import hash_password
from app.scans.models import Scan
from app.targets.models import Target
from tests.auth.test_login import access_cookie
from tests.fakes.dns import FakeDnsResolver


async def make_user(session: AsyncSession, email: str) -> User:
    user = User(email=email, password_hash=hash_password("a-long-enough-password"))
    session.add(user)
    await session.commit()
    return user


@pytest.fixture
async def owner(db_session: AsyncSession) -> User:
    return await make_user(db_session, "owner@example.com")


@pytest.fixture
async def other(db_session: AsyncSession) -> User:
    return await make_user(db_session, "other@example.com")


async def add_target(client: AsyncClient, user: User, hostname: str = "example.com") -> dict:  # type: ignore[type-arg]
    response = await client.post(
        "/api/targets",
        json={"hostname": hostname, "authority_confirmed": True},
        headers=access_cookie(user),
    )
    assert response.status_code == 201
    return response.json()  # type: ignore[no-any-return]


async def test_create_returns_the_target_with_its_verification_record(
    client: AsyncClient, owner: User
) -> None:
    response = await client.post(
        "/api/targets",
        json={"hostname": "HTTPS://WWW.Example.com/x", "authority_confirmed": True},
        headers=access_cookie(owner),
    )

    assert response.status_code == 201
    body = response.json()
    assert body["hostname"] == "www.example.com"
    assert body["verified"] is False
    assert body["verified_at"] is None
    assert body["verification"]["record_type"] == "TXT"
    assert body["verification"]["record_name"] == "_saturn-verify.www.example.com"
    assert body["verification"]["record_value"].startswith("saturn-verify=")


async def test_adding_the_same_hostname_twice_conflicts(client: AsyncClient, owner: User) -> None:
    await add_target(client, owner)

    response = await client.post(
        "/api/targets",
        json={"hostname": "Example.com", "authority_confirmed": True},
        headers=access_cookie(owner),
    )

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "target_exists"


async def test_two_users_may_add_the_same_hostname(
    client: AsyncClient, owner: User, other: User
) -> None:
    first = await add_target(client, owner)
    second = await add_target(client, other)

    assert first["id"] != second["id"]
    assert first["verification"]["record_value"] != second["verification"]["record_value"]


async def test_invalid_hostname_is_rejected_on_the_hostname_field(
    client: AsyncClient, owner: User
) -> None:
    response = await client.post(
        "/api/targets",
        json={"hostname": "localhost", "authority_confirmed": True},
        headers=access_cookie(owner),
    )

    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "invalid_hostname"
    assert "hostname" in error["fields"]


async def test_create_stores_the_authority_confirmation_time(
    client: AsyncClient, db_session: AsyncSession, owner: User
) -> None:
    created = await add_target(client, owner)

    target = await db_session.get(Target, uuid.UUID(created["id"]))

    assert target is not None
    assert target.authority_confirmed_at is not None


@pytest.mark.parametrize("body_extra", [{}, {"authority_confirmed": False}])
async def test_create_without_authority_confirmation_is_rejected(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    body_extra: dict,  # type: ignore[type-arg]
) -> None:
    response = await client.post(
        "/api/targets",
        json={"hostname": "example.com", **body_extra},
        headers=access_cookie(owner),
    )

    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "validation_error"
    assert "authority_confirmed" in error["fields"]
    assert await db_session.scalar(select(func.count()).select_from(Target)) == 0


async def test_list_is_newest_first_and_only_shows_own_targets(
    client: AsyncClient, db_session: AsyncSession, owner: User, other: User
) -> None:
    # Inserted directly: the test transaction gives every row the same now().
    for user, hostname, day in [
        (owner, "first.example.com", 1),
        (owner, "second.example.com", 2),
        (other, "other.example.com", 3),
    ]:
        db_session.add(
            Target(
                user_id=user.id,
                hostname=hostname,
                verification_token="token",
                created_at=datetime(2026, 12, day, tzinfo=UTC),
            )
        )
    await db_session.commit()

    response = await client.get("/api/targets", headers=access_cookie(owner))

    assert [item["hostname"] for item in response.json()] == [
        "second.example.com",
        "first.example.com",
    ]


async def test_get_returns_the_target(client: AsyncClient, owner: User) -> None:
    created = await add_target(client, owner)

    response = await client.get(f"/api/targets/{created['id']}", headers=access_cookie(owner))

    assert response.status_code == 200
    assert response.json() == created


async def test_delete_removes_the_target(client: AsyncClient, owner: User) -> None:
    created = await add_target(client, owner)

    deleted = await client.delete(f"/api/targets/{created['id']}", headers=access_cookie(owner))
    fetched = await client.get(f"/api/targets/{created['id']}", headers=access_cookie(owner))

    assert deleted.status_code == 204
    assert fetched.status_code == 404


@pytest.mark.parametrize("method", ["get", "delete"])
async def test_another_users_target_is_not_found(
    client: AsyncClient, owner: User, other: User, method: str
) -> None:
    created = await add_target(client, owner)

    response = await client.request(
        method, f"/api/targets/{created['id']}", headers=access_cookie(other)
    )

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "target_not_found"
    still_there = await client.get(f"/api/targets/{created['id']}", headers=access_cookie(owner))
    assert still_there.status_code == 200


async def test_unknown_target_is_not_found(client: AsyncClient, owner: User) -> None:
    response = await client.get(f"/api/targets/{uuid.uuid4()}", headers=access_cookie(owner))

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "target_not_found"


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("get", "/api/targets"),
        ("post", "/api/targets"),
        ("get", f"/api/targets/{uuid.uuid4()}"),
        ("delete", f"/api/targets/{uuid.uuid4()}"),
    ],
)
async def test_every_route_requires_a_session(client: AsyncClient, method: str, path: str) -> None:
    body = {"hostname": "example.com"} if method == "post" else None

    response = await client.request(method, path, json=body)

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "not_authenticated"


@pytest.fixture
def dns_answers(app: FastAPI) -> Callable[..., FakeDnsResolver]:
    def install(
        answers: dict[tuple[str, str], list[str]] | None = None,
        failing: set[tuple[str, str]] | None = None,
    ) -> FakeDnsResolver:
        resolver = FakeDnsResolver(answers, failing)
        app.dependency_overrides[get_dns_resolver] = lambda: resolver
        return resolver

    return install


def record_of(target: dict) -> tuple[str, str]:  # type: ignore[type-arg]
    return target["verification"]["record_name"], target["verification"]["record_value"]


async def verify(client: AsyncClient, user: User, target_id: str) -> Response:
    return await client.post(f"/api/targets/{target_id}/verify", headers=access_cookie(user))


async def test_verify_succeeds_when_the_txt_record_matches(
    client: AsyncClient, owner: User, dns_answers: Callable[..., FakeDnsResolver]
) -> None:
    target = await add_target(client, owner)
    name, value = record_of(target)
    dns_answers({(name, "TXT"): ["other", value]})

    response = await verify(client, owner, target["id"])

    assert response.status_code == 200
    assert response.json()["verified"] is True
    assert response.json()["verified_at"] is not None


async def test_verify_keeps_the_earlier_timestamp(
    client: AsyncClient, owner: User, dns_answers: Callable[..., FakeDnsResolver]
) -> None:
    target = await add_target(client, owner)
    name, value = record_of(target)
    dns_answers({(name, "TXT"): [value]})

    first = (await verify(client, owner, target["id"])).json()["verified_at"]
    second = (await verify(client, owner, target["id"])).json()["verified_at"]

    assert first == second


@pytest.mark.parametrize("case", ["missing", "wrong_token", "lookup_error"])
async def test_verify_fails_when_the_record_is_not_proven(
    client: AsyncClient, owner: User, dns_answers: Callable[..., FakeDnsResolver], case: str
) -> None:
    target = await add_target(client, owner)
    name, _ = record_of(target)
    answers = {"missing": {}, "wrong_token": {(name, "TXT"): ["saturn-verify=nope"]}}
    dns_answers(answers.get(case), {(name, "TXT")} if case == "lookup_error" else None)

    response = await verify(client, owner, target["id"])

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "verification_failed"
    assert name in response.json()["error"]["message"]


async def test_failed_verify_clears_an_earlier_verification(
    client: AsyncClient, owner: User, dns_answers: Callable[..., FakeDnsResolver]
) -> None:
    target = await add_target(client, owner)
    name, value = record_of(target)
    dns_answers({(name, "TXT"): [value]})
    await verify(client, owner, target["id"])
    dns_answers()

    failed = await verify(client, owner, target["id"])
    current = await client.get(f"/api/targets/{target['id']}", headers=access_cookie(owner))

    assert failed.status_code == 422
    assert current.json()["verified"] is False
    assert current.json()["verified_at"] is None


async def test_verify_another_users_target_is_not_found(
    client: AsyncClient, owner: User, other: User, dns_answers: Callable[..., FakeDnsResolver]
) -> None:
    target = await add_target(client, owner)
    dns_answers()

    response = await verify(client, other, target["id"])

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "target_not_found"


async def add_scan(session: AsyncSession, target_id: str, created_at: datetime, score: int) -> Scan:
    scan = Scan(
        target_id=uuid.UUID(target_id),
        tier="passive",
        status="completed",
        score=score,
        grade="B",
        created_at=created_at,
    )
    session.add(scan)
    await session.commit()
    return scan


async def test_a_target_without_scans_has_no_latest_scan(client: AsyncClient, owner: User) -> None:
    created = await add_target(client, owner)

    response = await client.get(f"/api/targets/{created['id']}", headers=access_cookie(owner))

    assert response.json()["latest_scan"] is None


async def test_latest_scan_is_the_newest_one(
    client: AsyncClient, db_session: AsyncSession, owner: User
) -> None:
    created = await add_target(client, owner)
    await add_scan(db_session, created["id"], datetime(2026, 1, 1, tzinfo=UTC), 40)
    newest = await add_scan(db_session, created["id"], datetime(2026, 3, 1, tzinfo=UTC), 84)
    await add_scan(db_session, created["id"], datetime(2026, 2, 1, tzinfo=UTC), 60)

    response = await client.get(f"/api/targets/{created['id']}", headers=access_cookie(owner))

    assert response.json()["latest_scan"]["id"] == str(newest.id)
    assert response.json()["latest_scan"]["score"] == 84


async def test_list_returns_the_right_latest_scan_for_each_target(
    client: AsyncClient, db_session: AsyncSession, owner: User
) -> None:
    first = await add_target(client, owner, "first.example.com")
    second = await add_target(client, owner, "second.example.com")
    third = await add_target(client, owner, "third.example.com")
    await add_scan(db_session, first["id"], datetime(2026, 1, 1, tzinfo=UTC), 10)
    await add_scan(db_session, first["id"], datetime(2026, 2, 1, tzinfo=UTC), 20)
    await add_scan(db_session, second["id"], datetime(2026, 1, 1, tzinfo=UTC), 70)

    response = await client.get("/api/targets", headers=access_cookie(owner))

    scores = {item["hostname"]: item["latest_scan"] for item in response.json()}
    assert scores["first.example.com"]["score"] == 20
    assert scores["second.example.com"]["score"] == 70
    assert scores["third.example.com"] is None
    assert third["latest_scan"] is None


async def test_adding_a_blocked_hostname_is_rejected_and_creates_no_target(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BLOCKED_HOSTNAMES", '["example.org"]')
    get_settings.cache_clear()

    response = await client.post(
        "/api/targets",
        json={"hostname": "Shop.Example.org", "authority_confirmed": True},
        headers=access_cookie(owner),
    )

    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "hostname_blocked"
    assert error["fields"]["hostname"] == "This hostname cannot be scanned with Saturn."
    assert await db_session.scalar(select(func.count()).select_from(Target)) == 0
