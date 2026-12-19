from datetime import UTC, datetime

import pytest
import yaml
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.models import User
from app.checks.enums import Category, CheckKind, CheckStatus, Severity, Tier
from app.checks.models import Check
from app.core.security import hash_password
from tests.auth.test_login import access_cookie

URL = "/api/admin/checks"


async def add_user(session: AsyncSession, email: str, is_admin: bool) -> User:
    user = User(
        email=email,
        password_hash=hash_password("a-long-enough-password"),
        is_email_verified=True,
        is_admin=is_admin,
    )
    session.add(user)
    await session.commit()
    return user


async def add_check(
    session: AsyncSession,
    key: str,
    category: Category = Category.HEADERS,
    status: CheckStatus = CheckStatus.DRAFT,
) -> Check:
    check = Check(
        key=key,
        title=f"Title of {key}",
        category=category,
        kind=CheckKind.RULE,
        tier=Tier.PASSIVE,
        severity=Severity.MEDIUM,
        status=status,
        explanation="Why it matters.",
        fix_prompt="Fix {url}.",
        definition={"type": "header", "name": "X-Test", "expect": "present"},
    )
    session.add(check)
    await session.commit()
    return check


@pytest.fixture
async def admin(db_session: AsyncSession) -> User:
    return await add_user(db_session, "admin@example.com", is_admin=True)


@pytest.fixture
async def member(db_session: AsyncSession) -> User:
    return await add_user(db_session, "member@example.com", is_admin=False)


@pytest.mark.parametrize("method", ["get", "patch"])
async def test_without_a_session_the_endpoints_return_401(client: AsyncClient, method: str) -> None:
    response = await client.request(method, f"{URL}/missing-csp" if method == "patch" else URL)

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "not_authenticated"


@pytest.mark.parametrize("method", ["get", "patch"])
async def test_a_non_admin_gets_403(client: AsyncClient, member: User, method: str) -> None:
    path = f"{URL}/missing-csp" if method == "patch" else URL

    response = await client.request(
        method, path, headers=access_cookie(member), json={"status": "enabled"}
    )

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "admin_required"


async def test_the_list_is_ordered_by_category_then_key(
    client: AsyncClient, db_session: AsyncSession, admin: User
) -> None:
    await add_check(db_session, "b-check", Category.HEADERS)
    await add_check(db_session, "z-check", Category.COOKIES)
    await add_check(db_session, "a-check", Category.HEADERS)

    response = await client.get(URL, headers=access_cookie(admin))

    assert response.status_code == 200
    assert [item["key"] for item in response.json()] == ["z-check", "a-check", "b-check"]


async def test_the_list_items_match_the_check_item_shape(
    client: AsyncClient, db_session: AsyncSession, admin: User
) -> None:
    await add_check(db_session, "missing-csp")

    item = (await client.get(URL, headers=access_cookie(admin))).json()[0]

    assert set(item) == {
        "key",
        "title",
        "category",
        "kind",
        "tier",
        "severity",
        "status",
        "explanation",
        "fix_prompt",
        "definition",
        "version",
        "updated_at",
    }
    assert item["fix_prompt"] == "Fix {url}."
    assert item["definition"] == {"type": "header", "name": "X-Test", "expect": "present"}
    assert item["version"] == 1
    datetime.fromisoformat(item["updated_at"]).astimezone(UTC)


async def test_enabling_a_draft_bumps_the_version(
    client: AsyncClient, db_session: AsyncSession, admin: User
) -> None:
    await add_check(db_session, "missing-csp")

    response = await client.patch(
        f"{URL}/missing-csp", headers=access_cookie(admin), json={"status": "enabled"}
    )

    assert response.status_code == 200
    assert response.json()["status"] == "enabled"
    assert response.json()["version"] == 2


async def test_editing_severity_and_wording(
    client: AsyncClient, db_session: AsyncSession, admin: User
) -> None:
    await add_check(db_session, "missing-csp")
    changes = {
        "severity": "high",
        "title": "New title",
        "explanation": "New explanation.",
        "fix_prompt": "Fix {hostname} using {stack}.",
    }

    response = await client.patch(f"{URL}/missing-csp", headers=access_cookie(admin), json=changes)

    assert response.status_code == 200
    assert {name: response.json()[name] for name in changes} == changes
    assert response.json()["version"] == 2


async def test_patching_the_current_values_leaves_the_version_unchanged(
    client: AsyncClient, db_session: AsyncSession, admin: User
) -> None:
    await add_check(db_session, "missing-csp", status=CheckStatus.ENABLED)

    response = await client.patch(
        f"{URL}/missing-csp",
        headers=access_cookie(admin),
        json={"status": "enabled", "severity": "medium"},
    )

    assert response.status_code == 200
    assert response.json()["version"] == 1


async def test_patching_an_unknown_key_returns_404(client: AsyncClient, admin: User) -> None:
    response = await client.patch(
        f"{URL}/nope", headers=access_cookie(admin), json={"status": "enabled"}
    )

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "check_not_found"


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"status": "draft"},
        {"severity": "catastrophic"},
        {"fix_prompt": "Leaked {secret}"},
        {"title": ""},
        {"explanation": "   "},
        {"title": None},
    ],
)
async def test_an_invalid_patch_returns_422(
    client: AsyncClient, db_session: AsyncSession, admin: User, body: dict[str, object]
) -> None:
    await add_check(db_session, "missing-csp")

    response = await client.patch(f"{URL}/missing-csp", headers=access_cookie(admin), json=body)

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


IMPORT_URL = f"{URL}/import"


def checklist_entry(key: str, **overrides: object) -> dict[str, object]:
    return {
        "key": key,
        "title": f"Title of {key}",
        "category": "headers",
        "tier": "passive",
        "severity": "low",
        "explanation": "Explanation.",
        "fix_prompt": "Fix {url}.",
        "definition": {"type": "header", "name": "X-Test", "expect": "present"},
    } | overrides


def import_body(*entries: dict[str, object]) -> dict[str, str]:
    return {"yaml": yaml.safe_dump(list(entries), sort_keys=False)}


async def test_importing_a_valid_file_reports_each_key_and_creates_drafts(
    client: AsyncClient, admin: User, db_session: AsyncSession
) -> None:
    await add_check(db_session, "old-check")
    body = import_body(checklist_entry("new-check"), checklist_entry("old-check", title="Renamed"))

    response = await client.post(IMPORT_URL, headers=access_cookie(admin), json=body)

    assert response.status_code == 200
    assert response.json() == {"created": ["new-check"], "updated": ["old-check"], "unchanged": []}
    created = (await db_session.scalars(select(Check).where(Check.key == "new-check"))).one()
    assert created.status == CheckStatus.DRAFT


async def test_an_invalid_entry_returns_422_and_saves_nothing(
    client: AsyncClient, admin: User, db_session: AsyncSession
) -> None:
    body = import_body(checklist_entry("good-check"), checklist_entry("bad-check", severity="huge"))

    response = await client.post(IMPORT_URL, headers=access_cookie(admin), json=body)

    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "invalid_checklist"
    assert any(name.startswith("bad-check.") for name in error["fields"])
    assert (await db_session.scalars(select(Check))).all() == []


async def test_a_body_over_one_megabyte_returns_422(client: AsyncClient, admin: User) -> None:
    response = await client.post(
        IMPORT_URL, headers=access_cookie(admin), json={"yaml": "#" * 1_000_001}
    )

    assert response.status_code == 422


async def test_import_requires_a_session(client: AsyncClient) -> None:
    response = await client.post(IMPORT_URL, json={"yaml": "[]"})

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "not_authenticated"


async def test_import_is_forbidden_for_a_non_admin(client: AsyncClient, member: User) -> None:
    response = await client.post(IMPORT_URL, headers=access_cookie(member), json={"yaml": "[]"})

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "admin_required"
