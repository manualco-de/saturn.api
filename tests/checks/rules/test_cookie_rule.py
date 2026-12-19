import httpx

from app.checks.definitions import CookieRule
from app.checks.rules.cookie import CookieRuleCheck
from tests.fakes.scan import make_context


def check_for(require: list[str], name_pattern: str = "") -> CookieRuleCheck:
    rule = CookieRule(type="cookie", name_pattern=name_pattern, require=require)
    return CookieRuleCheck("test-check", rule)


def homepage(*cookies: str) -> dict[str, httpx.Response]:
    headers = [("Set-Cookie", cookie) for cookie in cookies]
    return {"/": httpx.Response(200, headers=headers)}


async def test_reports_only_the_cookie_missing_a_flag() -> None:
    check = check_for(["secure", "httponly"])

    evidence = await check.run(
        make_context(homepage("sid=1; Secure; HttpOnly", "pref=2; Secure; Path=/"))
    )

    assert evidence == [{"url": "https://example.com/", "cookie": "pref", "missing": "HttpOnly"}]


async def test_lists_every_missing_flag() -> None:
    check = check_for(["secure", "httponly", "samesite"])

    evidence = await check.run(make_context(homepage("sid=1; HttpOnly")))

    assert [e["missing"] for e in evidence] == ["Secure, SameSite"]


async def test_name_pattern_filters_cookies() -> None:
    check = check_for(["secure"], name_pattern=r"^sess")

    evidence = await check.run(make_context(homepage("session=1", "_analytics=2")))

    assert [e["cookie"] for e in evidence] == ["session"]


async def test_attributes_are_recognised_in_any_letter_case() -> None:
    check = check_for(["secure", "httponly", "samesite"])

    evidence = await check.run(make_context(homepage("sid=1; secure; HTTPONLY; samesite=lax")))

    assert evidence == []


async def test_no_set_cookie_header_gives_no_evidence() -> None:
    check = check_for(["secure"])

    assert await check.run(make_context(homepage())) == []
