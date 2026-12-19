import httpx

from app.checks.definitions import HeaderRule
from app.checks.rules.header import HeaderRuleCheck
from tests.fakes.scan import make_context


def check_for(name: str, expect: str, pattern: str | None = None) -> HeaderRuleCheck:
    rule = HeaderRule(type="header", name=name, expect=expect, pattern=pattern)
    return HeaderRuleCheck("test-check", rule)


def homepage(**headers: str) -> dict[str, httpx.Response]:
    return {"/": httpx.Response(200, headers=headers)}


async def test_present_gives_evidence_only_when_the_header_is_missing() -> None:
    check = check_for("X-Frame-Options", "present")

    missing = await check.run(make_context(homepage()))
    found = await check.run(make_context(homepage(**{"X-Frame-Options": "DENY"})))

    assert missing == [{"url": "https://example.com/", "header": "X-Frame-Options (missing)"}]
    assert found == []


async def test_absent_gives_evidence_when_the_header_is_set() -> None:
    check = check_for("X-Powered-By", "absent")

    found = await check.run(make_context(homepage(**{"X-Powered-By": "PHP/8.1"})))
    missing = await check.run(make_context(homepage()))

    assert found == [{"url": "https://example.com/", "header": "X-Powered-By: PHP/8.1"}]
    assert missing == []


async def test_matches_gives_evidence_when_missing_or_not_matching() -> None:
    check = check_for("X-Content-Type-Options", "matches", r"(?i)^nosniff$")

    missing = await check.run(make_context(homepage()))
    wrong = await check.run(make_context(homepage(**{"X-Content-Type-Options": "other"})))
    good = await check.run(make_context(homepage(**{"X-Content-Type-Options": "nosniff"})))

    assert [e["header"] for e in missing] == ["X-Content-Type-Options (missing)"]
    assert [e["header"] for e in wrong] == ["X-Content-Type-Options: other"]
    assert good == []


async def test_not_matches_gives_evidence_when_present_and_matching() -> None:
    check = check_for("Server", "not_matches", r"\d")

    versioned = await check.run(make_context(homepage(Server="nginx/1.18.0")))
    plain = await check.run(make_context(homepage(Server="nginx")))
    missing = await check.run(make_context(homepage()))

    assert [e["header"] for e in versioned] == ["Server: nginx/1.18.0"]
    assert plain == []
    assert missing == []


async def test_header_names_match_case_insensitively() -> None:
    check = check_for("content-security-policy", "present")

    evidence = await check.run(
        make_context(homepage(**{"Content-Security-Policy": "default-src 'self'"}))
    )

    assert evidence == []
