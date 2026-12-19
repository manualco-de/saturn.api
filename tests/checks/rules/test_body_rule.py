import httpx

from app.checks.definitions import BodyRule
from app.checks.rules.body import BodyRuleCheck
from tests.fakes.scan import make_context

STRIPE_KEY = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
STRIPE_PATTERN = r"sk_live_[0-9a-zA-Z]{24}"


def check_for(
    pattern: str, scope: str = "all", expect: str = "absent", mask: bool = False
) -> BodyRuleCheck:
    rule = BodyRule(type="body", scope=scope, pattern=pattern, expect=expect, mask=mask)
    return BodyRuleCheck("test-check", rule)


def html(*sources: str, body: str = "") -> httpx.Response:
    scripts = "".join(f'<script src="{source}"></script>' for source in sources)
    return httpx.Response(200, text=f"<html>{scripts}{body}</html>")


def script(text: str) -> httpx.Response:
    return httpx.Response(200, text=text)


async def test_secret_in_same_host_script_is_found_and_only_stored_masked() -> None:
    responses = {"/": html("/app.js"), "/app.js": script(f'const key = "{STRIPE_KEY}";')}

    evidence = await check_for(STRIPE_PATTERN, "scripts", mask=True).run(make_context(responses))

    assert evidence == [{"url": "https://example.com/app.js", "match": "sk_l…p7dc"}]
    assert STRIPE_KEY not in str(evidence)


async def test_unmasked_rule_keeps_the_match() -> None:
    responses = {"/": html(body="debug=true")}

    evidence = await check_for("debug=true", "page").run(make_context(responses))

    assert evidence == [{"url": "https://example.com/", "match": "debug=true"}]


async def test_page_scope_does_not_fetch_scripts() -> None:
    requests: list[httpx.Request] = []
    responses = {"/": html("/app.js"), "/app.js": script(STRIPE_KEY)}

    context = make_context(responses, requests=requests)

    evidence = await check_for(STRIPE_PATTERN, "page").run(context)

    assert evidence == []
    assert [r.url.path for r in requests] == ["/"]


async def test_relative_src_is_resolved_and_other_hosts_are_never_requested() -> None:
    requests: list[httpx.Request] = []
    responses = {
        "/": html("static/app.js", "https://cdn.other.com/lib.js", "//cdn.other.com/b.js"),
        "/static/app.js": script("nothing here"),
    }

    await check_for("secret", "scripts").run(make_context(responses, requests=requests))

    assert sorted(r.url.path for r in requests) == ["/", "/static/app.js"]
    assert {r.headers["host"] for r in requests} == {"example.com"}


async def test_only_the_first_twenty_scripts_are_fetched() -> None:
    requests: list[httpx.Request] = []
    sources = [f"/s{number}.js" for number in range(25)]
    responses = {"/": html(*sources)}

    await check_for("secret", "scripts").run(make_context(responses, requests=requests))

    assert len(requests) == 21


async def test_hostname_placeholder_matches_the_literal_hostname_only() -> None:
    check = check_for(r"https?://{hostname}/admin", "page")

    hit = await check.run(make_context({"/": html(body="http://example.com/admin")}))
    miss = await check.run(make_context({"/": html(body="http://exampleXcom/admin")}))

    assert len(hit) == 1
    assert miss == []


async def test_present_gives_evidence_only_when_nothing_matches() -> None:
    check = check_for("csp-report", "page", expect="present")

    missing = await check.run(make_context({"/": html(body="hello")}))
    found = await check.run(make_context({"/": html(body="csp-report")}))

    assert missing == [{"url": "https://example.com/", "match": "(not found)"}]
    assert found == []


async def test_at_most_five_items_are_reported() -> None:
    check = check_for("x", "page")

    evidence = await check.run(make_context({"/": html(body="x" * 9)}))

    assert len(evidence) == 5
