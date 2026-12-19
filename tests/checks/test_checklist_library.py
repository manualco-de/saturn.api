import json
from pathlib import Path

import httpx
import pytest

from app.checks.base import Check
from app.checks.definitions import CheckDocument
from app.checks.evidence import mask_secret
from app.checks.rules.engine import build_rule_check
from app.checks.service import parse_checklist
from tests.fakes.dns import FakeDnsResolver
from tests.fakes.scan import make_context

CHECKLIST_DIRECTORY = Path(__file__).parents[2] / "checklist"
SITES_DIRECTORY = Path(__file__).parents[1] / "fixtures" / "sites"

EXPECTED_KEYS = {
    "headers": {
        "missing-csp",
        "missing-x-content-type-options",
        "missing-x-frame-options",
        "missing-referrer-policy",
        "missing-permissions-policy",
        "cors-allows-any-origin",
    },
    "tls": {"missing-hsts"},
    "exposure": {"server-version-banner", "x-powered-by-banner"},
    "cookies": {"cookie-missing-secure", "cookie-missing-httponly", "cookie-missing-samesite"},
    "secrets": {
        "stripe-secret-key-exposed",
        "aws-access-key-exposed",
        "private-key-exposed",
        "github-token-exposed",
        "openai-key-exposed",
    },
    "components": {"script-without-sri"},
    "dns": {"missing-dmarc", "missing-spf", "missing-caa"},
}
HEADER_FILES = ("headers", "tls", "exposure", "cookies")

# Fake keys are assembled here so no committed file holds a full secret.
FAKE_SECRETS = {
    "stripe-secret-key-exposed": "sk_live_" + "A1b2C3d4E5f6G7h8I9j0K1l2",
    "aws-access-key-exposed": "AKIA" + "ABCDEFGHIJKLMNOP",
    "private-key-exposed": "-----BEGIN RSA " + "PRIVATE KEY-----",
    "github-token-exposed": "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "openai-key-exposed": "sk-proj-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6",
}


def load_documents(name: str) -> list[CheckDocument]:
    return parse_checklist((CHECKLIST_DIRECTORY / f"{name}.yaml").read_text())


def load_site(name: str) -> dict[str, httpx.Response]:
    recorded = json.loads((SITES_DIRECTORY / f"{name}.json").read_text())
    return {"/": httpx.Response(recorded["status"], headers=recorded["headers"])}


def load_fixture(name: str) -> str:
    return (SITES_DIRECTORY / name).read_text()


def page(name: str, scripts: dict[str, str] | None = None) -> dict[str, httpx.Response]:
    responses = {"/": httpx.Response(200, text=load_fixture(name))}
    for path, text in (scripts or {}).items():
        responses[path] = httpx.Response(200, text=text)
    return responses


def check_for(key: str) -> Check:
    (document,) = [d for name in EXPECTED_KEYS for d in load_documents(name) if d.key == key]
    return build_rule_check(document.key, document.definition)


ALL_DOCUMENTS = [document for name in EXPECTED_KEYS for document in load_documents(name)]
HEADER_DOCUMENTS = [document for name in HEADER_FILES for document in load_documents(name)]
SECRET_KEYS = sorted(EXPECTED_KEYS["secrets"])


@pytest.mark.parametrize("name", EXPECTED_KEYS)
def test_file_holds_exactly_the_planned_checks(name: str) -> None:
    documents = load_documents(name)

    assert {document.key for document in documents} == EXPECTED_KEYS[name]
    assert all(document.category == name for document in documents)
    assert all(document.tier == "passive" for document in documents)


@pytest.mark.parametrize("document", HEADER_DOCUMENTS, ids=lambda document: document.key)
async def test_check_passes_the_hardened_site(document: CheckDocument) -> None:
    check = build_rule_check(document.key, document.definition)

    assert await check.run(make_context(load_site("hardened"))) == []


@pytest.mark.parametrize("document", HEADER_DOCUMENTS, ids=lambda document: document.key)
async def test_check_fails_the_bare_site(document: CheckDocument) -> None:
    check = build_rule_check(document.key, document.definition)

    assert await check.run(make_context(load_site("bare")))


@pytest.mark.parametrize("document", ALL_DOCUMENTS, ids=lambda document: document.key)
def test_text_does_not_mention_internal_names(document: CheckDocument) -> None:
    text = f"{document.title} {document.explanation}".lower()

    assert not any(word in text for word in ("rule", "definition", "regex", "pattern"))


@pytest.mark.parametrize("key", SECRET_KEYS)
async def test_secret_check_finds_its_fake_key_and_stores_only_the_masked_value(key: str) -> None:
    secret = FAKE_SECRETS[key]
    responses = page("clean.html", {"/app.js": f'const value = "{secret}";'})

    evidence = await check_for(key).run(make_context(responses))

    assert [item["url"] for item in evidence] == ["https://example.com/app.js"]
    assert secret not in str(evidence)
    assert evidence[0]["match"] == mask_secret(secret)


@pytest.mark.parametrize("key", SECRET_KEYS)
async def test_secret_check_ignores_the_clean_site(key: str) -> None:
    responses = page("clean.html", {"/app.js": load_fixture("clean-app.js")})

    assert await check_for(key).run(make_context(responses)) == []


@pytest.mark.parametrize(
    ("fixture", "fires"),
    [
        ("external-script.html", True),
        ("external-script-with-integrity.html", False),
        ("same-host-script.html", False),
        ("clean.html", False),
    ],
)
async def test_script_without_sri(fixture: str, fires: bool) -> None:
    evidence = await check_for("script-without-sri").run(make_context(page(fixture)))

    assert bool(evidence) is fires


CONFIGURED_DOMAIN_ANSWERS = {
    ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"],
    ("example.com", "TXT"): ["v=spf1 include:_spf.example.net -all"],
    ("example.com", "CAA"): ['0 issue "letsencrypt.org"'],
}


@pytest.mark.parametrize("key", sorted(EXPECTED_KEYS["dns"]))
async def test_dns_check_passes_the_fully_configured_domain(key: str) -> None:
    context = make_context(dns_answers=CONFIGURED_DOMAIN_ANSWERS)

    assert await check_for(key).run(context) == []


@pytest.mark.parametrize("key", sorted(EXPECTED_KEYS["dns"]))
async def test_dns_check_fires_for_the_empty_domain(key: str) -> None:
    assert await check_for(key).run(make_context())


async def test_dmarc_check_queries_the_registrable_domain_of_the_hostname() -> None:
    context = make_context(hostname="www.example.com")

    await check_for("missing-dmarc").run(context)

    assert isinstance(context.resolver, FakeDnsResolver)
    assert context.resolver.calls == [("_dmarc.example.com", "TXT")]
