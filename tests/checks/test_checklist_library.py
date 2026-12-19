import json
from pathlib import Path

import httpx
import pytest

from app.checks.definitions import CheckDocument
from app.checks.rules.engine import build_rule_check
from app.checks.service import parse_checklist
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
}


def load_documents(name: str) -> list[CheckDocument]:
    return parse_checklist((CHECKLIST_DIRECTORY / f"{name}.yaml").read_text())


def load_site(name: str) -> dict[str, httpx.Response]:
    recorded = json.loads((SITES_DIRECTORY / f"{name}.json").read_text())
    return {"/": httpx.Response(recorded["status"], headers=recorded["headers"])}


ALL_DOCUMENTS = [document for name in EXPECTED_KEYS for document in load_documents(name)]


@pytest.mark.parametrize("name", EXPECTED_KEYS)
def test_file_holds_exactly_the_planned_checks(name: str) -> None:
    documents = load_documents(name)

    assert {document.key for document in documents} == EXPECTED_KEYS[name]
    assert all(document.category == name for document in documents)
    assert all(document.tier == "passive" for document in documents)


@pytest.mark.parametrize("document", ALL_DOCUMENTS, ids=lambda document: document.key)
async def test_check_passes_the_hardened_site(document: CheckDocument) -> None:
    check = build_rule_check(document.key, document.definition)

    assert await check.run(make_context(load_site("hardened"))) == []


@pytest.mark.parametrize("document", ALL_DOCUMENTS, ids=lambda document: document.key)
async def test_check_fails_the_bare_site(document: CheckDocument) -> None:
    check = build_rule_check(document.key, document.definition)

    assert await check.run(make_context(load_site("bare")))


@pytest.mark.parametrize("document", ALL_DOCUMENTS, ids=lambda document: document.key)
def test_text_does_not_mention_internal_names(document: CheckDocument) -> None:
    text = f"{document.title} {document.explanation}".lower()

    assert not any(word in text for word in ("rule", "definition", "regex", "pattern"))
