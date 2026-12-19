from typing import Any

import pytest
from pydantic import ValidationError

from app.checks.definitions import CheckDocument, validate_fix_prompt

MISSING_CSP: dict[str, Any] = {
    "key": "missing-csp",
    "title": "No Content-Security-Policy header",
    "category": "headers",
    "tier": "passive",
    "severity": "medium",
    "explanation": "Without a Content-Security-Policy, any script can run.",
    "fix_prompt": "My site at {url} sends no CSP. Add one for my {stack} app.",
    "definition": {"type": "header", "name": "Content-Security-Policy", "expect": "present"},
}

EXPOSED_ENV_FILE: dict[str, Any] = {
    "key": "exposed-env-file",
    "title": "Environment file is publicly downloadable",
    "category": "exposure",
    "tier": "verified",
    "severity": "critical",
    "explanation": "Your .env file can be downloaded by anyone.",
    "fix_prompt": "My site at {url} serves its .env file publicly.",
    "definition": {
        "type": "path",
        "path": "/.env",
        "match": {"status": 200, "body_regex": "^[A-Z_]+=.+"},
    },
}


def document(**changes: Any) -> dict[str, Any]:
    return {**MISSING_CSP, **changes}


def definition(**changes: Any) -> dict[str, Any]:
    return document(definition={**MISSING_CSP["definition"], **changes})


def test_the_missing_csp_example_is_valid() -> None:
    assert CheckDocument.model_validate(MISSING_CSP).definition.type == "header"


def test_the_exposed_env_file_example_is_rejected_because_path_is_not_a_rule_type() -> None:
    with pytest.raises(ValidationError):
        CheckDocument.model_validate(EXPOSED_ENV_FILE)


@pytest.mark.parametrize(
    "invalid",
    [
        definition(unknown="field"),
        definition(type="whatever"),
        definition(type="path"),
        definition(expect="matches"),
        definition(expect="not_matches"),
        definition(expect="matches", pattern="(unclosed"),
        definition(expect="matches", pattern="a" * 501),
        document(fix_prompt="Leaked {secret}"),
        document(key="Missing CSP"),
        document(key="Missing-csp"),
        document(key="missing--csp"),
        document(title="t" * 121),
        document(explanation="e" * 2001),
        document(fix_prompt="p" * 4001),
        document(category="unknown"),
        document(extra="field"),
        document(
            definition={"type": "cookie", "require": []},
        ),
        document(
            definition={"type": "cookie", "require": ["secure"], "name_pattern": "("},
        ),
        document(definition={"type": "body", "scope": "page", "pattern": "(", "expect": "absent"}),
        document(
            definition={
                "type": "dns",
                "name": "{domain}",
                "record_type": "TXT",
                "expect": "matches",
            }
        ),
        document(
            definition={"type": "dns", "name": "{domain}", "record_type": "A", "expect": "present"}
        ),
    ],
)
def test_invalid_documents_are_rejected(invalid: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        CheckDocument.model_validate(invalid)


@pytest.mark.parametrize(
    "valid_definition",
    [
        {"type": "header", "name": "Server", "expect": "not_matches", "pattern": r"\d"},
        {"type": "cookie", "require": ["secure", "httponly"]},
        {"type": "body", "scope": "all", "pattern": "sk_live_x", "expect": "absent", "mask": True},
        {
            "type": "dns",
            "name": "_dmarc.{domain}",
            "record_type": "TXT",
            "expect": "matches",
            "pattern": "^v=DMARC1",
        },
        {"type": "dns", "name": "{domain}", "record_type": "CAA", "expect": "present"},
    ],
)
def test_each_rule_type_is_accepted(valid_definition: dict[str, Any]) -> None:
    CheckDocument.model_validate(document(definition=valid_definition))


def test_validate_fix_prompt_accepts_the_allowed_placeholders() -> None:
    text = "{url} {hostname} {stack} {evidence}"

    assert validate_fix_prompt(text) == text


@pytest.mark.parametrize("text", ["Leaked {secret}", "Broken {", "Positional {} and {0}"])
def test_validate_fix_prompt_rejects_other_placeholders(text: str) -> None:
    with pytest.raises(ValueError):
        validate_fix_prompt(text)
