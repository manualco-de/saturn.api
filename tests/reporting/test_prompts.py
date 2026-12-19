from dataclasses import dataclass

from app.checks.enums import Severity
from app.reporting.prompts import (
    EVIDENCE_MAX_LENGTH,
    combined_fix_prompt,
    describe_evidence,
    render_fix_prompt,
)

VALUES = {"url": "https://a.test/x", "hostname": "a.test", "stack": "nginx", "evidence": "k: v"}


@dataclass(frozen=True)
class Finding:
    severity: Severity
    title: str
    fix_prompt: str


def test_all_placeholders_are_replaced() -> None:
    template = "{url} {hostname} {stack} {evidence}"
    assert render_fix_prompt(template, **VALUES) == "https://a.test/x a.test nginx k: v"


def test_unknown_escaped_and_lone_braces_are_left_alone() -> None:
    template = "{other} {{url}} { } {hostname"
    assert render_fix_prompt(template, **VALUES) == template


def test_attribute_access_is_not_evaluated() -> None:
    template = "{url.__class__}"
    assert render_fix_prompt(template, **VALUES) == template


def test_substituted_values_are_not_rendered_again() -> None:
    values = {**VALUES, "url": "{hostname}"}
    assert render_fix_prompt("{url}", **values) == "{hostname}"


def test_describe_evidence_joins_pairs() -> None:
    items = [{"header": "x-frame-options", "found": "no"}, {"url": "https://a.test"}]
    assert describe_evidence(items) == "header: x-frame-options; found: no; url: https://a.test"


def test_describe_evidence_cuts_at_limit() -> None:
    assert len(describe_evidence([{"match": "a" * 1000}])) == EVIDENCE_MAX_LENGTH


def test_combined_prompt_is_empty_without_findings() -> None:
    assert combined_fix_prompt("a.test", []) == ""


def test_combined_prompt_orders_numbers_and_opens_with_fixed_line() -> None:
    findings = [
        Finding(Severity.LOW, "Zeta", "fix z"),
        Finding(Severity.CRITICAL, "Beta", "fix b"),
        Finding(Severity.CRITICAL, "Alpha", "fix a"),
    ]
    assert combined_fix_prompt("a.test", findings).split("\n") == [
        "My site at https://a.test has these security issues, "
        "listed from most to least severe. Fix each one:",
        "1. Alpha: fix a",
        "2. Beta: fix b",
        "3. Zeta: fix z",
    ]
