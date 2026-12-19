from dataclasses import dataclass

import pytest

from app.checks.enums import Category, Severity
from app.reporting.summary import CATEGORY_LABELS, NOT_COVERED, Summary, build_summary


@dataclass(frozen=True)
class Finding:
    severity: Severity
    title: str = "Title"
    explanation: str = "Explanation."


def make_summary(
    findings: list[Finding] | None = None,
    *,
    grade: str = "A",
    score: int = 95,
    category_scores: dict[Category, int] | None = None,
    checks_total: int = 20,
    checks_passed: int = 15,
) -> Summary:
    return build_summary(
        score=score,
        grade=grade,
        category_scores=category_scores or {},
        checks_total=checks_total,
        checks_passed=checks_passed,
        findings=findings or [],
    )


@pytest.mark.parametrize(
    ("grade", "sentence"),
    [
        ("A", "Automated testing found no serious issues."),
        ("B", "Automated testing found a few issues worth fixing."),
        ("C", "Automated testing found issues you should fix soon."),
        ("D", "Your site has serious exposures that need immediate attention."),
        ("F", "Your site has critical exposures that need immediate attention."),
    ],
)
def test_headline_for_each_grade(grade: str, sentence: str) -> None:
    assert make_summary(grade=grade, score=42).headline == f"Grade {grade} (42/100). {sentence}"


def test_counts_list_non_zero_severities() -> None:
    findings = [Finding(Severity.CRITICAL)] * 2 + [Finding(Severity.HIGH)] * 3
    findings += [Finding(Severity.MEDIUM)] * 8
    assert make_summary(findings).counts == (
        "We ran 20 checks: 15 passed, and we found 2 critical, 3 high and 8 medium issues."
    )


def test_counts_with_one_finding_is_singular() -> None:
    assert make_summary([Finding(Severity.CRITICAL)]).counts == (
        "We ran 20 checks: 15 passed, and we found 1 critical issue."
    )


def test_counts_with_one_finding_of_each_of_three_severities() -> None:
    findings = [Finding(Severity.CRITICAL), Finding(Severity.MEDIUM), Finding(Severity.LOW)]
    assert make_summary(findings).counts.endswith("1 critical, 1 medium and 1 low issues.")


def test_counts_with_no_findings() -> None:
    assert make_summary().counts == "We ran 20 checks and found no issues."


def test_top_priorities_are_limited_ordered_and_skip_info() -> None:
    findings = [
        Finding(Severity.INFO, "Info"),
        Finding(Severity.LOW, "Low"),
        Finding(Severity.HIGH, "B high"),
        Finding(Severity.HIGH, "A high"),
        Finding(Severity.CRITICAL, "Critical"),
    ]
    assert make_summary(findings).top_priorities == [
        "Critical: Explanation.",
        "A high: Explanation.",
        "B high: Explanation.",
    ]


def test_top_priorities_use_the_first_sentence_only() -> None:
    finding = Finding(Severity.HIGH, "Key", "A key is visible. Anyone can use it.")
    assert make_summary([finding]).top_priorities == ["Key: A key is visible."]


def test_top_priorities_empty_without_findings() -> None:
    assert make_summary().top_priorities == []


def test_strongest_and_weakest_areas_use_labels() -> None:
    scores = {Category.HEADERS: 88, Category.SECRETS: 75, Category.TLS: 80}
    summary = make_summary(category_scores=scores)
    assert summary.strongest_area == "Your strongest area is security headers (88/100)."
    assert summary.weakest_area == "Your weakest area is secrets in front-end code (75/100)."


@pytest.mark.parametrize(
    "scores",
    [{Category.TLS: 90}, {Category.TLS: 100, Category.DNS: 100}, {}],
)
def test_areas_are_null_with_one_category_or_equal_scores(scores: dict[Category, int]) -> None:
    summary = make_summary(category_scores=scores)
    assert summary.strongest_area is None
    assert summary.weakest_area is None


def test_every_category_has_a_label() -> None:
    assert set(CATEGORY_LABELS) == set(Category)


def test_not_covered_is_the_fixed_paragraph() -> None:
    assert make_summary().not_covered == NOT_COVERED
    assert NOT_COVERED.startswith("Not covered by this scan: access control between users")
