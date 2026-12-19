from dataclasses import dataclass

import pytest

from app.checks.enums import Category, Severity
from app.reporting.scoring import score_scan


@dataclass(frozen=True)
class Finding:
    severity: Severity
    category: Category


def finding(severity: Severity, category: Category = Category.HEADERS) -> Finding:
    return Finding(severity, category)


def test_no_findings_scores_100_and_a_with_every_category_at_100() -> None:
    result = score_scan([], [Category.TLS, Category.HEADERS])
    assert (result.score, result.grade) == (100, "A")
    assert result.category_scores == {Category.TLS: 100, Category.HEADERS: 100}


def test_category_penalty_is_capped_but_sub_score_is_not() -> None:
    findings = [finding(Severity.MEDIUM)] * 8
    result = score_scan(findings, [Category.HEADERS])
    assert (result.score, result.grade) == (60, "D")
    assert result.category_scores[Category.HEADERS] == 60


def test_cap_applies_per_category() -> None:
    findings = [finding(Severity.HIGH)] * 4 + [finding(Severity.MEDIUM, Category.TLS)]
    result = score_scan(findings, [Category.HEADERS, Category.TLS])
    assert result.score == 100 - 40 - 5
    assert result.category_scores[Category.HEADERS] == 40


def test_critical_limits_grade_to_d_without_changing_score() -> None:
    result = score_scan([finding(Severity.CRITICAL, Category.SECRETS)], [Category.SECRETS])
    assert (result.score, result.grade) == (75, "D")


def test_critical_does_not_improve_a_worse_grade() -> None:
    findings = [finding(Severity.CRITICAL, category) for category in Category]
    result = score_scan(findings, list(Category))
    assert (result.score, result.grade) == (0, "F")


def test_score_never_goes_below_zero() -> None:
    findings = [finding(Severity.HIGH, category) for category in Category for _ in range(4)]
    result = score_scan(findings, list(Category))
    assert (result.score, result.grade) == (0, "F")
    assert result.category_scores[Category.TLS] == 40


@pytest.mark.parametrize(
    ("penalty_points", "grade"),
    [(10, "A"), (11, "B"), (20, "B"), (21, "C"), (30, "C"), (31, "D"), (40, "D"), (41, "F")],
)
def test_grade_band_edges(penalty_points: int, grade: str) -> None:
    # Spread low findings (1 point each) over categories so the cap never applies.
    categories = list(Category)
    findings = [finding(Severity.LOW, categories[i % 7]) for i in range(penalty_points)]
    result = score_scan(findings, categories)
    assert result.score == 100 - penalty_points
    assert result.grade == grade


def test_info_findings_change_nothing() -> None:
    result = score_scan([finding(Severity.INFO)] * 3, [Category.HEADERS])
    assert (result.score, result.grade) == (100, "A")
    assert result.category_scores == {Category.HEADERS: 100}


def test_category_that_did_not_run_is_absent() -> None:
    result = score_scan([], [Category.TLS])
    assert Category.HEADERS not in result.category_scores
