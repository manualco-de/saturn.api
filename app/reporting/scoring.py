from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol

from app.checks.enums import Category, Severity

# Starting values: tune these against real scans.
PENALTIES: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 5,
    Severity.LOW: 1,
    Severity.INFO: 0,
}
CATEGORY_CAP_POINTS = 40
# (minimum score, grade), checked from the highest band down.
GRADE_BANDS: list[tuple[int, str]] = [(90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F")]

# A critical finding limits the grade to this at best.
_CRITICAL_BEST_GRADE = "D"
_GRADE_ORDER = [grade for _, grade in GRADE_BANDS]


class ScoredFinding(Protocol):
    @property
    def severity(self) -> Severity: ...

    @property
    def category(self) -> Category: ...


@dataclass(frozen=True)
class ScoreResult:
    score: int
    grade: str
    category_scores: dict[Category, int]


def _grade_for(score: int) -> str:
    return next(grade for minimum, grade in GRADE_BANDS if score >= minimum)


def _worse_of(first: str, second: str) -> str:
    return max(first, second, key=_GRADE_ORDER.index)


def score_scan(
    findings: Iterable[ScoredFinding], categories_run: Iterable[Category]
) -> ScoreResult:
    penalty_by_category: dict[Category, int] = defaultdict(int)
    has_critical = False
    for finding in findings:
        penalty_by_category[finding.category] += PENALTIES[finding.severity]
        has_critical = has_critical or finding.severity is Severity.CRITICAL

    capped_total = sum(
        min(penalty, CATEGORY_CAP_POINTS) for penalty in penalty_by_category.values()
    )
    score = max(0, 100 - capped_total)

    grade = _grade_for(score)
    if has_critical:
        grade = _worse_of(grade, _CRITICAL_BEST_GRADE)

    category_scores = {
        category: max(0, 100 - penalty_by_category[category]) for category in categories_run
    }
    return ScoreResult(score=score, grade=grade, category_scores=category_scores)
