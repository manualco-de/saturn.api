import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Protocol

from app.checks.enums import Category, Severity

# Starting copy: the owner may rewrite it. All report wording lives in this file.
CATEGORY_LABELS: dict[Category, str] = {
    Category.TLS: "TLS",
    Category.HEADERS: "security headers",
    Category.COOKIES: "cookies",
    Category.EXPOSURE: "exposed information",
    Category.SECRETS: "secrets in front-end code",
    Category.DNS: "DNS and email",
    Category.COMPONENTS: "third-party scripts",
}

_HEADLINES: dict[str, str] = {
    "A": "Automated testing found no serious issues.",
    "B": "Automated testing found a few issues worth fixing.",
    "C": "Automated testing found issues you should fix soon.",
    "D": "Your site has serious exposures that need immediate attention.",
    "F": "Your site has critical exposures that need immediate attention.",
}
NOT_COVERED = (
    "Not covered by this scan: access control between users, business logic, "
    "and anything behind your login. These need a manual penetration test."
)
MAX_TOP_PRIORITIES = 3

_SEVERITY_ORDER = list(Severity)
_ISSUE_SEVERITIES = [s for s in _SEVERITY_ORDER if s is not Severity.INFO]
_FIRST_SENTENCE = re.compile(r".*?[.!?](?=\s|$)", re.DOTALL)


class SummaryFinding(Protocol):
    @property
    def severity(self) -> Severity: ...

    @property
    def title(self) -> str: ...

    @property
    def explanation(self) -> str: ...


@dataclass(frozen=True)
class Summary:
    headline: str
    counts: str
    top_priorities: list[str]
    strongest_area: str | None
    weakest_area: str | None
    not_covered: str


def _issue_list(counts: Counter[Severity]) -> str:
    """Join the non-zero severities: "1 critical, 4 medium and 2 low issues"."""
    parts = [f"{counts[s]} {s.value}" for s in _ISSUE_SEVERITIES if counts[s]]
    joined = parts[0] if len(parts) == 1 else f"{', '.join(parts[:-1])} and {parts[-1]}"
    noun = "issue" if sum(counts[s] for s in _ISSUE_SEVERITIES) == 1 else "issues"
    return f"{joined} {noun}"


def _counts_sentence(checks_total: int, checks_passed: int, counts: Counter[Severity]) -> str:
    if not any(counts[s] for s in _ISSUE_SEVERITIES):
        return f"We ran {checks_total} checks and found no issues."
    issues = _issue_list(counts)
    return f"We ran {checks_total} checks: {checks_passed} passed, and we found {issues}."


def _first_sentence(text: str) -> str:
    match = _FIRST_SENTENCE.match(text.strip())
    return match.group(0) if match else text.strip()


def _top_priorities(findings: Iterable[SummaryFinding]) -> list[str]:
    actionable = [f for f in findings if f.severity is not Severity.INFO]
    actionable.sort(key=lambda f: (_SEVERITY_ORDER.index(f.severity), f.title))
    return [f"{f.title}: {_first_sentence(f.explanation)}" for f in actionable[:MAX_TOP_PRIORITIES]]


def _area_sentences(category_scores: Mapping[Category, int]) -> tuple[str | None, str | None]:
    if len(category_scores) < 2 or len(set(category_scores.values())) == 1:
        return None, None
    strongest = max(category_scores, key=lambda category: category_scores[category])
    weakest = min(category_scores, key=lambda category: category_scores[category])
    return (
        f"Your strongest area is {CATEGORY_LABELS[strongest]} ({category_scores[strongest]}/100).",
        f"Your weakest area is {CATEGORY_LABELS[weakest]} ({category_scores[weakest]}/100).",
    )


def build_summary(
    *,
    score: int,
    grade: str,
    category_scores: Mapping[Category, int],
    checks_total: int,
    checks_passed: int,
    findings: Iterable[SummaryFinding],
) -> Summary:
    findings = list(findings)
    strongest, weakest = _area_sentences(category_scores)
    return Summary(
        headline=f"Grade {grade} ({score}/100). {_HEADLINES[grade]}",
        counts=_counts_sentence(checks_total, checks_passed, Counter(f.severity for f in findings)),
        top_priorities=_top_priorities(findings),
        strongest_area=strongest,
        weakest_area=weakest,
        not_covered=NOT_COVERED,
    )
