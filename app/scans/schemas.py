import uuid
from datetime import datetime

from pydantic import BaseModel

from app.checks.enums import Category, Severity, Tier
from app.scans.enums import Grade, ScanStatus


class ScanSummary(BaseModel):
    id: uuid.UUID
    target_id: uuid.UUID
    tier: Tier
    status: ScanStatus
    score: int | None
    grade: Grade | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class ScanQuota(BaseModel):
    limit: int | None
    used: int
    remaining: int | None
    resets_at: datetime


class CategoryScore(BaseModel):
    category: Category
    label: str
    score: int


class SummaryOut(BaseModel):
    headline: str
    counts: str
    top_priorities: list[str]
    strongest_area: str | None
    weakest_area: str | None
    not_covered: str


class FindingOut(BaseModel):
    id: uuid.UUID
    check_key: str
    title: str
    category: Category
    severity: Severity
    explanation: str
    fix_prompt: str
    evidence: list[dict[str, str]]


class IncompleteCheck(BaseModel):
    check_key: str
    title: str
    category: Category


class Report(BaseModel):
    score: int
    grade: Grade
    checks_total: int
    checks_passed: int
    severity_counts: dict[Severity, int]
    category_scores: list[CategoryScore]
    summary: SummaryOut
    findings: list[FindingOut]
    incomplete_checks: list[IncompleteCheck]
    combined_fix_prompt: str


class ScanDetail(ScanSummary):
    hostname: str
    error: str | None
    report: Report | None
