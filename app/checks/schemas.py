from datetime import datetime
from typing import Annotated, Any, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from app.checks.definitions import validate_fix_prompt
from app.checks.enums import Category, CheckKind, CheckStatus, Severity, Tier

Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class CheckItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    key: str
    title: str
    category: Category
    kind: CheckKind
    tier: Tier
    severity: Severity
    status: CheckStatus
    explanation: str
    fix_prompt: str
    definition: dict[str, Any] | None
    version: int
    updated_at: datetime


class CheckUpdate(BaseModel):
    """A non-empty subset of the fields an admin may change. `draft` cannot be set."""

    model_config = ConfigDict(extra="forbid")

    status: Literal[CheckStatus.ENABLED, CheckStatus.DISABLED] | None = None
    severity: Severity | None = None
    title: Text | None = None
    explanation: Text | None = None
    fix_prompt: Text | None = None

    @field_validator("fix_prompt")
    @classmethod
    def _fix_prompt_placeholders(cls, value: str | None) -> str | None:
        return None if value is None else validate_fix_prompt(value)

    @model_validator(mode="after")
    def _not_empty(self) -> Self:
        if not self.changes():
            raise ValueError("send at least one field to change")
        return self

    def changes(self) -> dict[str, Any]:
        return self.model_dump(exclude_none=True)


MAX_IMPORT_BYTES = 1_000_000


class ChecklistImport(BaseModel):
    yaml: str = Field(max_length=MAX_IMPORT_BYTES)


class ChecklistImportResult(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    created: list[str]
    updated: list[str]
    unchanged: list[str]
