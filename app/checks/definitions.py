import string
from typing import Annotated, Literal, Self

import regex
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.checks.enums import FIX_PROMPT_PLACEHOLDERS, Category, Severity, Tier

KEY_PATTERN = r"^[a-z0-9]+(-[a-z0-9]+)*$"
Pattern = Annotated[str, Field(max_length=500)]


def validate_regex(pattern: str) -> str:
    try:
        regex.compile(pattern)
    except regex.error as error:
        raise ValueError(f"pattern does not compile: {error}") from error
    return pattern


def validate_fix_prompt(text: str) -> str:
    """Reject any placeholder other than the allowed ones."""
    try:
        used = {name for _, name, _, _ in string.Formatter().parse(text) if name is not None}
    except ValueError as error:
        raise ValueError(f"fix prompt has a malformed placeholder: {error}") from error
    unknown = used - FIX_PROMPT_PLACEHOLDERS
    if unknown:
        allowed = ", ".join(f"{{{name}}}" for name in sorted(FIX_PROMPT_PLACEHOLDERS))
        found = ", ".join(f"{{{name}}}" for name in sorted(unknown))
        raise ValueError(f"unknown placeholder {found}; allowed: {allowed}")
    return text


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _PatternExpectation(_Strict):
    """Shared by rules whose `expect` may need a `pattern`."""

    pattern: Pattern | None = None

    @field_validator("pattern")
    @classmethod
    def _pattern_compiles(cls, value: str | None) -> str | None:
        return value if value is None else validate_regex(value)

    def _require_pattern_when(self, expect: str, needs_pattern: set[str]) -> None:
        if expect in needs_pattern and self.pattern is None:
            raise ValueError(f"pattern is required when expect is '{expect}'")


class HeaderRule(_PatternExpectation):
    type: Literal["header"]
    name: Annotated[str, Field(min_length=1, max_length=100)]
    expect: Literal["present", "absent", "matches", "not_matches"]

    @model_validator(mode="after")
    def _check_pattern(self) -> Self:
        self._require_pattern_when(self.expect, {"matches", "not_matches"})
        return self


class CookieRule(_Strict):
    type: Literal["cookie"]
    name_pattern: Pattern = ""
    require: Annotated[list[Literal["secure", "httponly", "samesite"]], Field(min_length=1)]

    @field_validator("name_pattern")
    @classmethod
    def _pattern_compiles(cls, value: str) -> str:
        return validate_regex(value)


class BodyRule(_Strict):
    type: Literal["body"]
    scope: Literal["page", "scripts", "all"]
    pattern: Pattern
    expect: Literal["absent", "present"]
    mask: bool = False

    @field_validator("pattern")
    @classmethod
    def _pattern_compiles(cls, value: str) -> str:
        return validate_regex(value)


class DnsRule(_PatternExpectation):
    type: Literal["dns"]
    name: Annotated[str, Field(min_length=1, max_length=255)]
    record_type: Literal["TXT", "CAA", "MX"]
    expect: Literal["present", "matches"]

    @model_validator(mode="after")
    def _check_pattern(self) -> Self:
        self._require_pattern_when(self.expect, {"matches"})
        return self


RuleDefinition = Annotated[
    HeaderRule | CookieRule | BodyRule | DnsRule, Field(discriminator="type")
]


class CheckDocument(_Strict):
    """One entry of a checklist YAML file."""

    key: Annotated[str, Field(pattern=KEY_PATTERN, max_length=100)]
    title: Annotated[str, Field(min_length=1, max_length=120)]
    category: Category
    tier: Tier
    severity: Severity
    explanation: Annotated[str, Field(min_length=1, max_length=2000)]
    fix_prompt: Annotated[str, Field(min_length=1, max_length=4000)]
    definition: RuleDefinition

    @field_validator("fix_prompt")
    @classmethod
    def _fix_prompt_placeholders(cls, value: str) -> str:
        return validate_fix_prompt(value)
