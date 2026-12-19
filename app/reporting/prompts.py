import re
from collections.abc import Iterable
from typing import Protocol

from app.checks.enums import FIX_PROMPT_PLACEHOLDERS, Severity

EVIDENCE_MAX_LENGTH = 300

_OPENING_LINE = (
    "My site at https://{hostname} has these security issues, "
    "listed from most to least severe. Fix each one:"
)
_SEVERITY_ORDER = list(Severity)

# Single braces around an allowed name only: `{{url}}` and `{url.attr}` stay as written.
_PLACEHOLDER = re.compile(r"(?<!\{)\{(" + "|".join(sorted(FIX_PROMPT_PLACEHOLDERS)) + r")\}(?!\})")


class PromptFinding(Protocol):
    @property
    def severity(self) -> Severity: ...

    @property
    def title(self) -> str: ...

    @property
    def fix_prompt(self) -> str: ...


def render_fix_prompt(template: str, *, url: str, hostname: str, stack: str, evidence: str) -> str:
    values = {"url": url, "hostname": hostname, "stack": stack, "evidence": evidence}
    return _PLACEHOLDER.sub(lambda match: values[match.group(1)], template)


def describe_evidence(items: list[dict[str, str]]) -> str:
    pairs = (f"{key}: {value}" for item in items for key, value in item.items())
    return "; ".join(pairs)[:EVIDENCE_MAX_LENGTH]


def combined_fix_prompt(hostname: str, findings: Iterable[PromptFinding]) -> str:
    ordered = sorted(findings, key=lambda f: (_SEVERITY_ORDER.index(f.severity), f.title))
    if not ordered:
        return ""
    lines = [_OPENING_LINE.format(hostname=hostname)]
    lines += [f"{number}. {f.title}: {f.fix_prompt}" for number, f in enumerate(ordered, start=1)]
    return "\n".join(lines)
