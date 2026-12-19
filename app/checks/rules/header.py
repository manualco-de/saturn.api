from app.checks.base import Evidence, ScanContext
from app.checks.definitions import HeaderRule
from app.checks.rules import patterns


class HeaderRuleCheck:
    """Looks at one response header of the homepage. Describes the healthy state."""

    def __init__(self, key: str, definition: HeaderRule) -> None:
        self.key = key
        self._rule = definition

    async def run(self, context: ScanContext) -> list[Evidence]:
        response = await context.fetch("/")
        value = response.headers.get(self._rule.name)
        if self._is_healthy(value):
            return []
        shown = (
            f"{self._rule.name}: {value}" if value is not None else f"{self._rule.name} (missing)"
        )
        return [{"url": response.url, "header": shown}]

    def _is_healthy(self, value: str | None) -> bool:
        match self._rule.expect:
            case "present":
                return value is not None
            case "absent":
                return value is None
            case "matches":
                return value is not None and self._matches(value)
            case "not_matches":
                return value is None or not self._matches(value)

    def _matches(self, value: str) -> bool:
        assert self._rule.pattern is not None  # guaranteed by HeaderRule validation
        return patterns.search(self._rule.pattern, value) is not None
