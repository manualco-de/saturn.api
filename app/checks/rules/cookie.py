from app.checks.base import Evidence, ScanContext
from app.checks.definitions import CookieRule
from app.checks.rules import patterns

FLAG_LABELS = {"secure": "Secure", "httponly": "HttpOnly", "samesite": "SameSite"}


class CookieRuleCheck:
    """Looks at the cookies the homepage sets. Reports each one that misses a required flag."""

    def __init__(self, key: str, definition: CookieRule) -> None:
        self.key = key
        self._rule = definition

    async def run(self, context: ScanContext) -> list[Evidence]:
        response = await context.fetch("/")
        evidence: list[Evidence] = []
        for header in response.headers.get_all("Set-Cookie"):
            name, attributes = _parse_set_cookie(header)
            if patterns.search(self._rule.name_pattern, name) is None:
                continue
            missing = [flag for flag in self._rule.require if flag not in attributes]
            if missing:
                labels = ", ".join(FLAG_LABELS[flag] for flag in missing)
                evidence.append({"url": response.url, "cookie": name, "missing": labels})
        return evidence


def _parse_set_cookie(header: str) -> tuple[str, set[str]]:
    """Return the cookie name and its lower-cased attribute names."""
    name_and_value, *attributes = header.split(";")
    name = name_and_value.partition("=")[0].strip()
    return name, {attribute.partition("=")[0].strip().lower() for attribute in attributes}
