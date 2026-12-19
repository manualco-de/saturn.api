from tldextract import TLDExtract

from app.checks.base import Evidence, ScanContext
from app.checks.definitions import DnsRule
from app.checks.rules import patterns

MAX_FOUND_LENGTH = 200

# The bundled suffix list only: no network fetch and no cache on disk.
_extract = TLDExtract(suffix_list_urls=(), cache_dir=None)


def registrable_domain(hostname: str) -> str:
    """`www.example.co.uk` -> `example.co.uk`. A name with no known suffix is returned as is."""
    return _extract(hostname).top_domain_under_public_suffix or hostname


class DnsRuleCheck:
    """Looks up DNS records for the target's domain. Describes the healthy state."""

    def __init__(self, key: str, definition: DnsRule) -> None:
        self.key = key
        self._rule = definition

    async def run(self, context: ScanContext) -> list[Evidence]:
        name = self._rule.name.format(
            hostname=context.hostname, domain=registrable_domain(context.hostname)
        )
        values = await context.resolver.records(name, self._rule.record_type)
        if self._is_healthy(values):
            return []
        found = " | ".join(values)[:MAX_FOUND_LENGTH] if values else "none"
        return [{"record": f"{name} {self._rule.record_type}", "found": found}]

    def _is_healthy(self, values: list[str]) -> bool:
        if self._rule.expect == "present":
            return bool(values)
        assert self._rule.pattern is not None  # guaranteed by DnsRule validation
        pattern = self._rule.pattern
        return any(patterns.search(pattern, value) is not None for value in values)
