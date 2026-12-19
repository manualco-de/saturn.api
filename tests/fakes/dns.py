from ipaddress import IPv4Address, IPv6Address, ip_address

from app.core.dns import DnsLookupError


class FakeDnsResolver:
    """Answers from a dict keyed by (name, record type); unknown keys have no records."""

    def __init__(
        self,
        answers: dict[tuple[str, str], list[str]] | None = None,
        failing: set[tuple[str, str]] | None = None,
    ) -> None:
        self._answers = answers or {}
        self._failing = failing or set()
        self.calls: list[tuple[str, str]] = []

    async def records(self, name: str, record_type: str) -> list[str]:
        self.calls.append((name, record_type))
        if (name, record_type) in self._failing:
            raise DnsLookupError(f"DNS lookup of {name} {record_type} failed")
        return self._answers.get((name, record_type), [])

    async def addresses(self, hostname: str) -> list[IPv4Address | IPv6Address]:
        found = [*await self.records(hostname, "A"), *await self.records(hostname, "AAAA")]
        return [ip_address(text) for text in found]
