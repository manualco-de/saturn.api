from ipaddress import IPv4Address, IPv6Address, ip_address

import dns.asyncresolver
import dns.exception
import dns.resolver
from dns.rdtypes.ANY.TXT import TXT

from app.core.config import get_settings


class DnsLookupError(Exception):
    """The lookup failed (timeout or resolver failure), as opposed to finding no records."""


class DnsResolver:
    def __init__(self, timeout_seconds: float) -> None:
        self._resolver = dns.asyncresolver.Resolver()
        self._resolver.lifetime = timeout_seconds
        self._resolver.timeout = timeout_seconds

    async def records(self, name: str, record_type: str) -> list[str]:
        try:
            answer = await self._resolver.resolve(name, record_type)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except dns.exception.DNSException as error:
            raise DnsLookupError(f"DNS lookup of {name} {record_type} failed: {error}") from error
        return [_record_text(record) for record in answer]

    async def addresses(self, hostname: str) -> list[IPv4Address | IPv6Address]:
        found = [*await self.records(hostname, "A"), *await self.records(hostname, "AAAA")]
        return [ip_address(text) for text in found]


def _record_text(record: object) -> str:
    if isinstance(record, TXT):
        return b"".join(record.strings).decode("utf-8", errors="replace")
    return str(record)


def get_dns_resolver() -> DnsResolver:
    return DnsResolver(get_settings().dns_timeout_seconds)
