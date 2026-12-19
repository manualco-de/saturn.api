from ipaddress import IPv4Address, IPv6Address
from unittest.mock import AsyncMock

import dns.exception
import dns.resolver
import pytest
from dns.rdtypes.ANY.TXT import TXT
from dns.rdtypes.IN.A import A
from dns.rdtypes.IN.AAAA import AAAA

from app.core.dns import DnsLookupError, DnsResolver, get_dns_resolver
from tests.fakes.dns import FakeDnsResolver


def _txt(*strings: bytes) -> TXT:
    return TXT(dns.rdataclass.IN, dns.rdatatype.TXT, list(strings))


def _resolver_returning(*answers: object) -> DnsResolver:
    resolver = DnsResolver(timeout_seconds=1)
    resolver._resolver.resolve = AsyncMock(side_effect=list(answers))  # type: ignore[method-assign]
    return resolver


async def test_records_joins_multi_string_txt() -> None:
    resolver = _resolver_returning([_txt(b"saturn-verify=", b"abc123")])

    assert await resolver.records("example.com", "TXT") == ["saturn-verify=abc123"]


async def test_records_returns_empty_list_for_nxdomain() -> None:
    resolver = _resolver_returning(dns.resolver.NXDOMAIN())

    assert await resolver.records("missing.example", "TXT") == []


async def test_records_returns_empty_list_for_no_answer() -> None:
    resolver = _resolver_returning(dns.resolver.NoAnswer())

    assert await resolver.records("example.com", "TXT") == []


async def test_addresses_combines_ipv4_and_ipv6() -> None:
    a = A(dns.rdataclass.IN, dns.rdatatype.A, "93.184.216.34")
    aaaa = AAAA(dns.rdataclass.IN, dns.rdatatype.AAAA, "2606:2800:220:1::1")
    resolver = _resolver_returning([a], [aaaa])

    assert await resolver.addresses("example.com") == [
        IPv4Address("93.184.216.34"),
        IPv6Address("2606:2800:220:1::1"),
    ]


async def test_timeout_raises_dns_lookup_error() -> None:
    resolver = _resolver_returning(dns.exception.Timeout())

    with pytest.raises(DnsLookupError):
        await resolver.records("example.com", "TXT")


async def test_resolver_failure_raises_dns_lookup_error() -> None:
    resolver = _resolver_returning(dns.resolver.NoNameservers())

    with pytest.raises(DnsLookupError):
        await resolver.addresses("example.com")


def test_dependency_uses_timeout_from_settings() -> None:
    assert get_dns_resolver()._resolver.lifetime == 5


async def test_fake_resolver_serves_canned_answers() -> None:
    fake = FakeDnsResolver(
        {
            ("example.com", "TXT"): ["saturn-verify=abc"],
            ("example.com", "A"): ["93.184.216.34"],
            ("example.com", "AAAA"): ["2606:2800:220:1::1"],
        }
    )

    assert await fake.records("example.com", "TXT") == ["saturn-verify=abc"]
    assert await fake.records("other.example", "TXT") == []
    assert await fake.addresses("example.com") == [
        IPv4Address("93.184.216.34"),
        IPv6Address("2606:2800:220:1::1"),
    ]


async def test_fake_resolver_can_fail_a_lookup() -> None:
    fake = FakeDnsResolver(failing={("example.com", "A")})

    with pytest.raises(DnsLookupError):
        await fake.addresses("example.com")
