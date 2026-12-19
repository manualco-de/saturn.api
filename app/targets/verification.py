from typing import Protocol

from app.core.dns import DnsLookupError
from app.targets.models import Target

VERIFICATION_RECORD_PREFIX = "_saturn-verify"


class TxtResolver(Protocol):
    async def records(self, name: str, record_type: str) -> list[str]: ...


def record_name(hostname: str) -> str:
    return f"{VERIFICATION_RECORD_PREFIX}.{hostname}"


def record_value(verification_token: str) -> str:
    return f"saturn-verify={verification_token}"


async def check_ownership(resolver: TxtResolver, target: Target) -> bool:
    """True when a TXT record at the verification name equals the expected value exactly."""
    try:
        found = await resolver.records(record_name(target.hostname), "TXT")
    except DnsLookupError:
        return False
    return record_value(target.verification_token) in found
