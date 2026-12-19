from ipaddress import IPv4Address

import httpx

from app.checks.base import ScanContext
from app.core.http import GuardedClient
from tests.fakes.dns import FakeDnsResolver

PINNED_IP = IPv4Address("93.184.216.34")


def make_context(
    responses: dict[str, httpx.Response] | None = None,
    hostname: str = "example.com",
    dns_answers: dict[tuple[str, str], list[str]] | None = None,
    requests: list[httpx.Request] | None = None,
) -> ScanContext:
    """A context over a mock transport. `responses` is keyed by path; unknown paths are 404.

    Every request that reaches the transport is appended to `requests`, when given.
    """
    canned = responses or {}

    def handle(request: httpx.Request) -> httpx.Response:
        if requests is not None:
            requests.append(request)
        return canned.get(request.url.path, httpx.Response(404))

    resolver = FakeDnsResolver(dns_answers)
    client = GuardedClient(
        hostname=hostname,
        pinned_ip=PINNED_IP,
        resolver=resolver,
        allowed_methods={"GET", "HEAD"},
        follow_cross_host=True,
        transport=httpx.MockTransport(handle),
    )
    return ScanContext(hostname=hostname, pinned_ip=PINNED_IP, client=client, resolver=resolver)  # type: ignore[arg-type]
