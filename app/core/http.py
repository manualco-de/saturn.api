"""The guarded HTTP client: the only code that contacts a customer site.

It connects to a pinned, public IP address, sends the real hostname as Host and TLS server
name, and limits methods, redirects, body size and time. Checks see `GuardedResponse`, never
`httpx`.
"""

from collections.abc import Collection
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
from typing import Protocol, Self
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from app.core.config import get_settings

type IpAddress = IPv4Address | IPv6Address

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
DEFAULT_CHARSET = "utf-8"


class BlockedAddressError(Exception):
    """The hostname resolves to an address that is not public, or to nothing."""


class MethodNotAllowedError(Exception):
    """The HTTP method is not allowed for this client's tier."""


class OffTargetError(Exception):
    """The URL is not on the target hostname."""


class TooManyRedirectsError(Exception):
    """The redirect chain is longer than the limit."""


class GuardedRequestError(Exception):
    """The request failed in transit (connection error or timeout)."""


class AddressResolver(Protocol):
    async def addresses(self, hostname: str) -> list[IpAddress]: ...


def is_public_address(address: IpAddress) -> bool:
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_global and not (address.is_multicast or address.is_reserved)


async def resolve_target(resolver: AddressResolver, hostname: str) -> IpAddress:
    """Return the address to pin, preferring IPv4. Every resolved address must be public."""
    addresses = await resolver.addresses(hostname)
    if not addresses:
        raise BlockedAddressError(f"{hostname} does not resolve to any address")
    if not all(is_public_address(address) for address in addresses):
        raise BlockedAddressError(f"{hostname} resolves to a private or reserved address")
    return next((a for a in addresses if isinstance(a, IPv4Address)), addresses[0])


class GuardedHeaders:
    """Response headers with repeated values kept and case-insensitive lookup."""

    def __init__(self, items: Collection[tuple[str, str]]) -> None:
        self._items = list(items)

    def get_all(self, name: str) -> list[str]:
        lowered = name.lower()
        return [value for key, value in self._items if key.lower() == lowered]

    def get(self, name: str, default: str | None = None) -> str | None:
        values = self.get_all(name)
        return values[0] if values else default

    def items(self) -> list[tuple[str, str]]:
        return list(self._items)


@dataclass(frozen=True)
class GuardedResponse:
    url: str
    status: int
    headers: GuardedHeaders
    body: bytes
    truncated: bool

    def text(self) -> str:
        return self.body.decode(self._charset(), errors="replace")

    def _charset(self) -> str:
        content_type = self.headers.get("content-type", "") or ""
        for part in content_type.split(";")[1:]:
            key, _, value = part.partition("=")
            if key.strip().lower() == "charset":
                return _known_charset(value.strip().strip("\"'"))
        return DEFAULT_CHARSET


def _known_charset(name: str) -> str:
    try:
        "".encode(name)
    except LookupError:
        return DEFAULT_CHARSET
    return name


class GuardedClient:
    def __init__(
        self,
        hostname: str,
        pinned_ip: IpAddress,
        resolver: AddressResolver,
        allowed_methods: Collection[str],
        follow_cross_host: bool,
        max_bytes: int | None = None,
        timeout_seconds: float | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        settings = get_settings()
        self._hostname = hostname.lower()
        self._pins: dict[str, IpAddress] = {self._hostname: pinned_ip}
        self._resolver = resolver
        self._allowed_methods = frozenset(method.upper() for method in allowed_methods)
        self._follow_cross_host = follow_cross_host
        self._max_bytes = max_bytes if max_bytes is not None else settings.http_max_bytes
        self._max_redirects = settings.http_max_redirects
        timeout = timeout_seconds if timeout_seconds is not None else settings.http_timeout_seconds
        self._http = httpx.AsyncClient(
            transport=transport, timeout=timeout, follow_redirects=False, trust_env=False
        )

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._http.aclose()

    async def get(self, url: str) -> GuardedResponse:
        return await self.request("GET", url)

    async def head(self, url: str) -> GuardedResponse:
        return await self.request("HEAD", url)

    async def request(self, method: str, url: str) -> GuardedResponse:
        method = method.upper()
        if method not in self._allowed_methods:
            raise MethodNotAllowedError(f"{method} is not allowed")
        host = _host_of(url)
        if host != self._hostname:
            raise OffTargetError(f"{url} is not on {self._hostname}")

        for _ in range(self._max_redirects + 1):
            response = await self._send(method, url)
            location = response.headers.get("location")
            if response.status not in REDIRECT_STATUSES or location is None:
                return response
            url = urljoin(url, location)
            host = _host_of(url)
            if host != self._hostname:
                if not self._follow_cross_host:
                    return response
                await self._pin(host)
        raise TooManyRedirectsError(f"more than {self._max_redirects} redirects")

    async def _pin(self, host: str) -> None:
        if host not in self._pins:
            self._pins[host] = await resolve_target(self._resolver, host)

    async def _send(self, method: str, url: str) -> GuardedResponse:
        parts = urlsplit(url)
        host = _host_of(url)
        pinned = self._pins[host]
        address = f"[{pinned}]" if isinstance(pinned, IPv6Address) else str(pinned)
        port = f":{parts.port}" if parts.port else ""
        pinned_url = urlunsplit((parts.scheme, address + port, parts.path, parts.query, ""))
        try:
            async with self._http.stream(
                method,
                pinned_url,
                headers={"Host": host + port},
                extensions={"sni_hostname": host},
            ) as response:
                body, truncated = await _read_capped(response, self._max_bytes)
                return GuardedResponse(
                    url=url,
                    status=response.status_code,
                    headers=GuardedHeaders(response.headers.multi_items()),
                    body=body,
                    truncated=truncated,
                )
        except httpx.HTTPError as error:
            raise GuardedRequestError(f"request to {url} failed: {error!r}") from error


def _host_of(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise OffTargetError(f"{url} is not an http(s) URL")
    return parts.hostname.lower()


async def _read_capped(response: httpx.Response, max_bytes: int) -> tuple[bytes, bool]:
    body = bytearray()
    async for chunk in response.aiter_bytes():
        body += chunk
        if len(body) > max_bytes:
            return bytes(body[:max_bytes]), True
    return bytes(body), False
