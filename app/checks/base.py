"""The interface every check implements, and the context a check runs in.

A check gets a `ScanContext`, not the application: no database session, only what it needs to
look at one target.
"""

import asyncio
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urljoin

from app.core.dns import DnsResolver
from app.core.http import GuardedClient, GuardedResponse, IpAddress

type Evidence = dict[str, str]


class Check(Protocol):
    """Rule checks and code checks both implement this, so the runner cannot tell them apart."""

    key: str

    async def run(self, context: "ScanContext") -> list[Evidence]: ...


@dataclass
class ScanContext:
    hostname: str
    pinned_ip: IpAddress
    client: GuardedClient
    resolver: DnsResolver
    stack: str = "web"
    _responses: dict[str, GuardedResponse] = field(default_factory=dict, init=False, repr=False)
    _locks: defaultdict[str, asyncio.Lock] = field(
        default_factory=lambda: defaultdict(asyncio.Lock), init=False, repr=False
    )

    @property
    def base_url(self) -> str:
        return f"https://{self.hostname}"

    async def fetch(self, path_or_url: str = "/") -> GuardedResponse:
        """GET a page once per scan, however many checks ask for it, even at the same time."""
        url = urljoin(self.base_url, path_or_url)
        async with self._locks[url]:
            if url not in self._responses:
                self._responses[url] = await self.client.get(url)
            return self._responses[url]
