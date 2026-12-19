import asyncio

import httpx

from app.checks.base import Check, Evidence, ScanContext
from tests.fakes.scan import make_context


async def test_concurrent_fetches_make_one_request() -> None:
    requests: list[httpx.Request] = []
    context = make_context({"/": httpx.Response(200, text="home")}, requests=requests)

    responses = await asyncio.gather(*(context.fetch("/") for _ in range(20)))

    assert len(requests) == 1
    assert all(response.text() == "home" for response in responses)


async def test_path_and_absolute_url_share_one_cache_entry() -> None:
    requests: list[httpx.Request] = []
    context = make_context({"/a.js": httpx.Response(200, text="js")}, requests=requests)

    by_path = await context.fetch("/a.js")
    by_url = await context.fetch("https://example.com/a.js")

    assert by_path is by_url
    assert len(requests) == 1


async def test_different_urls_are_fetched_separately() -> None:
    requests: list[httpx.Request] = []
    context = make_context(
        {"/": httpx.Response(200), "/robots.txt": httpx.Response(200)}, requests=requests
    )

    await context.fetch()
    await context.fetch("/robots.txt")

    assert len(requests) == 2


def test_context_defaults() -> None:
    context = make_context(hostname="shop.example.com")

    assert context.base_url == "https://shop.example.com"
    assert context.stack == "web"


async def test_a_class_with_key_and_run_is_a_check() -> None:
    class AlwaysFlags:
        key = "always"

        async def run(self, context: ScanContext) -> list[Evidence]:
            return [{"url": context.base_url}]

    check: Check = AlwaysFlags()

    assert await check.run(make_context()) == [{"url": "https://example.com"}]
