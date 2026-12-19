from collections.abc import Callable
from ipaddress import IPv4Address, IPv6Address, ip_address

import httpx
import pytest

from app.core.http import (
    BlockedAddressError,
    GuardedClient,
    GuardedHeaders,
    GuardedRequestError,
    GuardedResponse,
    MethodNotAllowedError,
    OffTargetError,
    TooManyRedirectsError,
    is_public_address,
    resolve_target,
)
from tests.fakes.dns import FakeDnsResolver

PUBLIC_IP = IPv4Address("93.184.216.34")
OTHER_PUBLIC_IP = "93.184.216.35"


@pytest.mark.parametrize(
    "address",
    [
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "240.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:10.0.0.1",
    ],
)
def test_is_public_address_rejects(address: str) -> None:
    assert not is_public_address(ip_address(address))


@pytest.mark.parametrize("address", ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"])
def test_is_public_address_accepts(address: str) -> None:
    assert is_public_address(ip_address(address))


async def test_resolve_target_rejects_when_any_address_is_private() -> None:
    resolver = FakeDnsResolver({("example.com", "A"): ["93.184.216.34", "10.0.0.1"]})

    with pytest.raises(BlockedAddressError):
        await resolve_target(resolver, "example.com")


async def test_resolve_target_rejects_when_nothing_resolves() -> None:
    with pytest.raises(BlockedAddressError):
        await resolve_target(FakeDnsResolver(), "example.com")


async def test_resolve_target_prefers_ipv4() -> None:
    resolver = FakeDnsResolver(
        {
            ("example.com", "A"): ["93.184.216.34"],
            ("example.com", "AAAA"): ["2606:2800:220:1:248:1893:25c8:1946"],
        }
    )

    assert await resolve_target(resolver, "example.com") == PUBLIC_IP


async def test_resolve_target_returns_ipv6_when_only_ipv6() -> None:
    resolver = FakeDnsResolver({("example.com", "AAAA"): ["2606:2800:220:1:248:1893:25c8:1946"]})

    assert isinstance(await resolve_target(resolver, "example.com"), IPv6Address)


class Recorder:
    """A mock transport that records requests and answers with `respond`."""

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response] | None = None) -> None:
        self.requests: list[httpx.Request] = []
        self._handler = handler or (lambda request: httpx.Response(200, text="ok"))
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self._handler(request)


def _client(
    recorder: Recorder,
    resolver: FakeDnsResolver | None = None,
    *,
    methods: tuple[str, ...] = ("GET", "HEAD"),
    follow_cross_host: bool = True,
    max_bytes: int = 1024,
) -> GuardedClient:
    return GuardedClient(
        "example.com",
        PUBLIC_IP,
        resolver or FakeDnsResolver(),
        allowed_methods=methods,
        follow_cross_host=follow_cross_host,
        max_bytes=max_bytes,
        timeout_seconds=1,
        transport=recorder.transport,
    )


def _redirect(location: str) -> httpx.Response:
    return httpx.Response(302, headers={"Location": location})


async def test_request_goes_to_pinned_ip_with_host_and_sni() -> None:
    recorder = Recorder()

    response = await _client(recorder).get("https://example.com/a?b=1")

    (request,) = recorder.requests
    assert request.url.host == "93.184.216.34"
    assert request.url.path == "/a"
    assert request.url.query == b"b=1"
    assert request.headers["Host"] == "example.com"
    assert request.extensions["sni_hostname"] == "example.com"
    assert response.url == "https://example.com/a?b=1"
    assert response.status == 200
    assert response.text() == "ok"


async def test_request_to_ipv6_pin_brackets_the_address() -> None:
    recorder = Recorder()
    client = GuardedClient(
        "example.com",
        ip_address("2606:2800:220:1:248:1893:25c8:1946"),
        FakeDnsResolver(),
        allowed_methods=["GET"],
        follow_cross_host=True,
        transport=recorder.transport,
    )

    await client.get("https://example.com/")

    assert recorder.requests[0].url.host == "2606:2800:220:1:248:1893:25c8:1946"


async def test_head_shortcut_sends_head() -> None:
    recorder = Recorder()

    await _client(recorder).head("https://example.com/")

    assert recorder.requests[0].method == "HEAD"


async def test_disallowed_method_raises_without_sending() -> None:
    recorder = Recorder()

    with pytest.raises(MethodNotAllowedError):
        await _client(recorder).request("POST", "https://example.com/")

    assert recorder.requests == []


async def test_url_on_another_host_raises_without_sending() -> None:
    recorder = Recorder()

    with pytest.raises(OffTargetError):
        await _client(recorder).get("https://evil.example/")

    assert recorder.requests == []


async def test_non_http_scheme_is_off_target() -> None:
    with pytest.raises(OffTargetError):
        await _client(Recorder()).get("file:///etc/passwd")


async def test_body_over_the_limit_is_cut_and_flagged() -> None:
    recorder = Recorder(handler=lambda request: httpx.Response(200, content=b"x" * 5000))

    response = await _client(recorder, max_bytes=100).get("https://example.com/")

    assert len(response.body) == 100
    assert response.truncated


async def test_body_within_the_limit_is_not_flagged() -> None:
    response = await _client(Recorder()).get("https://example.com/")

    assert not response.truncated


async def test_same_host_redirect_is_followed_on_the_pinned_ip() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return _redirect("/next") if request.url.path == "/" else httpx.Response(200, text="done")

    recorder = Recorder(handler=handler)

    response = await _client(recorder).get("https://example.com/")

    assert [r.url.host for r in recorder.requests] == ["93.184.216.34"] * 2
    assert response.url == "https://example.com/next"
    assert response.text() == "done"


async def test_cross_host_redirect_to_public_host_is_pinned_to_its_own_ip() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers["Host"] == "example.com":
            return _redirect("https://www.example.org/")
        return httpx.Response(200, text="there")

    recorder = Recorder(handler=handler)
    resolver = FakeDnsResolver({("www.example.org", "A"): [OTHER_PUBLIC_IP]})

    response = await _client(recorder, resolver).get("https://example.com/")

    assert recorder.requests[1].url.host == OTHER_PUBLIC_IP
    assert recorder.requests[1].extensions["sni_hostname"] == "www.example.org"
    assert response.text() == "there"


async def test_cross_host_redirect_to_private_address_is_blocked() -> None:
    recorder = Recorder(handler=lambda request: _redirect("https://internal.example.org/"))
    resolver = FakeDnsResolver({("internal.example.org", "A"): ["10.0.0.1"]})

    with pytest.raises(BlockedAddressError):
        await _client(recorder, resolver).get("https://example.com/")

    assert len(recorder.requests) == 1


async def test_cross_host_redirect_is_returned_when_not_followed() -> None:
    recorder = Recorder(handler=lambda request: _redirect("https://www.example.org/"))

    response = await _client(recorder, follow_cross_host=False).get("https://example.com/")

    assert response.status == 302
    assert response.headers.get("location") == "https://www.example.org/"
    assert len(recorder.requests) == 1


async def test_redirect_loop_raises_after_five_hops() -> None:
    recorder = Recorder(handler=lambda request: _redirect("/loop"))

    with pytest.raises(TooManyRedirectsError):
        await _client(recorder).get("https://example.com/")

    assert len(recorder.requests) == 6


async def test_timeout_raises_guarded_request_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("too slow", request=request)

    with pytest.raises(GuardedRequestError):
        await _client(Recorder(handler=handler)).get("https://example.com/")


async def test_headers_keep_repeated_values_and_ignore_case() -> None:
    recorder = Recorder(
        handler=lambda request: httpx.Response(
            200, headers=[("Set-Cookie", "a=1"), ("set-cookie", "b=2"), ("X-One", "1")]
        )
    )

    response = await _client(recorder).get("https://example.com/")

    assert response.headers.get_all("SET-COOKIE") == ["a=1", "b=2"]
    assert response.headers.get("x-one") == "1"
    assert response.headers.get("missing") is None
    assert response.headers.get("missing", "fallback") == "fallback"


def _response(content_type: str | None, body: bytes) -> GuardedResponse:
    headers = [("Content-Type", content_type)] if content_type else []
    return GuardedResponse("https://example.com/", 200, GuardedHeaders(headers), body, False)


def test_text_uses_the_response_charset() -> None:
    assert _response("text/html; charset=iso-8859-1", "café".encode("latin-1")).text() == "café"


def test_text_replaces_undecodable_bytes() -> None:
    assert _response(None, b"a\xffb").text() == "a�b"


def test_text_falls_back_for_unknown_charset() -> None:
    assert _response("text/html; charset=nonsense", b"abc").text() == "abc"
