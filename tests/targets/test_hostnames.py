import pytest

from app.targets.hostnames import InvalidHostnameError, normalise_hostname


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("HTTPS://Example.COM/path?q=1", "example.com"),
        ("example.com.", "example.com"),
        ("example.com:8443", "example.com"),
        ("  www.Example.com  ", "www.example.com"),
        ("http://example.com#top", "example.com"),
        ("bücher.de", "xn--bcher-kva.de"),
    ],
)
def test_normalises(raw: str, expected: str) -> None:
    assert normalise_hostname(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "127.0.0.1",
        "[::1]",
        "localhost",
        "intranet",
        "printer.local",
        "a.internal",
        "app.localhost",
        "user@example.com",
        "a" * 64 + ".com",
        "exa_mple.com",
        "ftp://example.com",
        "",
        "example.123",
        "-bad.example.com",
        ("a" * 60 + ".") * 5 + "com",
    ],
)
def test_rejects(raw: str) -> None:
    with pytest.raises(InvalidHostnameError):
        normalise_hostname(raw)
