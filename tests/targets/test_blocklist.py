import pytest

from app.targets.blocklist import is_blocked


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("example.org", True),
        ("shop.example.org", True),
        ("example.org.uk", False),
        ("notexample.org", False),
    ],
)
def test_a_listed_name_and_its_subdomains_are_blocked(hostname: str, expected: bool) -> None:
    assert is_blocked(hostname, ["example.org"]) is expected


def test_nothing_is_blocked_by_an_empty_list() -> None:
    assert is_blocked("example.org", []) is False
