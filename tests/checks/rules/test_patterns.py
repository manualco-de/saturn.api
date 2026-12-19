import time

import pytest

from app.checks.rules.patterns import PatternTimeoutError, finditer, search
from app.core.config import get_settings


@pytest.fixture(autouse=True)
def short_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REGEX_TIMEOUT_SECONDS", "0.2")
    get_settings.cache_clear()


def test_search_finds_a_match() -> None:
    match = search(r"\d+", "nginx/1.18.0")

    assert match is not None
    assert match.group() == "1"


def test_search_returns_none_without_a_match() -> None:
    assert search(r"\d", "nginx") is None


def test_finditer_yields_every_match() -> None:
    assert [m.group() for m in finditer(r"\d", "a1b2c3")] == ["1", "2", "3"]


def test_a_catastrophic_pattern_times_out() -> None:
    started = time.monotonic()

    with pytest.raises(PatternTimeoutError):
        search(r"(a+)+$", "a" * 5000 + "b")

    assert time.monotonic() - started < 2


def test_finditer_times_out_on_a_catastrophic_pattern() -> None:
    with pytest.raises(PatternTimeoutError):
        list(finditer(r"(a+)+$", "a" * 5000 + "b"))
