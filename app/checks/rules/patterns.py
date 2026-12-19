"""Every rule pattern runs here, so a pathological regex cannot hang a scan."""

from collections.abc import Iterator

import regex

from app.core.config import get_settings


class PatternTimeoutError(Exception):
    """A pattern ran longer than `regex_timeout_seconds`."""


def search(pattern: str, text: str, flags: int = 0) -> regex.Match[str] | None:
    try:
        return regex.search(pattern, text, flags, timeout=get_settings().regex_timeout_seconds)
    except TimeoutError as error:
        raise PatternTimeoutError(f"pattern timed out: {pattern}") from error


def finditer(pattern: str, text: str, flags: int = 0) -> Iterator[regex.Match[str]]:
    """Yield matches lazily; the timeout applies to each step of the scan."""
    timeout = get_settings().regex_timeout_seconds
    iterator = regex.finditer(pattern, text, flags, timeout=timeout)
    while True:
        try:
            match = next(iterator, None)
        except TimeoutError as error:
            raise PatternTimeoutError(f"pattern timed out: {pattern}") from error
        if match is None:
            return
        yield match
