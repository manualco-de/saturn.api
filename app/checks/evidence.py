"""Helpers that keep evidence safe to store."""

FULL_MASK_LIMIT = 12
KEPT_EDGE = 4
KEPT_SHORT = 2
ELLIPSIS = "…"


def mask_secret(value: str) -> str:
    """Keep just enough of a secret to recognise it. Evidence never holds a full secret."""
    if len(value) <= FULL_MASK_LIMIT:
        return value[:KEPT_SHORT] + ELLIPSIS
    return value[:KEPT_EDGE] + ELLIPSIS + value[-KEPT_EDGE:]
