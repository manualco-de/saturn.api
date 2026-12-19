from app.checks.evidence import mask_secret


def test_long_secret_keeps_only_first_and_last_four_characters() -> None:
    key = "ABCD" + "x" * 24 + "WXYZ"

    assert len(key) == 32
    assert mask_secret(key) == "ABCD…WXYZ"


def test_short_secret_keeps_only_first_two_characters() -> None:
    assert mask_secret("abcdefghij") == "ab…"


def test_twelve_characters_counts_as_short() -> None:
    assert mask_secret("abcdefghijkl") == "ab…"
