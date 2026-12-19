import uuid
from datetime import timedelta

import jwt
import pytest

from app.core import security
from app.core.config import get_settings
from app.core.security import InvalidTokenError


def test_password_hash_verifies() -> None:
    password_hash = security.hash_password("correct horse battery")

    assert security.verify_password("correct horse battery", password_hash)


def test_wrong_password_fails() -> None:
    password_hash = security.hash_password("correct horse battery")

    assert not security.verify_password("wrong password", password_hash)


def test_garbage_hash_fails_instead_of_raising() -> None:
    assert not security.verify_password("anything", "not-a-hash")


def test_fresh_hash_does_not_need_rehash() -> None:
    assert not security.password_needs_rehash(security.hash_password("correct horse battery"))


def test_access_token_round_trip() -> None:
    user_id, session_id = uuid.uuid4(), uuid.uuid4()

    claims = security.decode_access_token(security.create_access_token(user_id, session_id))

    assert (claims.user_id, claims.session_id) == (user_id, session_id)


def test_expired_access_token_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ACCESS_TOKEN_MINUTES", "-1")
    get_settings.cache_clear()
    token = security.create_access_token(uuid.uuid4(), uuid.uuid4())

    with pytest.raises(InvalidTokenError):
        security.decode_access_token(token)


def test_signed_token_is_not_an_access_token() -> None:
    token = security.create_signed_token("verify-email", "someone", timedelta(hours=1))

    with pytest.raises(InvalidTokenError):
        security.decode_access_token(token)


def test_signed_token_round_trip() -> None:
    token = security.create_signed_token("verify-email", "someone", timedelta(hours=1))

    assert security.read_signed_token(token, "verify-email") == "someone"


def test_signed_token_with_wrong_purpose_is_rejected() -> None:
    token = security.create_signed_token("verify-email", "someone", timedelta(hours=1))

    with pytest.raises(InvalidTokenError):
        security.read_signed_token(token, "reset-password")


def test_expired_signed_token_is_rejected() -> None:
    token = security.create_signed_token("verify-email", "someone", timedelta(seconds=-1))

    with pytest.raises(InvalidTokenError):
        security.read_signed_token(token, "verify-email")


def test_tampered_token_is_rejected() -> None:
    token = security.create_signed_token("verify-email", "someone", timedelta(hours=1))
    header, payload, signature = token.split(".")
    tampered = ".".join([header, payload, signature[:-2] + "AA"])

    with pytest.raises(InvalidTokenError):
        security.read_signed_token(tampered, "verify-email")


def test_token_signed_with_another_key_is_rejected() -> None:
    forged = jwt.encode({"sub": "someone", "purpose": "verify-email"}, "x" * 40, algorithm="HS256")

    with pytest.raises(InvalidTokenError):
        security.read_signed_token(forged, "verify-email")


def test_hash_token_is_deterministic_and_differs_from_the_raw_token() -> None:
    assert security.hash_token("raw") == security.hash_token("raw")
    assert security.hash_token("raw") != "raw"


def test_new_refresh_token_returns_raw_token_and_its_hash() -> None:
    raw_token, token_hash = security.new_refresh_token()

    assert token_hash == security.hash_token(raw_token)
    assert security.new_refresh_token()[0] != raw_token
