import hashlib
import secrets
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from jwt import InvalidTokenError

from app.core.config import get_settings

ALGORITHM = "HS256"
ACCESS_TOKEN_TYPE = "access"

_password_hasher = PasswordHasher()

__all__ = [
    "AccessClaims",
    "InvalidTokenError",
    "create_access_token",
    "create_signed_token",
    "decode_access_token",
    "hash_password",
    "hash_token",
    "new_refresh_token",
    "password_needs_rehash",
    "read_signed_claims",
    "read_signed_token",
    "verify_password",
]


@dataclass(frozen=True)
class AccessClaims:
    user_id: uuid.UUID
    session_id: uuid.UUID


def hash_password(password: str) -> str:
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    return _password_hasher.check_needs_rehash(password_hash)


def _encode(claims: Mapping[str, object], lifetime: timedelta) -> str:
    payload = {**claims, "exp": datetime.now(UTC) + lifetime}
    return jwt.encode(payload, get_settings().secret_key, algorithm=ALGORITHM)


def _decode(token: str) -> dict[str, object]:
    return jwt.decode(
        token, get_settings().secret_key, algorithms=[ALGORITHM], options={"require": ["exp"]}
    )


def create_access_token(user_id: uuid.UUID, session_id: uuid.UUID) -> str:
    lifetime = timedelta(minutes=get_settings().access_token_minutes)
    claims = {"sub": str(user_id), "sid": str(session_id), "type": ACCESS_TOKEN_TYPE}
    return _encode(claims, lifetime)


def decode_access_token(token: str) -> AccessClaims:
    claims = _decode(token)
    if claims.get("type") != ACCESS_TOKEN_TYPE:
        raise InvalidTokenError("Not an access token")
    try:
        return AccessClaims(
            user_id=uuid.UUID(str(claims["sub"])), session_id=uuid.UUID(str(claims["sid"]))
        )
    except (KeyError, ValueError) as error:
        raise InvalidTokenError("Malformed access token") from error


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode()).hexdigest()


def new_refresh_token() -> tuple[str, str]:
    """Return the raw token for the cookie and its hash for the database."""
    raw_token = secrets.token_urlsafe(32)
    return raw_token, hash_token(raw_token)


def create_signed_token(
    purpose: str, subject: str, max_age: timedelta, extra_claims: Mapping[str, str] | None = None
) -> str:
    return _encode({**(extra_claims or {}), "sub": subject, "purpose": purpose}, max_age)


def read_signed_claims(token: str, purpose: str) -> dict[str, object]:
    claims = _decode(token)
    if claims.get("purpose") != purpose or "sub" not in claims:
        raise InvalidTokenError("Wrong token purpose")
    return claims


def read_signed_token(token: str, purpose: str) -> str:
    return str(read_signed_claims(token, purpose)["sub"])
