"""JWT creation, verification, and refresh logic.

Every function here is a pure function that takes its secret key as an
explicit parameter rather than reaching for a global/app config value. That
makes the whole module trivially testable (tests just pass a throwaway test
key) and avoids the classic mistake of accidentally signing tokens with a
default/hardcoded secret in production.
"""
from __future__ import annotations

import base64
import binascii
import json
import time
import uuid

import jwt

ACCESS_TOKEN_TYPE = "access"
REFRESH_TOKEN_TYPE = "refresh"

DEFAULT_ACCESS_TOKEN_EXPIRES_SECONDS = 15 * 60
DEFAULT_REFRESH_TOKEN_EXPIRES_SECONDS = 7 * 24 * 60 * 60
DEFAULT_ALGORITHM = "HS256"


class TokenError(Exception):
    """Base class for all token problems raised by this module."""


class TokenExpiredError(TokenError):
    """Raised when a token's ``exp`` claim is in the past."""


class TokenInvalidError(TokenError):
    """Raised for a malformed token, bad signature, or wrong claims."""


def _now() -> int:
    return int(time.time())


def create_token(
    subject,
    secret_key: str,
    expires_in_seconds: int,
    token_type: str,
    algorithm: str = DEFAULT_ALGORITHM,
    extra_claims: dict | None = None,
) -> str:
    """Create and sign a JWT with standard claims (sub, iat, exp) plus a
    custom ``type`` claim used to distinguish access tokens from refresh
    tokens (so a refresh token can never be replayed as an access token).
    """
    now = _now()
    payload = {
        "sub": str(subject),
        "iat": now,
        "exp": now + expires_in_seconds,
        "type": token_type,
        "jti": uuid.uuid4().hex,
    }
    if extra_claims:
        payload.update(extra_claims)
    return jwt.encode(payload, secret_key, algorithm=algorithm)


def create_access_token(
    subject,
    secret_key: str,
    expires_in_seconds: int = DEFAULT_ACCESS_TOKEN_EXPIRES_SECONDS,
    algorithm: str = DEFAULT_ALGORITHM,
) -> str:
    return create_token(subject, secret_key, expires_in_seconds, ACCESS_TOKEN_TYPE, algorithm)


def create_refresh_token(
    subject,
    secret_key: str,
    expires_in_seconds: int = DEFAULT_REFRESH_TOKEN_EXPIRES_SECONDS,
    algorithm: str = DEFAULT_ALGORITHM,
) -> str:
    return create_token(subject, secret_key, expires_in_seconds, REFRESH_TOKEN_TYPE, algorithm)


def decode_token(token: str, secret_key: str, algorithms: list[str] | None = None) -> dict:
    """Verify signature + expiry and return the decoded claims.

    Raises TokenExpiredError / TokenInvalidError instead of letting the
    underlying PyJWT exceptions leak out, so callers only need to handle
    two clearly named cases.
    """
    algorithms = algorithms or [DEFAULT_ALGORITHM]
    try:
        return jwt.decode(token, secret_key, algorithms=algorithms)
    except jwt.ExpiredSignatureError as exc:
        raise TokenExpiredError("Token has expired") from exc
    except jwt.InvalidTokenError as exc:
        raise TokenInvalidError(f"Token is invalid: {exc}") from exc


def verify_access_token(token: str, secret_key: str) -> dict:
    payload = decode_token(token, secret_key)
    if payload.get("type") != ACCESS_TOKEN_TYPE:
        raise TokenInvalidError("Token is not an access token")
    return payload


def verify_refresh_token(token: str, secret_key: str) -> dict:
    payload = decode_token(token, secret_key)
    if payload.get("type") != REFRESH_TOKEN_TYPE:
        raise TokenInvalidError("Token is not a refresh token")
    return payload


def refresh_access_token(
    refresh_token: str,
    secret_key: str,
    expires_in_seconds: int = DEFAULT_ACCESS_TOKEN_EXPIRES_SECONDS,
    algorithm: str = DEFAULT_ALGORITHM,
) -> str:
    """Validate a refresh token and mint a brand new short-lived access
    token for the same subject. Raises the same TokenExpiredError /
    TokenInvalidError as verification if the refresh token itself is bad.
    """
    payload = verify_refresh_token(refresh_token, secret_key)
    return create_access_token(payload["sub"], secret_key, expires_in_seconds, algorithm)


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded)


def decode_without_verification(token: str):
    """Split a JWT into its three parts and decode header + payload as JSON
    WITHOUT checking the signature. This exists purely for the Debug Panel
    so the UI can show "here is what the token claims to contain" — it must
    never be used to make an authorization decision.
    """
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenInvalidError("Malformed token: expected header.payload.signature")
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except (ValueError, binascii.Error) as exc:
        raise TokenInvalidError(f"Could not decode token segments: {exc}") from exc
    return header, payload, parts[2]
