import time

import jwt as pyjwt
import pytest

from app import auth_jwt

SECRET = "test-jwt-secret-key"
OTHER_SECRET = "a-completely-different-secret"


def test_create_access_token_returns_a_string():
    token = auth_jwt.create_access_token("123", SECRET)
    assert isinstance(token, str)
    assert token.count(".") == 2


def test_access_token_contains_expected_claims():
    token = auth_jwt.create_access_token("123", SECRET, expires_in_seconds=900)
    payload = pyjwt.decode(token, SECRET, algorithms=["HS256"])
    assert payload["sub"] == "123"
    assert payload["type"] == auth_jwt.ACCESS_TOKEN_TYPE
    assert "iat" in payload
    assert "exp" in payload
    assert payload["exp"] - payload["iat"] == 900


def test_refresh_token_has_refresh_type_claim():
    token = auth_jwt.create_refresh_token("123", SECRET, expires_in_seconds=3600)
    payload = pyjwt.decode(token, SECRET, algorithms=["HS256"])
    assert payload["type"] == auth_jwt.REFRESH_TOKEN_TYPE


def test_refresh_token_default_expiry_longer_than_access_token_default():
    assert auth_jwt.DEFAULT_REFRESH_TOKEN_EXPIRES_SECONDS > auth_jwt.DEFAULT_ACCESS_TOKEN_EXPIRES_SECONDS


def test_verify_access_token_accepts_valid_token():
    token = auth_jwt.create_access_token("123", SECRET, expires_in_seconds=900)
    payload = auth_jwt.verify_access_token(token, SECRET)
    assert payload["sub"] == "123"


def test_verify_access_token_rejects_expired_token():
    token = auth_jwt.create_access_token("123", SECRET, expires_in_seconds=1)
    time.sleep(1.5)
    with pytest.raises(auth_jwt.TokenExpiredError):
        auth_jwt.verify_access_token(token, SECRET)


def test_decode_token_rejects_tampered_signature():
    token = auth_jwt.create_access_token("123", SECRET, expires_in_seconds=900)
    header_b64, payload_b64, sig_b64 = token.split(".")
    chars = list(sig_b64)
    chars[0] = "A" if chars[0] != "A" else "B"
    tampered = f"{header_b64}.{payload_b64}.{''.join(chars)}"
    with pytest.raises(auth_jwt.TokenInvalidError):
        auth_jwt.decode_token(tampered, SECRET)


def test_decode_token_rejects_token_signed_with_wrong_secret():
    token = auth_jwt.create_access_token("123", OTHER_SECRET, expires_in_seconds=900)
    with pytest.raises(auth_jwt.TokenInvalidError):
        auth_jwt.decode_token(token, SECRET)


def test_decode_token_rejects_garbage_string():
    with pytest.raises(auth_jwt.TokenInvalidError):
        auth_jwt.decode_token("not-a-real-token", SECRET)


def test_verify_access_token_rejects_a_refresh_token():
    refresh = auth_jwt.create_refresh_token("123", SECRET)
    with pytest.raises(auth_jwt.TokenInvalidError):
        auth_jwt.verify_access_token(refresh, SECRET)


def test_verify_refresh_token_rejects_an_access_token():
    access = auth_jwt.create_access_token("123", SECRET)
    with pytest.raises(auth_jwt.TokenInvalidError):
        auth_jwt.verify_refresh_token(access, SECRET)


def test_refresh_access_token_issues_new_valid_access_token():
    refresh = auth_jwt.create_refresh_token("123", SECRET, expires_in_seconds=3600)
    new_access = auth_jwt.refresh_access_token(refresh, SECRET, expires_in_seconds=900)
    payload = auth_jwt.verify_access_token(new_access, SECRET)
    assert payload["sub"] == "123"
    assert payload["type"] == auth_jwt.ACCESS_TOKEN_TYPE


def test_refresh_access_token_rejects_expired_refresh_token():
    refresh = auth_jwt.create_refresh_token("123", SECRET, expires_in_seconds=1)
    time.sleep(1.5)
    with pytest.raises(auth_jwt.TokenExpiredError):
        auth_jwt.refresh_access_token(refresh, SECRET)


def test_refresh_access_token_rejects_tampered_refresh_token():
    refresh = auth_jwt.create_refresh_token("123", SECRET, expires_in_seconds=3600)
    header_b64, payload_b64, sig_b64 = refresh.split(".")
    chars = list(sig_b64)
    chars[-1] = "A" if chars[-1] != "A" else "B"
    tampered = f"{header_b64}.{payload_b64}.{''.join(chars)}"
    with pytest.raises(auth_jwt.TokenInvalidError):
        auth_jwt.refresh_access_token(tampered, SECRET)


def test_decode_without_verification_returns_header_and_payload():
    token = auth_jwt.create_access_token("123", SECRET, expires_in_seconds=900)
    header, payload, signature = auth_jwt.decode_without_verification(token)
    assert header["alg"] == "HS256"
    assert payload["sub"] == "123"
    assert isinstance(signature, str)


def test_decode_without_verification_works_even_for_wrong_secret_token():
    # This function must not verify the signature -- it's for display only.
    token = auth_jwt.create_access_token("123", OTHER_SECRET, expires_in_seconds=900)
    header, payload, _ = auth_jwt.decode_without_verification(token)
    assert payload["sub"] == "123"


def test_decode_without_verification_raises_on_malformed_token():
    with pytest.raises(auth_jwt.TokenInvalidError):
        auth_jwt.decode_without_verification("only.two.parts.too.many")


def test_decode_without_verification_raises_on_single_segment():
    with pytest.raises(auth_jwt.TokenInvalidError):
        auth_jwt.decode_without_verification("justastring")


def test_create_token_includes_unique_jti_per_call():
    token1 = auth_jwt.create_access_token("123", SECRET)
    token2 = auth_jwt.create_access_token("123", SECRET)
    _, payload1, _ = auth_jwt.decode_without_verification(token1)
    _, payload2, _ = auth_jwt.decode_without_verification(token2)
    assert payload1["jti"] != payload2["jti"]
