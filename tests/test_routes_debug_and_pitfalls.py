import time

from tests.conftest import register_user


def test_debug_jwt_decode_requires_a_token(client):
    res = client.post("/api/debug/jwt-decode", json={})
    assert res.status_code == 400


def test_debug_jwt_decode_shows_parts_and_valid_status(client):
    register_user(client)
    login_res = client.post("/api/login/jwt", json={"username": "alice", "password": "hunter22"})
    token = login_res.get_json()["access_token"]
    res = client.post("/api/debug/jwt-decode", json={"token": token})
    body = res.get_json()
    assert res.status_code == 200
    assert body["verification_status"] == "valid"
    assert body["decoded_payload"]["sub"] == "1"
    assert set(body["parts"].keys()) == {"header", "payload", "signature"}
    assert body["seconds_until_expiry"] > 0


def test_debug_jwt_decode_flags_expired_token(client, app):
    from app import auth_jwt

    with app.app_context():
        secret = app.config["JWT_SECRET_KEY"]
    token = auth_jwt.create_access_token(1, secret, expires_in_seconds=-100)
    res = client.post("/api/debug/jwt-decode", json={"token": token})
    body = res.get_json()
    assert body["verification_status"] == "expired"


def test_debug_jwt_decode_flags_tampered_token(client):
    register_user(client)
    login_res = client.post("/api/login/jwt", json={"username": "alice", "password": "hunter22"})
    token = login_res.get_json()["access_token"]
    header_b64, payload_b64, sig_b64 = token.split(".")
    chars = list(sig_b64)
    chars[0] = "A" if chars[0] != "A" else "B"
    tampered = f"{header_b64}.{payload_b64}.{''.join(chars)}"
    res = client.post("/api/debug/jwt-decode", json={"token": tampered})
    body = res.get_json()
    assert body["verification_status"] == "invalid"


def test_demo_expired_token_endpoint_reports_token_expired(client):
    res = client.get("/api/demo/expired-token")
    assert res.status_code == 200
    body = res.get_json()
    assert body["result_status"] == "token_expired"
    assert "token" in body


def test_demo_tampered_token_endpoint_reports_signature_invalid(client):
    res = client.get("/api/demo/tampered-token")
    assert res.status_code == 200
    body = res.get_json()
    assert body["result_status"] == "signature_invalid"
    assert body["original_token"] != body["tampered_token"]


def test_index_page_renders(client):
    res = client.get("/")
    assert res.status_code == 200
    assert b"Auth Flow Playground" in res.data


def test_rate_limiter_blocks_session_login_after_threshold(strict_rate_limit_client):
    for _ in range(3):
        res = strict_rate_limit_client.post(
            "/api/login/session", json={"username": "nobody", "password": "wrong"}
        )
        assert res.status_code == 401
    blocked_res = strict_rate_limit_client.post(
        "/api/login/session", json={"username": "nobody", "password": "wrong"}
    )
    assert blocked_res.status_code == 429


def test_rate_limiter_allows_login_again_after_window_resets(strict_rate_limit_client):
    for _ in range(3):
        strict_rate_limit_client.post("/api/login/session", json={"username": "nobody", "password": "wrong"})
    blocked_res = strict_rate_limit_client.post(
        "/api/login/session", json={"username": "nobody", "password": "wrong"}
    )
    assert blocked_res.status_code == 429

    time.sleep(1.2)  # window_seconds=1 on the strict fixture

    allowed_res = strict_rate_limit_client.post(
        "/api/login/session", json={"username": "nobody", "password": "wrong"}
    )
    assert allowed_res.status_code == 401  # rejected for bad creds, not rate-limited


def test_rate_limiter_tracks_session_and_jwt_login_independently(strict_rate_limit_client):
    for _ in range(3):
        strict_rate_limit_client.post("/api/login/session", json={"username": "nobody", "password": "wrong"})
    blocked_session = strict_rate_limit_client.post(
        "/api/login/session", json={"username": "nobody", "password": "wrong"}
    )
    assert blocked_session.status_code == 429

    jwt_res = strict_rate_limit_client.post("/api/login/jwt", json={"username": "nobody", "password": "wrong"})
    assert jwt_res.status_code == 401  # jwt login counter is separate, so not yet blocked
