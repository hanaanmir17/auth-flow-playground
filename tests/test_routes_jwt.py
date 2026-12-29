from app import auth_jwt
from tests.conftest import register_user


def test_jwt_login_returns_access_and_refresh_tokens(client):
    register_user(client)
    res = client.post("/api/login/jwt", json={"username": "alice", "password": "hunter22"})
    assert res.status_code == 200
    body = res.get_json()
    assert body["access_token"]
    assert body["refresh_token"]
    assert body["token_type"] == "Bearer"


def test_jwt_login_with_wrong_password_returns_401(client):
    register_user(client)
    res = client.post("/api/login/jwt", json={"username": "alice", "password": "wrong"})
    assert res.status_code == 401


def test_protected_jwt_route_requires_bearer_token(client):
    res = client.get("/api/protected/jwt")
    assert res.status_code == 401


def test_protected_jwt_route_works_with_valid_token(client):
    register_user(client)
    login_res = client.post("/api/login/jwt", json={"username": "alice", "password": "hunter22"})
    token = login_res.get_json()["access_token"]
    res = client.get("/api/protected/jwt", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    assert res.get_json()["user"]["username"] == "alice"


def test_protected_jwt_route_rejects_expired_token(client, app):
    register_user(client)
    with app.app_context():
        secret = app.config["JWT_SECRET_KEY"]
    expired_token = auth_jwt.create_access_token(1, secret, expires_in_seconds=-5)
    res = client.get("/api/protected/jwt", headers={"Authorization": f"Bearer {expired_token}"})
    assert res.status_code == 401
    assert res.get_json()["code"] == "token_expired"


def test_protected_jwt_route_rejects_tampered_token(client, app):
    register_user(client)
    login_res = client.post("/api/login/jwt", json={"username": "alice", "password": "hunter22"})
    token = login_res.get_json()["access_token"]
    header_b64, payload_b64, sig_b64 = token.split(".")
    chars = list(sig_b64)
    chars[0] = "A" if chars[0] != "A" else "B"
    tampered = f"{header_b64}.{payload_b64}.{''.join(chars)}"
    res = client.get("/api/protected/jwt", headers={"Authorization": f"Bearer {tampered}"})
    assert res.status_code == 401
    assert res.get_json()["code"] == "token_invalid"


def test_protected_jwt_route_rejects_malformed_header(client):
    res = client.get("/api/protected/jwt", headers={"Authorization": "NotBearer abc"})
    assert res.status_code == 401


def test_refresh_endpoint_issues_a_new_valid_access_token(client):
    register_user(client)
    login_res = client.post("/api/login/jwt", json={"username": "alice", "password": "hunter22"})
    refresh_token = login_res.get_json()["refresh_token"]
    res = client.post("/api/refresh", json={"refresh_token": refresh_token})
    assert res.status_code == 200
    new_token = res.get_json()["access_token"]
    protected_res = client.get("/api/protected/jwt", headers={"Authorization": f"Bearer {new_token}"})
    assert protected_res.status_code == 200


def test_refresh_endpoint_rejects_missing_refresh_token(client):
    res = client.post("/api/refresh", json={})
    assert res.status_code == 400


def test_refresh_endpoint_rejects_an_access_token_used_as_refresh(client):
    register_user(client)
    login_res = client.post("/api/login/jwt", json={"username": "alice", "password": "hunter22"})
    access_token = login_res.get_json()["access_token"]
    res = client.post("/api/refresh", json={"refresh_token": access_token})
    assert res.status_code == 401
    assert res.get_json()["code"] == "refresh_token_invalid"


def test_refresh_endpoint_rejects_tampered_refresh_token(client):
    register_user(client)
    login_res = client.post("/api/login/jwt", json={"username": "alice", "password": "hunter22"})
    refresh_token = login_res.get_json()["refresh_token"]
    header_b64, payload_b64, sig_b64 = refresh_token.split(".")
    chars = list(sig_b64)
    chars[0] = "A" if chars[0] != "A" else "B"
    tampered = f"{header_b64}.{payload_b64}.{''.join(chars)}"
    res = client.post("/api/refresh", json={"refresh_token": tampered})
    assert res.status_code == 401


def test_protected_jwt_route_rejects_a_token_whose_subject_is_not_a_user_id(client):
    # The tampered-token demo hands out this correctly signed token.
    token = client.get("/api/demo/tampered-token").get_json()["original_token"]
    res = client.get("/api/protected/jwt", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 401
    assert res.get_json()["code"] == "token_invalid"
