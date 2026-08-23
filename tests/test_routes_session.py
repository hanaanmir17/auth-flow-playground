from tests.conftest import register_user


def test_register_creates_user(client):
    res = register_user(client)
    assert res.status_code == 201
    body = res.get_json()
    assert body["user"]["username"] == "alice"
    assert "password" not in body["user"]


def test_register_duplicate_username_returns_409(client):
    register_user(client)
    res = register_user(client)
    assert res.status_code == 409


def test_register_missing_password_returns_400(client):
    res = client.post("/api/register", json={"username": "bob"})
    assert res.status_code == 400


def test_register_short_password_returns_400(client):
    res = client.post("/api/register", json={"username": "bob", "password": "abc"})
    assert res.status_code == 400


def test_session_login_with_correct_credentials_succeeds(client):
    register_user(client)
    res = client.post("/api/login/session", json={"username": "alice", "password": "hunter22"})
    assert res.status_code == 200
    assert "session" in res.headers.get("Set-Cookie", "")


def test_session_login_with_wrong_password_returns_401(client):
    register_user(client)
    res = client.post("/api/login/session", json={"username": "alice", "password": "wrong"})
    assert res.status_code == 401


def test_session_login_with_unknown_user_returns_401(client):
    res = client.post("/api/login/session", json={"username": "ghost", "password": "whatever"})
    assert res.status_code == 401


def test_protected_session_route_requires_login(client):
    res = client.get("/api/protected/session")
    assert res.status_code == 401


def test_protected_session_route_works_after_login(client):
    register_user(client)
    client.post("/api/login/session", json={"username": "alice", "password": "hunter22"})
    res = client.get("/api/protected/session")
    assert res.status_code == 200
    assert res.get_json()["user"]["username"] == "alice"


def test_logout_clears_access_to_protected_session_route(client):
    register_user(client)
    client.post("/api/login/session", json={"username": "alice", "password": "hunter22"})
    logout_res = client.post("/api/logout/session")
    assert logout_res.status_code == 200
    res = client.get("/api/protected/session")
    assert res.status_code == 401


def test_debug_session_endpoint_shows_decoded_contents_after_login(client):
    register_user(client)
    client.post("/api/login/session", json={"username": "alice", "password": "hunter22"})
    res = client.get("/api/debug/session")
    assert res.status_code == 200
    body = res.get_json()
    assert body["raw_cookie"] is not None
    assert body["decoded_contents"]["user_id"] == 1
    assert body["error"] is None


def test_debug_session_endpoint_with_no_cookie_shows_none(client):
    res = client.get("/api/debug/session")
    body = res.get_json()
    assert body["raw_cookie"] is None
    assert body["decoded_contents"] is None
