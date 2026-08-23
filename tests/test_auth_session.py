from app import auth_session


def test_login_user_sets_user_id_key():
    fake_session = {}
    auth_session.login_user(fake_session, 42)
    assert fake_session[auth_session.SESSION_USER_ID_KEY] == 42


def test_login_user_clears_any_previous_session_data():
    fake_session = {"leftover": "data", auth_session.SESSION_USER_ID_KEY: 1}
    auth_session.login_user(fake_session, 99)
    assert "leftover" not in fake_session
    assert fake_session[auth_session.SESSION_USER_ID_KEY] == 99


def test_logout_user_removes_user_id_key():
    fake_session = {auth_session.SESSION_USER_ID_KEY: 42}
    auth_session.logout_user(fake_session)
    assert auth_session.SESSION_USER_ID_KEY not in fake_session


def test_logout_user_is_a_no_op_when_not_logged_in():
    fake_session = {}
    auth_session.logout_user(fake_session)  # should not raise
    assert fake_session == {}


def test_get_session_user_id_returns_none_when_absent():
    assert auth_session.get_session_user_id({}) is None


def test_get_session_user_id_returns_stored_id():
    fake_session = {auth_session.SESSION_USER_ID_KEY: 7}
    assert auth_session.get_session_user_id(fake_session) == 7


def test_is_logged_in_true_after_login():
    fake_session = {}
    auth_session.login_user(fake_session, 1)
    assert auth_session.is_logged_in(fake_session) is True


def test_is_logged_in_false_before_login():
    assert auth_session.is_logged_in({}) is False


def test_is_logged_in_false_after_logout():
    fake_session = {}
    auth_session.login_user(fake_session, 1)
    auth_session.logout_user(fake_session)
    assert auth_session.is_logged_in(fake_session) is False
