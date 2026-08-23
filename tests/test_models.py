from app.models import PASSWORD_HASH_METHOD, User


def test_set_password_stores_a_hash_not_plaintext():
    user = User(username="alice")
    user.set_password("hunter22")
    assert user.password_hash != "hunter22"
    assert "hunter22" not in user.password_hash


def test_set_password_uses_pinned_pbkdf2_sha256_method():
    user = User(username="alice")
    user.set_password("hunter22")
    assert PASSWORD_HASH_METHOD == "pbkdf2:sha256"
    assert user.password_hash.startswith("pbkdf2:sha256:")


def test_check_password_correct_password_returns_true():
    user = User(username="alice")
    user.set_password("hunter22")
    assert user.check_password("hunter22") is True


def test_check_password_wrong_password_returns_false():
    user = User(username="alice")
    user.set_password("hunter22")
    assert user.check_password("wrong-password") is False


def test_check_password_is_case_sensitive():
    user = User(username="alice")
    user.set_password("Hunter22")
    assert user.check_password("hunter22") is False


def test_check_password_with_no_hash_set_returns_false():
    user = User(username="alice")
    assert user.check_password("anything") is False


def test_to_dict_contains_expected_keys_and_excludes_hash():
    user = User(username="alice")
    user.set_password("hunter22")
    data = user.to_dict()
    assert set(data.keys()) == {"id", "username", "created_at"}
    assert "password_hash" not in data
    assert "hunter22" not in str(data)


def test_two_users_with_same_password_get_different_hashes():
    user1 = User(username="alice")
    user1.set_password("hunter22")
    user2 = User(username="bob")
    user2.set_password("hunter22")
    # pbkdf2 hashing includes a random salt, so hashes must differ.
    assert user1.password_hash != user2.password_hash
