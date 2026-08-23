import pytest

from app import create_app
from app.models import db as _db


def _make_app(tmp_path, **overrides):
    db_path = tmp_path / "test.db"
    config = {
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_path}",
        "SECRET_KEY": "test-secret-key",
        "JWT_SECRET_KEY": "test-jwt-secret-key",
        "JWT_ACCESS_TOKEN_EXPIRES_SECONDS": 900,
        "JWT_REFRESH_TOKEN_EXPIRES_SECONDS": 3600,
        "RATE_LIMIT_MAX_ATTEMPTS": 5,
        "RATE_LIMIT_WINDOW_SECONDS": 60,
    }
    config.update(overrides)
    return create_app(config)


@pytest.fixture()
def app(tmp_path):
    application = _make_app(tmp_path)
    yield application


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def strict_rate_limit_app(tmp_path):
    """A separate app instance with a tiny rate-limit window/threshold so
    tests can exercise the 429 + reset behaviour quickly."""
    application = _make_app(
        tmp_path,
        RATE_LIMIT_MAX_ATTEMPTS=3,
        RATE_LIMIT_WINDOW_SECONDS=1,
    )
    yield application


@pytest.fixture()
def strict_rate_limit_client(strict_rate_limit_app):
    return strict_rate_limit_app.test_client()


def register_user(client, username="alice", password="hunter22"):
    return client.post("/api/register", json={"username": username, "password": password})
