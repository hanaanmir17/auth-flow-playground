"""Application factory for Auth Flow Playground."""
import os

from flask import Flask

from .models import db
from .rate_limit import RateLimiter


def create_app(test_config=None):
    """Create and configure the Flask application.

    Using an application factory (rather than a module-level global app)
    means tests can spin up isolated instances with their own database,
    secret keys, and rate-limit settings.
    """
    app = Flask(__name__, instance_relative_config=True)

    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY", "dev-session-secret-change-me"),
        SQLALCHEMY_DATABASE_URI=os.environ.get(
            "DATABASE_URL",
            "sqlite:///" + os.path.join(app.instance_path, "auth_flow_playground.db"),
        ),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        JWT_SECRET_KEY=os.environ.get("JWT_SECRET_KEY", "dev-jwt-secret-change-me"),
        JWT_ALGORITHM="HS256",
        JWT_ACCESS_TOKEN_EXPIRES_SECONDS=15 * 60,  # 15 minutes
        JWT_REFRESH_TOKEN_EXPIRES_SECONDS=7 * 24 * 60 * 60,  # 7 days
        RATE_LIMIT_MAX_ATTEMPTS=5,
        RATE_LIMIT_WINDOW_SECONDS=60,
        # Session cookie hardening. SECURE is left False by default so the
        # demo also works over plain HTTP on localhost; flip it on when
        # deploying behind HTTPS (see README for the full explanation).
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true",
    )

    if test_config:
        app.config.update(test_config)

    try:
        os.makedirs(app.instance_path)
    except OSError:
        pass

    db.init_app(app)

    # A single in-memory rate limiter shared by every login endpoint.
    # Stored on app.extensions so each app instance (e.g. each test) gets
    # its own isolated counters instead of sharing global module state.
    app.extensions["login_rate_limiter"] = RateLimiter(
        max_attempts=app.config["RATE_LIMIT_MAX_ATTEMPTS"],
        window_seconds=app.config["RATE_LIMIT_WINDOW_SECONDS"],
    )

    from . import routes

    app.register_blueprint(routes.bp)

    with app.app_context():
        db.create_all()

    return app
