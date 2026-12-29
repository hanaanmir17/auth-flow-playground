"""HTTP routes: registration, both auth flows, protected routes, the debug
panel API, and the deliberate pitfall-demo endpoints."""
import time

from flask import Blueprint, current_app, jsonify, render_template, request, session
from itsdangerous import BadSignature

from . import auth_jwt, auth_session
from .models import User, db

bp = Blueprint("main", __name__)


def _rate_limiter():
    return current_app.extensions["login_rate_limiter"]


def _client_key(prefix: str) -> str:
    return f"{prefix}:{request.remote_addr or 'unknown'}"


def _bearer_token():
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer "):
        return header[len("Bearer ") :]
    return None


def _jwt_config():
    cfg = current_app.config
    return cfg["JWT_SECRET_KEY"], cfg["JWT_ACCESS_TOKEN_EXPIRES_SECONDS"], cfg["JWT_REFRESH_TOKEN_EXPIRES_SECONDS"]


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------


@bp.route("/")
def index():
    return render_template("index.html")


# ---------------------------------------------------------------------------
# Registration (shared by both auth modes)
# ---------------------------------------------------------------------------


@bp.route("/api/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400
    if len(password) < 6:
        return jsonify({"error": "password must be at least 6 characters"}), 400
    if User.query.filter_by(username=username).first() is not None:
        return jsonify({"error": "username already taken"}), 409

    user = User(username=username)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()

    return jsonify({"message": "user registered", "user": user.to_dict()}), 201


# ---------------------------------------------------------------------------
# Session-based auth
# ---------------------------------------------------------------------------


@bp.route("/api/login/session", methods=["POST"])
def login_session():
    limiter = _rate_limiter()
    key = _client_key("session-login")
    if not limiter.hit(key):
        return (
            jsonify(
                {
                    "error": "too many login attempts, please try again later",
                    "retry_after_seconds": limiter.remaining_seconds(key),
                }
            ),
            429,
        )

    data = request.get_json(silent=True) or {}
    user = User.query.filter_by(username=data.get("username") or "").first()
    if user is None or not user.check_password(data.get("password") or ""):
        return jsonify({"error": "invalid username or password"}), 401

    auth_session.login_user(session, user.id)
    return jsonify({"message": "logged in via session cookie", "user": user.to_dict()})


@bp.route("/api/logout/session", methods=["POST"])
def logout_session():
    auth_session.logout_user(session)
    return jsonify({"message": "logged out"})


@bp.route("/api/protected/session", methods=["GET"])
def protected_session():
    user_id = auth_session.get_session_user_id(session)
    if user_id is None:
        return jsonify({"error": "not authenticated: no valid session cookie"}), 401

    user = db.session.get(User, user_id)
    if user is None:
        return jsonify({"error": "session refers to a user that no longer exists"}), 401

    return jsonify(
        {
            "message": f"hello {user.username}, this route is protected by your session cookie",
            "user": user.to_dict(),
        }
    )


# ---------------------------------------------------------------------------
# JWT-based auth
# ---------------------------------------------------------------------------


@bp.route("/api/login/jwt", methods=["POST"])
def login_jwt():
    limiter = _rate_limiter()
    key = _client_key("jwt-login")
    if not limiter.hit(key):
        return (
            jsonify(
                {
                    "error": "too many login attempts, please try again later",
                    "retry_after_seconds": limiter.remaining_seconds(key),
                }
            ),
            429,
        )

    data = request.get_json(silent=True) or {}
    user = User.query.filter_by(username=data.get("username") or "").first()
    if user is None or not user.check_password(data.get("password") or ""):
        return jsonify({"error": "invalid username or password"}), 401

    secret, access_ttl, refresh_ttl = _jwt_config()
    access_token = auth_jwt.create_access_token(user.id, secret, access_ttl)
    refresh_token = auth_jwt.create_refresh_token(user.id, secret, refresh_ttl)

    return jsonify(
        {
            "message": "logged in via jwt",
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "expires_in": access_ttl,
        }
    )


@bp.route("/api/refresh", methods=["POST"])
def refresh():
    data = request.get_json(silent=True) or {}
    refresh_token = data.get("refresh_token") or _bearer_token()
    if not refresh_token:
        return jsonify({"error": "refresh_token is required"}), 400

    secret, access_ttl, _ = _jwt_config()
    try:
        new_access_token = auth_jwt.refresh_access_token(refresh_token, secret, access_ttl)
    except auth_jwt.TokenExpiredError:
        return jsonify({"error": "refresh token has expired, please log in again", "code": "refresh_token_expired"}), 401
    except auth_jwt.TokenInvalidError as exc:
        return jsonify({"error": f"invalid refresh token: {exc}", "code": "refresh_token_invalid"}), 401

    return jsonify({"access_token": new_access_token, "token_type": "Bearer", "expires_in": access_ttl})


@bp.route("/api/protected/jwt", methods=["GET"])
def protected_jwt():
    token = _bearer_token()
    if not token:
        return jsonify({"error": "missing Authorization: Bearer <token> header"}), 401

    secret, _, _ = _jwt_config()
    try:
        payload = auth_jwt.verify_access_token(token, secret)
    except auth_jwt.TokenExpiredError:
        return jsonify({"error": "token expired", "code": "token_expired"}), 401
    except auth_jwt.TokenInvalidError as exc:
        return jsonify({"error": f"invalid token: {exc}", "code": "token_invalid"}), 401

    try:
        user_id = int(payload["sub"])
    except (KeyError, ValueError):
        # Correctly signed, but not for a user (e.g. the demo tokens below).
        return jsonify({"error": "invalid token: subject is not a user id", "code": "token_invalid"}), 401

    user = db.session.get(User, user_id)
    if user is None:
        return jsonify({"error": "token subject no longer exists"}), 401

    return jsonify(
        {
            "message": f"hello {user.username}, this route is protected by your JWT access token",
            "user": user.to_dict(),
            "claims": payload,
        }
    )


# ---------------------------------------------------------------------------
# Debug panel
# ---------------------------------------------------------------------------


@bp.route("/api/debug/session", methods=["GET"])
def debug_session():
    cookie_name = current_app.config.get("SESSION_COOKIE_NAME", "session")
    raw_cookie = request.cookies.get(cookie_name)
    decoded_contents = None
    error = None

    if raw_cookie:
        try:
            serializer = current_app.session_interface.get_signing_serializer(current_app)
            decoded_contents = serializer.loads(raw_cookie)
        except BadSignature as exc:
            error = f"signature verification failed: {exc}"
        except Exception as exc:  # pragma: no cover - defensive
            error = str(exc)

    return jsonify(
        {
            "cookie_name": cookie_name,
            "raw_cookie": raw_cookie,
            "decoded_contents": decoded_contents,
            "error": error,
            "note": (
                "Flask sessions are SIGNED (itsdangerous) but NOT encrypted: "
                "the browser and anyone intercepting the cookie can read this "
                "JSON, they just cannot forge a new value without the server's "
                "SECRET_KEY. Never put secrets directly in the session."
            ),
        }
    )


@bp.route("/api/debug/jwt-decode", methods=["POST"])
def debug_jwt_decode():
    data = request.get_json(silent=True) or {}
    token = data.get("token") or _bearer_token()
    if not token:
        return jsonify({"error": "token is required"}), 400

    try:
        header, payload, signature = auth_jwt.decode_without_verification(token)
    except auth_jwt.TokenInvalidError as exc:
        return jsonify({"error": str(exc)}), 400

    secret, _, _ = _jwt_config()
    verification_status = "valid"
    verification_error = None
    try:
        auth_jwt.decode_token(token, secret)
    except auth_jwt.TokenExpiredError:
        verification_status = "expired"
    except auth_jwt.TokenInvalidError as exc:
        verification_status = "invalid"
        verification_error = str(exc)

    exp = payload.get("exp")
    seconds_until_expiry = (exp - int(time.time())) if isinstance(exp, (int, float)) else None
    header_b64, payload_b64, signature_b64 = token.split(".")

    return jsonify(
        {
            "raw_token": token,
            "parts": {"header": header_b64, "payload": payload_b64, "signature": signature_b64},
            "decoded_header": header,
            "decoded_payload": payload,
            "verification_status": verification_status,
            "verification_error": verification_error,
            "seconds_until_expiry": seconds_until_expiry,
        }
    )


# ---------------------------------------------------------------------------
# Deliberate pitfall demonstrations
# ---------------------------------------------------------------------------


@bp.route("/api/demo/expired-token", methods=["GET"])
def demo_expired_token():
    """Mint a token that is already expired and show that verifying it
    fails cleanly with a "token expired" error instead of crashing."""
    secret, _, _ = _jwt_config()
    token = auth_jwt.create_access_token("demo-user", secret, expires_in_seconds=-10)

    try:
        auth_jwt.verify_access_token(token, secret)
        result_status = "unexpectedly valid"
    except auth_jwt.TokenExpiredError:
        result_status = "token_expired"
    except auth_jwt.TokenInvalidError:
        result_status = "token_invalid"

    return jsonify(
        {
            "demo": "expired token",
            "token": token,
            "result_status": result_status,
            "explanation": (
                "This token was minted with an exp claim already 10 seconds in "
                "the past. verify_access_token() correctly raised "
                "TokenExpiredError, which the route turns into a clean 401 "
                "'token expired' response instead of a 500 crash."
            ),
        }
    )


@bp.route("/api/demo/tampered-token", methods=["GET"])
def demo_tampered_token():
    """Mint a valid token, flip one character of its signature, and show
    that verification correctly rejects the tampered token."""
    secret, _, _ = _jwt_config()
    token = auth_jwt.create_access_token("demo-user", secret, expires_in_seconds=900)
    header_b64, payload_b64, signature_b64 = token.split(".")

    chars = list(signature_b64)
    idx = 0
    chars[idx] = "A" if chars[idx] != "A" else "B"
    tampered_token = f"{header_b64}.{payload_b64}.{''.join(chars)}"

    try:
        auth_jwt.verify_access_token(tampered_token, secret)
        result_status = "unexpectedly valid"
    except auth_jwt.TokenExpiredError:
        result_status = "token_expired"
    except auth_jwt.TokenInvalidError:
        result_status = "signature_invalid"

    return jsonify(
        {
            "demo": "tampered token",
            "original_token": token,
            "tampered_token": tampered_token,
            "result_status": result_status,
            "explanation": (
                "One character of the signature was flipped after signing. "
                "Because the signature no longer matches header+payload under "
                "the server's secret key, verification raises TokenInvalidError "
                "and the tampered claims are never trusted."
            ),
        }
    )
