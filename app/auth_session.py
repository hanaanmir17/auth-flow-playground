"""Session-based authentication helpers.

These functions operate on anything that behaves like Flask's ``session``
object (a mutable mapping), which keeps them easy to unit test with a plain
dict while still working against the real Flask session in the routes.

Flask's session is a dictionary that gets serialized with itsdangerous and
stored client-side as a signed (but NOT encrypted) cookie. "Signed" means
the client cannot forge or edit it without knowing the app's SECRET_KEY,
but it *can* read the contents, so nothing sensitive should ever be put in
the session -- only an opaque identifier like a user id.
"""

SESSION_USER_ID_KEY = "user_id"


def login_user(session, user_id) -> None:
    """Record an authenticated user's id in the session.

    The session is cleared first so nothing from a previous (or forged)
    session lingers after a fresh login.
    """
    session.clear()
    session[SESSION_USER_ID_KEY] = user_id


def logout_user(session) -> None:
    """Remove the authenticated user id from the session, if present."""
    if hasattr(session, "pop"):
        session.pop(SESSION_USER_ID_KEY, None)


def get_session_user_id(session):
    """Return the logged-in user's id, or None if nobody is logged in."""
    return session.get(SESSION_USER_ID_KEY)


def is_logged_in(session) -> bool:
    return SESSION_USER_ID_KEY in session
