"""Database models."""
from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

db = SQLAlchemy()

# Explicitly pinned hashing method. werkzeug's default ("scrypt") depends on
# OpenSSL being built with scrypt support, which is not guaranteed on every
# platform/container image and has caused real "why won't login work here"
# incidents. pbkdf2:sha256 is implemented in pure Python inside hashlib and
# is available everywhere, so it is pinned explicitly rather than relying on
# whatever werkzeug's default happens to be.
PASSWORD_HASH_METHOD = "pbkdf2:sha256"


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password, method=PASSWORD_HASH_METHOD)

    def check_password(self, password: str) -> bool:
        if not self.password_hash:
            return False
        return check_password_hash(self.password_hash, password)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "username": self.username,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"<User id={self.id} username={self.username!r}>"
