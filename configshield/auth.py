"""Dashboard users: PBKDF2 password hashing and JWT tokens."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
from datetime import datetime, timedelta, timezone

import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import ensure_config
from .models import User

ITERATIONS = 310_000
TOKEN_HOURS = 8


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return f"pbkdf2_sha256${ITERATIONS}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def check_password(password: str, stored: str) -> bool:
    try:
        _, it, salt, dk = stored.split("$")
        new = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(salt), int(it))
        return hmac.compare_digest(new, base64.b64decode(dk))
    except Exception:  # noqa: BLE001
        return False


def set_user(s: Session, username: str, password: str) -> User:
    if len(password) < 8:
        raise ValueError("password must be at least 8 characters")
    u = s.scalar(select(User).where(User.username == username))
    if u is None:
        u = User(username=username, password_hash="")
        s.add(u)
    u.password_hash = hash_password(password)
    return u


def authenticate(s: Session, username: str, password: str) -> User | None:
    u = s.scalar(select(User).where(User.username == username))
    return u if u and check_password(password, u.password_hash) else None


def make_token(username: str) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": username, "iat": now, "exp": now + timedelta(hours=TOKEN_HOURS)},
                      ensure_config().jwt_secret, algorithm="HS256")


def read_token(token: str) -> str | None:
    try:
        return jwt.decode(token, ensure_config().jwt_secret, algorithms=["HS256"]).get("sub")
    except jwt.PyJWTError:
        return None
