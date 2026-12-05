"""PBKDF2-HMAC-SHA256 (200,000 iterations, random 16-byte salt) + HS256 JWT (design 9.2)."""
import base64
import hashlib
import hmac
import logging
import os
from datetime import datetime, timedelta, timezone

import jwt

ITER = 200_000
log = logging.getLogger("cci.auth")


def hash_password(pw, salt=None, iterations=ITER):
    salt = salt or os.urandom(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${base64.b64encode(salt).decode()}${base64.b64encode(h).decode()}"


def verify_password(pw, stored):
    try:
        algo, it, salt, h = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), base64.b64decode(salt), int(it))
        return algo == "pbkdf2_sha256" and hmac.compare_digest(calc, base64.b64decode(h))
    except Exception:
        return False


def make_token(username, role, secret, minutes=480):
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": username, "role": role, "iat": now, "exp": now + timedelta(minutes=minutes)},
                      secret, algorithm="HS256")


def read_token(token, secret):
    """-> claims dict or None (bad signature / expired / malformed)."""
    try:
        return jwt.decode(token, secret, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


def seed_admin(store, user, password):
    if not password:
        raise RuntimeError("ADMIN_PASSWORD is not set. Set ADMIN_USER / ADMIN_PASSWORD in integrated/.env (see .env.example).")
    if password in ("admin", "password", "changeme", "admin123"):
        log.warning("ADMIN_PASSWORD is a well-known default; change it")
    store.upsert_user(user, hash_password(password), "admin")
