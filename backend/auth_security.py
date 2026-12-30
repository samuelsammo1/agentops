import hashlib
import hmac
import os
import secrets
import sqlite3
from contextlib import contextmanager
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import (
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)
from fastapi import HTTPException, Request, Response

PASSWORD_HASHER = PasswordHasher()
SESSION_COOKIE = "agentops_session"
SESSION_DAYS = 7
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true").lower() == "true"


def utc_now():
    return datetime.now(timezone.utc)


def timestamp():
    return utc_now().isoformat()


@contextmanager
def connect_db(db_path):
    db = sqlite3.connect(db_path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("PRAGMA busy_timeout = 10000")
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def hash_password(password):
    return PASSWORD_HASHER.hash(password)


def verify_password(password_hash, password):
    try:
        return PASSWORD_HASHER.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def create_session(db_path, user_id, response):
    session_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    now = utc_now()
    expires = now + timedelta(days=SESSION_DAYS)

    with connect_db(db_path) as db:
        db.execute(
            """
            INSERT INTO sessions
            (token_hash, user_id, csrf_token_hash, created_at, expires_at, last_seen_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                digest(session_token),
                user_id,
                digest(csrf_token),
                now.isoformat(),
                expires.isoformat(),
                now.isoformat(),
            ),
        )

    response.set_cookie(
        key=SESSION_COOKIE,
        value=session_token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        path="/",
        max_age=SESSION_DAYS * 24 * 60 * 60,
    )
    return csrf_token


def clear_session_cookie(response):
    response.delete_cookie(
        key=SESSION_COOKIE,
        path="/",
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
    )


def get_current_user(request, db_path):
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required")

    now = timestamp()
    with connect_db(db_path) as db:
        row = db.execute(
            """
            SELECT u.id, u.email, u.role, u.is_active,
                   s.token_hash, s.expires_at
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ?
            """,
            (digest(token),),
        ).fetchone()

        if not row or not row["is_active"]:
            raise HTTPException(status_code=401, detail="Session is invalid")

        if row["expires_at"] <= now:
            expired_token_hash = row["token_hash"]
            db.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (expired_token_hash,),
            )
            db.commit()
            raise HTTPException(status_code=401, detail="Session expired")

        db.execute(
            "UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?",
            (now, row["token_hash"]),
        )

        return {
            "id": row["id"],
            "email": row["email"],
            "role": row["role"],
        }


def require_csrf(request, db_path):
    supplied = request.headers.get("X-CSRF-Token", "")
    token = request.cookies.get(SESSION_COOKIE)

    if not token or not supplied:
        raise HTTPException(status_code=403, detail="CSRF validation failed")

    with connect_db(db_path) as db:
        row = db.execute(
            "SELECT csrf_token_hash FROM sessions WHERE token_hash = ?",
            (digest(token),),
        ).fetchone()

    if not row or not hmac.compare_digest(
        row["csrf_token_hash"], digest(supplied)
    ):
        raise HTTPException(status_code=403, detail="CSRF validation failed")


def rotate_csrf_token(request, db_path):
    session_token = request.cookies.get(SESSION_COOKIE)
    if not session_token:
        raise HTTPException(status_code=401, detail="Authentication required")

    csrf_token = secrets.token_urlsafe(32)
    with connect_db(db_path) as db:
        cursor = db.execute(
            """
            UPDATE sessions SET csrf_token_hash = ?
            WHERE token_hash = ?
            """,
            (digest(csrf_token), digest(session_token)),
        )
        if cursor.rowcount != 1:
            raise HTTPException(status_code=401, detail="Session is invalid")

    return csrf_token


def revoke_session(request, db_path):
    session_token = request.cookies.get(SESSION_COOKIE)
    if session_token:
        with connect_db(db_path) as db:
            db.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (digest(session_token),),
            )


def check_rate_limit(db_path, bucket_key, max_attempts=8,
                     window_seconds=900, block_seconds=900):
    now = utc_now()
    now_text = now.isoformat()
    rejected = False

    with connect_db(db_path) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            """
            SELECT window_started_at, attempts, blocked_until
            FROM auth_rate_limits WHERE bucket_key = ?
            """,
            (bucket_key,),
        ).fetchone()

        if row and row["blocked_until"] and row["blocked_until"] > now_text:
            rejected = True
        elif not row:
            db.execute(
                """
                INSERT INTO auth_rate_limits
                (bucket_key, window_started_at, attempts, blocked_until)
                VALUES (?, ?, 1, NULL)
                """,
                (bucket_key, now_text),
            )
        else:
            started = datetime.fromisoformat(row["window_started_at"])
            if (now - started).total_seconds() >= window_seconds:
                db.execute(
                    """
                    UPDATE auth_rate_limits
                    SET window_started_at = ?, attempts = 1, blocked_until = NULL
                    WHERE bucket_key = ?
                    """,
                    (now_text, bucket_key),
                )
            else:
                attempts = row["attempts"] + 1
                blocked_until = None
                if attempts > max_attempts:
                    blocked_until = (
                        now + timedelta(seconds=block_seconds)
                    ).isoformat()
                    rejected = True

                db.execute(
                    """
                    UPDATE auth_rate_limits
                    SET attempts = ?, blocked_until = ?
                    WHERE bucket_key = ?
                    """,
                    (attempts, blocked_until, bucket_key),
                )

    if rejected:
        raise HTTPException(
            status_code=429,
            detail="Too many attempts. Please try again later.",
        )


def client_address(request):
    return request.client.host if request.client else "unknown"
