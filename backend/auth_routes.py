import re
import secrets
import sqlite3
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.auth_security import (
    check_rate_limit, clear_session_cookie, client_address,
    connect_db, create_session, digest, get_current_user,
    hash_password, PASSWORD_HASHER, require_csrf, revoke_session,
    rotate_csrf_token, verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["authentication"])
DB_PATH = Path(__file__).resolve().parent.parent / "data" / "agentops.db"

DUMMY_PASSWORD_HASH = PASSWORD_HASHER.hash(secrets.token_urlsafe(32))


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value):
        value = value.strip().lower()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
            raise ValueError("Enter a valid email address")
        return value


def rate_key(request, email, action):
    raw = f"{action}:{client_address(request)}:{email}"
    return f"{action}:{digest(raw)}"


def clear_rate_key(key):
    with connect_db(DB_PATH) as db:
        db.execute(
            "DELETE FROM auth_rate_limits WHERE bucket_key = ?",
            (key,),
        )


@router.post("/register", status_code=201)
def register(data: Credentials, request: Request, response: Response):
    key = rate_key(request, data.email, "register")
    check_rate_limit(DB_PATH, key, max_attempts=5)

    with connect_db(DB_PATH) as db:
        existing = db.execute(
            "SELECT id FROM users WHERE email = ?", (data.email,)
        ).fetchone()

        if existing:
            raise HTTPException(
                status_code=409,
                detail="Unable to create account. Please check your details or sign in if you already have an account.",
            )

        try:
            cursor = db.execute(
                """
                INSERT INTO users
                (email, password_hash, role, is_active, created_at)
                VALUES (?, ?, ?, 1, CURRENT_TIMESTAMP)
                """,
                (data.email, hash_password(data.password), "user"),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(
                status_code=409,
                detail="Unable to create account. Please check your details or sign in if you already have an account.",
            )
        user_id = cursor.lastrowid

    csrf_token = create_session(DB_PATH, user_id, response)
    clear_rate_key(key)

    return {
        "user": {"id": user_id, "email": data.email, "role": "user"},
        "csrf_token": csrf_token,
    }


@router.post("/login")
def login(data: Credentials, request: Request, response: Response):
    key = rate_key(request, data.email, "login")
    check_rate_limit(DB_PATH, key, max_attempts=8)

    with connect_db(DB_PATH) as db:
        user = db.execute(
            """
            SELECT id, email, password_hash, role, is_active
            FROM users WHERE email = ?
            """,
            (data.email,),
        ).fetchone()

    if not user or not user["is_active"]:
        verify_password(DUMMY_PASSWORD_HASH, data.password)
        raise HTTPException(status_code=401, detail="Invalid email or password")

    if not verify_password(user["password_hash"], data.password):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    csrf_token = create_session(DB_PATH, user["id"], response)
    clear_rate_key(key)

    return {
        "user": {
            "id": user["id"],
            "email": user["email"],
            "role": user["role"],
        },
        "csrf_token": csrf_token,
    }


@router.get("/me")
def me(request: Request):
    return {"user": get_current_user(request, DB_PATH)}


@router.get("/csrf")
def csrf(request: Request):
    user = get_current_user(request, DB_PATH)
    token = rotate_csrf_token(request, DB_PATH)
    return {"user": user, "csrf_token": token}


@router.post("/logout")
def logout(request: Request, response: Response):
    require_csrf(request, DB_PATH)
    revoke_session(request, DB_PATH)
    clear_session_cookie(response)
    return {"success": True, "message": "Signed out"}
