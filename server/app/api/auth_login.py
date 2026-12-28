"""Hardened authentication endpoints (Milestone 1 — Cryptography).

POST /api/auth/register  — create a user (Argon2id hash, optional TOTP). State-changing, so it
                           requires an API key when auth is enabled.
POST /api/auth/login     — verify Argon2 password (+ optional TOTP), enforce account lockout,
                           and on success issue a JWT. Every attempt is fed into the SOC pipeline
                           as an `auth_attempt` event, so brute-force against the *real* login is
                           detected by the same rules as the lab login.
"""
import datetime as dt
import hashlib
import threading
from collections import OrderedDict
from typing import Optional

from aegis_crypto import jwt_tokens, passwords
from aegis_crypto import totp as totp_mod
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import case, func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import config, ingest_service, models
from ..auth import require_api_key
from ..database import get_db
from ..utils import now_utc

router = APIRouter(prefix="/api/auth", tags=["auth"])


# Plain ASCII only. Unicode has many characters that look the same: "admin" written with a Cyrillic
# letter or a zero-width space would be a second account nobody can tell from the real "admin".
USERNAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$"

# Checked when the user does not exist, so both answers take the same time (no user enumeration).
_DUMMY_HASH = passwords.hash_password("no such user")

# Lockout for names without an account. Without it only real accounts would ever answer 423.
# In-process and bounded: it hides information, it does not protect an account.
_UNKNOWN_MAX = 10_000
_unknown: "OrderedDict[str, tuple[int, Optional[dt.datetime]]]" = OrderedDict()
_unknown_lock = threading.Lock()


class RegisterIn(BaseModel):
    username: str = Field(pattern=USERNAME_PATTERN)
    password: str = Field(min_length=1, max_length=1024)
    enable_totp: bool = False


class LoginIn(BaseModel):
    # Not restricted to USERNAME_PATTERN: odd names are attack signals and must reach the SOC.
    username: str = Field(max_length=256)
    password: str = Field(max_length=1024)
    totp: Optional[str] = Field(None, max_length=16)


def _visible(text: str) -> str:
    """Escape invisible characters, so the analyst can tell a disguised name from the real one."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def _reserve_unknown(username: str, now: dt.datetime) -> bool:
    """`_reserve_attempt` for a name without an account."""
    with _unknown_lock:
        fails, locked_until = _unknown.pop(username, (0, None))
        allowed = locked_until is None or locked_until <= now
        if allowed:
            fails += 1
            locked_until = (
                now + dt.timedelta(seconds=config.AUTH_LOCK_SECONDS)
                if fails >= config.AUTH_MAX_FAILS else None
            )
        _unknown[username] = (fails, locked_until)
        while len(_unknown) > _UNKNOWN_MAX:
            _unknown.popitem(last=False)
        return allowed


def _reserve_attempt(db: Session, username: str, now: dt.datetime) -> bool:
    """Count this attempt BEFORE checking the password; False if the account is locked.

    One conditional UPDATE: counting after the check let parallel requests all read "not locked"
    and get more guesses than AUTH_MAX_FAILS. A successful login resets the counter.
    """
    fails = func.coalesce(models.User.failed_attempts, 0) + 1
    updated = (
        db.query(models.User)
        .filter(
            models.User.username == username,
            or_(models.User.locked_until.is_(None), models.User.locked_until <= now),
        )
        .update(
            {
                models.User.failed_attempts: fails,
                models.User.locked_until: case(
                    (
                        fails >= config.AUTH_MAX_FAILS,
                        now + dt.timedelta(seconds=config.AUTH_LOCK_SECONDS),
                    ),
                    else_=None,
                ),
            },
            synchronize_session=False,
        )
    )
    db.commit()
    return updated == 1


def _consume_totp(db: Session, user: models.User, code: str) -> bool:
    """Accept each TOTP code once: a code seen over the shoulder or in a log is worthless."""
    counter = totp_mod.matched_counter(user.totp_secret, code)
    if counter is None:
        return False
    used = hashlib.sha256(f"totp|{user.username}|{counter}".encode()).hexdigest()
    db.add(models.SeenNonce(agent_id="auth-server", nonce=used, created_at=now_utc()))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return False
    return True


def _emit_attempt(db: Session, username: str, success: bool, source_ip: str, locked: bool = False) -> None:
    """Record a login attempt as an event so the rule engine can detect brute-force."""
    ingest_service.persist_events(
        db,
        [{
            "agent_id": "auth-server",
            "event_type": "auth_attempt",
            "timestamp": None,
            "data": {
                "target": "/api/auth/login",
                "username": _visible(username),
                "success": success,
                "source_ip": source_ip,
                "locked": locked,
            },
        }],
    )


@router.post("/register", dependencies=[Depends(require_api_key)])
def register(body: RegisterIn, db: Session = Depends(get_db)):
    same = func.lower(models.User.username) == body.username.lower()
    if db.query(models.User).filter(same).first() is not None:
        raise HTTPException(status_code=409, detail="User already exists")
    secret = totp_mod.generate_secret() if body.enable_totp else None
    db.add(models.User(
        username=body.username,
        password_hash=passwords.hash_password(body.password),
        totp_secret=secret,
    ))
    db.commit()
    # The secret is returned once so it can be provisioned into an authenticator app.
    return {"username": body.username, "totp_secret": secret}


@router.post("/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    source_ip = request.client.host if request.client else "unknown"
    # NUL cannot be stored by PostgreSQL, so no account has it (looking it up would be a 500).
    user = db.get(models.User, body.username) if "\x00" not in body.username else None
    now = now_utc()

    # Locked account: reject without revealing whether the password was right.
    allowed = (
        _reserve_attempt(db, body.username, now) if user is not None
        else _reserve_unknown(body.username, now)
    )
    if not allowed:
        _emit_attempt(db, body.username, False, source_ip, locked=True)
        raise HTTPException(status_code=status.HTTP_423_LOCKED, detail="Account temporarily locked")

    hashed = user.password_hash if user is not None else _DUMMY_HASH
    ok = passwords.verify_password(hashed, body.password) and user is not None
    # Second factor: if the user enrolled TOTP, a valid code is also required.
    if ok and user.totp_secret:
        ok = _consume_totp(db, user, body.totp or "")

    if not ok:
        _emit_attempt(db, body.username, False, source_ip)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    # Success: reset lockout state and issue a token.
    user.failed_attempts = 0
    user.locked_until = None
    token = jwt_tokens.issue_hs256(user.username, config.JWT_SECRET)
    _emit_attempt(db, body.username, True, source_ip)
    return {"access_token": token, "token_type": "bearer"}
