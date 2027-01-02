"""Aegis server configuration.

Set through environment variables or a `.env` file in the repository root (copy `.env.example`); the
defaults are for local/SQLite development. docker-compose.yml passes every setting on to the container.
"""
import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent

# Variables that are already set win over the file. AEGIS_ENV_FILE names another file (the tests use it
# to stay independent of the developer's settings). utf-8-sig: Windows editors may add a byte order mark.
load_dotenv(os.getenv("AEGIS_ENV_FILE") or BASE_DIR.parent / ".env", encoding="utf-8-sig")

DATA_DIR = Path(os.getenv("AEGIS_DATA_DIR", str(BASE_DIR / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)

# Phase 0: SQLite. To switch to PostgreSQL in Phase 5, only this URL will change.
DATABASE_URL = os.getenv(
    "AEGIS_DATABASE_URL", f"sqlite:///{(DATA_DIR / 'aegis.db').as_posix()}"
)

API_TITLE = "Aegis SOC Server"
API_VERSION = "0.1.0"


def _split(env: str, default: str) -> list[str]:
    return [x.strip() for x in os.getenv(env, default).split(",") if x.strip()]


_SWITCH = {"1": True, "true": True, "yes": True, "on": True,
           "0": False, "false": False, "no": False, "off": False}


def _flag(env: str, default: bool) -> bool:
    value = os.getenv(env, "").strip().lower()
    if value and value not in _SWITCH:
        raise ValueError(f"{env} must be 1 or 0, not {value!r}")
    return _SWITCH.get(value, default)


def _number(env: str, default: int) -> int:
    value = os.getenv(env, "").strip()
    try:
        return int(value) if value else default
    except ValueError:
        raise ValueError(f"{env} must be a whole number, not {value!r}") from None


# WP3: auto-create tables (dev/test). In production use 0 + Alembic.
AUTO_CREATE = _flag("AEGIS_AUTO_CREATE", True)

# WP4: CORS allowed origins: the dashboard, run with `npm run dev` (5173) or with Docker (8080). The
# browser treats localhost and 127.0.0.1 as two different origins.
CORS_ORIGINS = _split(
    "AEGIS_CORS_ORIGINS",
    "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080,http://127.0.0.1:8080",
)

# WP4: API keys (comma-separated). If empty, auth is DISABLED (demo compatibility) — a warning is logged.
# The order is kept: the audit log names a key by its place (auth.who).
API_KEYS = list(dict.fromkeys(_split("AEGIS_API_KEYS", "")))

# Require an API key on the read endpoints too (alerts/events/integrity/crypto/stream).
# Default OFF so the demo dashboard keeps working without a key; turn ON in production.
REQUIRE_AUTH_READS = _flag("AEGIS_REQUIRE_AUTH_READS", False)

# WP4: requests-per-minute limit (0 = disabled).
RATE_LIMIT_PER_MIN = _number("AEGIS_RATE_LIMIT_PER_MIN", 0)

# Retention window in days for the prune job (0 = keep everything). Used by app/maintenance.py.
RETENTION_DAYS = _number("AEGIS_RETENTION_DAYS", 0)

# Slack-compatible webhook for new high- and critical-severity alerts (empty = notifications disabled).
WEBHOOK_URL = os.getenv("AEGIS_WEBHOOK_URL", "").strip()

# --- Login hardening (Milestone 1) ---
# HS256 signing secret for issued JWTs. If unset, a random per-process secret is used (fine for
# local/demo; set a stable AEGIS_JWT_SECRET in production so tokens survive restarts).
JWT_SECRET = os.getenv("AEGIS_JWT_SECRET", "").strip() or secrets.token_urlsafe(32)
# Account lockout: after this many consecutive failures, lock the account for N seconds. The
# `bruteforce-success` rule looks back 900 seconds; raise its window too if you lock for that long.
AUTH_MAX_FAILS = _number("AEGIS_AUTH_MAX_FAILS", 5)
AUTH_LOCK_SECONDS = _number("AEGIS_AUTH_LOCK_SECONDS", 300)

# --- Server-side request inspection / WAF (Milestone 2) ---
# When ON, inbound request URLs are scanned for SQLi/XSS/traversal/cmd-injection signatures and
# a `waf_detection` event is raised. Default OFF (detection-only; never blocks the request).
WAF_DETECT = _flag("AEGIS_WAF_DETECT", False)

# --- Automated response / IP auto-block (Milestone 6) ---
# When ON, the source IP of an alert whose rule is in AUTO_BLOCK_RULES is added to the blocklist;
# BlocklistMiddleware then rejects it with 403. Manual blocks via /api/blocklist work regardless.
AUTO_BLOCK = _flag("AEGIS_AUTO_BLOCK", False)
AUTO_BLOCK_RULES = set(_split(
    "AEGIS_AUTO_BLOCK_RULES",
    "web-bruteforce,bruteforce-success,canary-triggered,network-flood,waf-signature",
))
