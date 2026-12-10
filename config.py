"""Application configuration for CryptX."""

from __future__ import annotations

import os
from typing import Any


BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def load_dotenv_file(dotenv_path: str | None = None) -> None:
    """Load simple KEY=VALUE entries from a local .env file without overwriting os.environ."""
    if os.environ.get("CRYPTX_IGNORE_DOTENV") == "1":
        return

    path = dotenv_path or os.path.join(BASE_DIR, ".env")
    if not os.path.isfile(path):
        return

    try:
        with open(path, "r", encoding="utf-8") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                if not key:
                    continue
                value = value.strip()
                if (
                    len(value) >= 2
                    and value[0] == value[-1]
                    and value[0] in {'"', "'"}
                ):
                    value = value[1:-1]
                os.environ.setdefault(key, value)
    except OSError:
        return


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        parsed = int(raw)
        return parsed if parsed >= minimum else default
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    return default


load_dotenv_file()


def env_sharing_settings() -> dict[str, Any]:
    """Read current Stage 7 sharing, session, database, and email settings from os.environ."""
    cryptx_env = os.environ.get("CRYPTX_ENV", "development").strip().lower() or "development"
    public_base_url = os.environ.get("CRYPTX_PUBLIC_BASE_URL", "http://127.0.0.1:5000").strip().rstrip("/")
    if not public_base_url:
        public_base_url = "http://127.0.0.1:5000"

    force_https_cookies = _env_bool("CRYPTX_FORCE_HTTPS_COOKIES", False)
    session_cookie_secure = (
        force_https_cookies
        or cryptx_env == "production"
        or public_base_url.lower().startswith("https://")
    )

    return {
        "CRYPTX_ENV": cryptx_env,
        "HOST": os.environ.get("CRYPTX_HOST", "127.0.0.1").strip() or "127.0.0.1",
        "PORT": _env_int("CRYPTX_PORT", 5000, minimum=1),
        "DEBUG": _env_bool("CRYPTX_DEBUG", False),
        "SECRET_KEY": os.environ.get("CRYPTX_SECRET_KEY", "").strip(),
        "PUBLIC_BASE_URL": public_base_url,
        "DATABASE_PATH": os.environ.get("CRYPTX_DATABASE_PATH", "").strip(),
        "STORAGE_PATH": os.environ.get("CRYPTX_STORAGE_PATH", "").strip(),
        "SESSION_COOKIE_NAME": "cryptx_session",
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "SESSION_COOKIE_SECURE": session_cookie_secure,
        "SESSION_IDLE_TIMEOUT_SECONDS": _env_int("CRYPTX_SESSION_IDLE_TIMEOUT_SECONDS", 1800, minimum=1),
        "SESSION_ABSOLUTE_LIFETIME_SECONDS": _env_int("CRYPTX_SESSION_ABSOLUTE_LIFETIME_SECONDS", 86400, minimum=1),
        "SESSION_ROTATE_INTERVAL_SECONDS": _env_int("CRYPTX_SESSION_ROTATE_INTERVAL_SECONDS", 900, minimum=1),
        "CHALLENGE_TTL_SECONDS": _env_int("CRYPTX_CHALLENGE_TTL_SECONDS", 900, minimum=1),
        "CHALLENGE_MAX_ATTEMPTS": _env_int("CRYPTX_CHALLENGE_MAX_ATTEMPTS", 5, minimum=1),
        "AUTH_RATE_LIMIT_MAX": _env_int("CRYPTX_AUTH_RATE_LIMIT_MAX", 5, minimum=1),
        "AUTH_RATE_LIMIT_WINDOW_SECONDS": _env_int("CRYPTX_AUTH_RATE_LIMIT_WINDOW_SECONDS", 900, minimum=1),
        "AUTH_IP_RATE_LIMIT_MAX": _env_int("CRYPTX_AUTH_IP_RATE_LIMIT_MAX", 20, minimum=1),
        "MAX_SHARE_EXPIRY_DAYS": _env_int("CRYPTX_MAX_SHARE_EXPIRY_DAYS", 90, minimum=1),
        "RECIPIENT_GRANT_TTL_SECONDS": _env_int("CRYPTX_RECIPIENT_GRANT_TTL_SECONDS", 3600, minimum=1),
        "SHARE_UNLOCK_TTL_SECONDS": _env_int("CRYPTX_SHARE_UNLOCK_TTL_SECONDS", 900, minimum=1),
        "SHARE_RATE_LIMIT_MAX": _env_int("CRYPTX_SHARE_RATE_LIMIT_MAX", 20, minimum=1),
        "MAX_RECIPIENTS_PER_SHARE": _env_int("CRYPTX_MAX_RECIPIENTS_PER_SHARE", 20, minimum=1),
        "MAIL_TRANSPORT": os.environ.get("CRYPTX_MAIL_TRANSPORT", "").strip().lower(),
        "SMTP_HOST": os.environ.get("SMTP_HOST", "").strip(),
        "SMTP_PORT": _env_int("SMTP_PORT", 587, minimum=1),
        "SMTP_USERNAME": os.environ.get("SMTP_USERNAME", "").strip(),
        "SMTP_PASSWORD": os.environ.get("SMTP_PASSWORD", ""),
        "SMTP_USE_TLS": _env_bool("SMTP_USE_TLS", True),
        "SMTP_USE_SSL": _env_bool("SMTP_USE_SSL", False),
        "SMTP_FROM_EMAIL": os.environ.get("SMTP_FROM_EMAIL", "").strip(),
        "SMTP_TIMEOUT_SECONDS": _env_int("SMTP_TIMEOUT_SECONDS", 10, minimum=1),
        "DEV_LOCAL_MAILBOX": _env_bool("CRYPTX_DEV_LOCAL_MAILBOX", False),
        "DEV_MAILBOX_DIR": os.environ.get("CRYPTX_DEV_MAILBOX_DIR", "").strip(),
    }


class Config:
    """Default configuration for the local CryptX Flask application."""

    APP_NAME = "CryptX"
    HOST = os.environ.get("CRYPTX_HOST", "127.0.0.1")
    PORT = int(os.environ.get("CRYPTX_PORT", "5000"))
    DEBUG = os.environ.get("CRYPTX_DEBUG", "0") == "1"

    # File and request size limits (PRD Section 4 FR-02, Section 7.1, Section 8.10)
    MAX_PLAINTEXT_BYTES = 20 * 1024 * 1024  # 20 MiB
    MAX_HEADER_BYTES = 16 * 1024  # 16 KiB
    MAX_PACKAGE_OVERHEAD_BYTES = 8 + 4 + MAX_HEADER_BYTES + 16
    MAX_MULTIPART_OVERHEAD_BYTES = 64 * 1024
    MAX_CONTENT_LENGTH = (
        MAX_PLAINTEXT_BYTES
        + MAX_PACKAGE_OVERHEAD_BYTES
        + MAX_MULTIPART_OVERHEAD_BYTES
    )

    # Password validation boundaries (PRD Section 4 FR-03)
    MIN_ENCRYPT_PASSWORD_CHARS = 12
    MAX_PASSWORD_BYTES = 1024

    # Stage 7B defaults
    CRYPTX_ENV = "development"
    PUBLIC_BASE_URL = "http://127.0.0.1:5000"
    DATABASE_PATH = ""
    STORAGE_PATH = ""
    SECRET_KEY = ""
    SESSION_COOKIE_NAME = "cryptx_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False
    SESSION_IDLE_TIMEOUT_SECONDS = 1800
    SESSION_ABSOLUTE_LIFETIME_SECONDS = 86400
    SESSION_ROTATE_INTERVAL_SECONDS = 900
    CHALLENGE_TTL_SECONDS = 900
    CHALLENGE_MAX_ATTEMPTS = 5
    AUTH_RATE_LIMIT_MAX = 5
    AUTH_RATE_LIMIT_WINDOW_SECONDS = 900
    AUTH_IP_RATE_LIMIT_MAX = 20
    MAX_SHARE_EXPIRY_DAYS = 90
    RECIPIENT_GRANT_TTL_SECONDS = 3600
    SHARE_UNLOCK_TTL_SECONDS = 900
    SHARE_RATE_LIMIT_MAX = 20
    MAX_RECIPIENTS_PER_SHARE = 20
    MAIL_TRANSPORT = ""
    SMTP_HOST = ""
    SMTP_PORT = 587
    SMTP_USERNAME = ""
    SMTP_PASSWORD = ""
    SMTP_USE_TLS = True
    SMTP_USE_SSL = False
    SMTP_FROM_EMAIL = ""
    SMTP_TIMEOUT_SECONDS = 10
    DEV_LOCAL_MAILBOX = False
    DEV_MAILBOX_DIR = ""
