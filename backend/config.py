"""
backend/config.py
All configuration comes from environment variables (or a local .env file
that is NEVER committed). No secret has a hard-coded production default.
"""

import os
from datetime import timedelta

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _bool(name, default=False):
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def _int(name, default):
    v = os.environ.get(name)
    return int(v) if v not in (None, "") else default


class Config:
    ENV_NAME = "base"
    SECRET_KEY = os.environ.get("SECRET_KEY")
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL")
    SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True}
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Request size: JSON/API bodies are small; evidence uploads have their own cap
    MAX_CONTENT_LENGTH = _int("MAX_UPLOAD_MB", 25) * 1024 * 1024
    MAX_EVENTS_PER_BATCH = 500

    # Sessions / cookies
    SESSION_COOKIE_NAME = "rdf_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _bool("SESSION_COOKIE_SECURE", True)
    PERMANENT_SESSION_LIFETIME = timedelta(hours=_int("SESSION_HOURS", 8))
    WTF_CSRF_TIME_LIMIT = None  # token bound to the session lifetime

    # Rate limiting (use redis:// in multi-instance production)
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True
    RATELIMIT_DEFAULT = os.environ.get("RATELIMIT_DEFAULT", "300 per minute")

    # Reverse proxy: number of trusted proxies in front of the app (0 = none)
    TRUSTED_PROXY_COUNT = _int("TRUSTED_PROXY_COUNT", 0)

    # Private evidence storage (never under static/)
    EVIDENCE_STORAGE_DIR = os.environ.get("EVIDENCE_STORAGE_DIR", os.path.join(PROJECT_ROOT, "evidence_store"))

    # Invitations / pairing
    INVITATION_TTL = timedelta(hours=_int("INVITATION_TTL_HOURS", 72))
    PAIRING_CODE_TTL = timedelta(minutes=_int("PAIRING_CODE_TTL_MINUTES", 30))
    PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "")
    # Set by serve_lan.py: the certificate is signed by a local CA, so agents need --ca-bundle <this file>
    LOCAL_CA_FILE = os.environ.get("RDF_LOCAL_CA_FILE", "")

    # Time zone used to DISPLAY times in the dashboard (storage and API stay UTC).
    # Default WIB = UTC+7 (Indonesia has no daylight saving). WITA: 8 / "WITA", WIT: 9 / "WIT".
    DISPLAY_TZ_OFFSET_HOURS = _int("DISPLAY_TZ_OFFSET_HOURS", 7)
    DISPLAY_TZ_NAME = os.environ.get("DISPLAY_TZ_NAME", "WIB")

    # Device is considered offline after this long without a heartbeat
    DEVICE_OFFLINE_AFTER = timedelta(minutes=_int("DEVICE_OFFLINE_MINUTES", 5))

    # Optional "Masuk dengan Google" (OpenID Connect). Off unless both values are set.
    # Still invite-only: Google only proves the email; the account/invitation must already exist.
    GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
    GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
    GOOGLE_REDIRECT_URI = os.environ.get("GOOGLE_REDIRECT_URI", "")  # default: <this host>/auth/google/callback

    # Login brute-force protection
    MAX_FAILED_LOGINS = 5
    LOCKOUT_MINUTES = 15
    PASSWORD_MIN_LENGTH = 12


class DevelopmentConfig(Config):
    ENV_NAME = "development"
    SESSION_COOKIE_SECURE = _bool("SESSION_COOKIE_SECURE", False)  # http://localhost
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL") or (
        "sqlite:///" + os.path.join(PROJECT_ROOT, "data", "platform_dev.db"))


class TestingConfig(Config):
    ENV_NAME = "testing"
    TESTING = True
    SECRET_KEY = "test-only-not-secret"
    SQLALCHEMY_DATABASE_URI = os.environ.get("TEST_DATABASE_URL", "sqlite://")
    SESSION_COOKIE_SECURE = False
    RATELIMIT_ENABLED = False
    PASSWORD_MIN_LENGTH = 12


class ProductionConfig(Config):
    ENV_NAME = "production"
    SESSION_COOKIE_SECURE = True
    PREFERRED_URL_SCHEME = "https"


CONFIGS = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}
