"""
backend/security.py
Authentication primitives:
  - password hashing (scrypt via Werkzeug) + password policy
  - random tokens; only SHA-256 hashes of tokens are stored in the database
  - session login with a per-user `session_version` so an admin can revoke
    every session of a user instantly (deactivation / "log out everywhere")
  - decorators for pages (redirect to login) and the JSON API (401/403)
  - agent (device) authentication via `Authorization: Bearer <agent_id>.<secret>`
"""

import hashlib
import hmac
import secrets
import uuid
from functools import wraps

from flask import current_app, g, jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from backend.extensions import db
from backend.models import Agent, User, as_utc, utcnow

# A pre-computed hash so login takes the same time whether or not the email exists.
_DUMMY_HASH = generate_password_hash("timing-equaliser-not-a-password")


# ---------------------------------------------------------------- tokens
def new_token(nbytes=32):
    return secrets.token_urlsafe(nbytes)


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_pairing_code():
    """Human-typable one-time code, e.g. 'K7QF-2MZD-9XHC' (~60 bits)."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    raw = "".join(secrets.choice(alphabet) for _ in range(12))
    return f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"


def normalise_pairing_code(code):
    return (code or "").strip().upper().replace(" ", "")


# -------------------------------------------------------------- passwords
def hash_password(password):
    return generate_password_hash(password, method="scrypt")


def verify_password(user, password):
    if user is None:
        check_password_hash(_DUMMY_HASH, password or "")
        return False
    return check_password_hash(user.password_hash, password or "")


def password_problems(password, email=None):
    problems = []
    min_len = current_app.config.get("PASSWORD_MIN_LENGTH", 12)
    if not isinstance(password, str) or len(password) < min_len:
        problems.append(f"Password minimal {min_len} karakter.")
        return problems
    if len(password) > 256:
        problems.append("Password maksimal 256 karakter.")
    classes = sum(bool(any(f(c) for c in password)) for f in (str.islower, str.isupper, str.isdigit))
    if classes < 2:
        problems.append("Gunakan kombinasi huruf besar/kecil dan angka.")
    local = email.split("@")[0].lower() if email else ""
    if len(local) >= 4 and local in password.lower():
        problems.append("Password tidak boleh mengandung nama email.")
    return problems


# ---------------------------------------------------------------- sessions
def login_user(user):
    session.clear()
    session.permanent = True
    session["uid"] = str(user.id)
    session["sv"] = user.session_version
    user.last_login_at = utcnow()
    user.failed_logins = 0
    user.locked_until = None


def logout_user():
    session.clear()


def revoke_sessions(user):
    """Invalidate every existing session of this user."""
    user.session_version = (user.session_version or 1) + 1


def load_current_user():
    g.user = None
    uid = session.get("uid")
    if not uid:
        return
    try:
        user = db.session.get(User, uuid.UUID(uid))
    except ValueError:
        user = None
    if user is None or not user.is_active or session.get("sv") != user.session_version:
        session.clear()
        return
    g.user = user


def is_locked(user):
    return bool(user and user.locked_until and as_utc(user.locked_until) > utcnow())


def register_failed_login(user):
    from datetime import timedelta
    if user is None:
        return
    user.failed_logins = (user.failed_logins or 0) + 1
    if user.failed_logins >= current_app.config["MAX_FAILED_LOGINS"]:
        user.locked_until = utcnow() + timedelta(minutes=current_app.config["LOCKOUT_MINUTES"])
        user.failed_logins = 0


# -------------------------------------------------------------- decorators
def login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if g.get("user") is None:
            return redirect(url_for("web.login", next=request.path))
        return view(*a, **kw)
    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if g.get("user") is None:
            return redirect(url_for("web.login", next=request.path))
        if not g.user.is_admin:
            return current_app.response_class("Forbidden", status=403)
        return view(*a, **kw)
    return wrapper


def api_error(status, code, message, **extra):
    body = {"error": {"code": code, "message": message, **extra}}
    return jsonify(body), status


def api_login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if g.get("user") is None:
            return api_error(401, "unauthenticated", "Login required")
        return view(*a, **kw)
    return wrapper


def api_admin_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if g.get("user") is None:
            return api_error(401, "unauthenticated", "Login required")
        if not g.user.is_admin:
            return api_error(403, "forbidden", "Admin role required")
        return view(*a, **kw)
    return wrapper


# ----------------------------------------------------------- device auth
def make_agent_credential(agent_id):
    secret = new_token(32)
    return f"{agent_id}.{secret}", hash_token(secret)


def authenticate_agent():
    """Return the Agent for a valid, non-revoked credential, else None.
    The device ID alone is never accepted as authentication."""
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    cred = header[7:].strip()
    agent_part, _, secret = cred.partition(".")
    if not secret:
        return None
    try:
        agent_id = uuid.UUID(agent_part)
    except ValueError:
        return None
    agent = db.session.get(Agent, agent_id)
    expected = agent.credential_hash if agent else hash_token("x")
    ok = hmac.compare_digest(expected, hash_token(secret))
    if not agent or not ok or agent.revoked_at is not None:
        return None
    if agent.device.monitoring_status == "disabled" or agent.device.credential_status != "active":
        return None
    return agent


def agent_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        agent = authenticate_agent()
        if agent is None:
            return api_error(401, "invalid_credential", "Missing, invalid or revoked device credential")
        g.agent = agent
        g.device = agent.device
        return view(*a, **kw)
    return wrapper


def client_ip():
    return request.remote_addr
