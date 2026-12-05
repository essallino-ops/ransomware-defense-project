"""
"Masuk dengan Google" - OpenID Connect authorization-code flow with PKCE.

Still invite-only. Google only proves that the person controls a (verified)
email address; it never creates access on its own:
  * login:  the Google email/sub must belong to an EXISTING, active user;
            the first Google login links the Google "sub" to that user.
  * invite: from an invitation link, the Google email must equal the invited email.

Security checks: random `state` (CSRF) and `nonce` (replay), PKCE S256, 10-minute
flow lifetime, id_token iss/aud/exp/iat/nonce/email_verified. The id_token is
taken straight from Google's token endpoint over TLS (server-to-server), which
OpenID Connect Core 3.1.3.7 allows instead of a signature check.
Feature is disabled (404) unless GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are set.
"""

import base64
import hashlib
import hmac
import json
import secrets
import time
from urllib.parse import urlencode

import requests
from flask import Blueprint, abort, current_app, flash, redirect, request, session, url_for

from backend import services
from backend.audit import audit
from backend.extensions import db, limiter
from backend.models import User
from backend.security import login_user
from backend.services import ServiceError

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
ISSUERS = ("https://accounts.google.com", "accounts.google.com")
FLOW_SECONDS = 600

bp = Blueprint("google", __name__, url_prefix="/auth/google")


def google_enabled(app=None):
    cfg = (app or current_app).config
    return bool(cfg.get("GOOGLE_CLIENT_ID") and cfg.get("GOOGLE_CLIENT_SECRET"))


def _redirect_uri():
    return current_app.config.get("GOOGLE_REDIRECT_URI") or url_for("google.callback", _external=True)


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@bp.get("/start")
@limiter.limit("20 per minute")
def start():
    if not google_enabled():
        abort(404)
    mode = request.args.get("mode", "login")
    if mode not in ("login", "invite"):
        abort(400)
    invite_token = request.args.get("token", "")[:128] if mode == "invite" else None
    if mode == "invite" and not invite_token:
        abort(400)
    verifier = secrets.token_urlsafe(48)
    flow = {"state": secrets.token_urlsafe(24), "nonce": secrets.token_urlsafe(24), "verifier": verifier,
            "mode": mode, "invite": invite_token, "next": request.args.get("next", "")[:200], "ts": int(time.time())}
    session["google_flow"] = flow
    params = {
        "client_id": current_app.config["GOOGLE_CLIENT_ID"],
        "redirect_uri": _redirect_uri(),
        "response_type": "code",
        "scope": "openid email profile",
        "state": flow["state"],
        "nonce": flow["nonce"],
        "code_challenge": _b64url(hashlib.sha256(verifier.encode()).digest()),
        "code_challenge_method": "S256",
        "prompt": "select_account",
    }
    return redirect(f"{AUTH_URL}?{urlencode(params)}")


def exchange_code(code, verifier):
    """Server-to-server call to Google's token endpoint. Returns the parsed JSON (tests replace this)."""
    r = requests.post(TOKEN_URL, data={
        "code": code, "client_id": current_app.config["GOOGLE_CLIENT_ID"],
        "client_secret": current_app.config["GOOGLE_CLIENT_SECRET"], "redirect_uri": _redirect_uri(),
        "grant_type": "authorization_code", "code_verifier": verifier}, timeout=15)
    if r.status_code != 200:
        raise ValueError(f"token endpoint returned {r.status_code}")
    return r.json()


def parse_id_token(id_token, nonce):
    """Validate the claims of an id_token received directly from Google's token endpoint."""
    try:
        payload = id_token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError):
        raise ValueError("malformed id_token")
    now = time.time()
    if claims.get("iss") not in ISSUERS:
        raise ValueError("wrong issuer")
    aud = claims.get("aud")
    if aud != current_app.config["GOOGLE_CLIENT_ID"] and not (isinstance(aud, list) and current_app.config["GOOGLE_CLIENT_ID"] in aud):
        raise ValueError("wrong audience")
    if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] < now - 60:
        raise ValueError("id_token expired")
    if isinstance(claims.get("iat"), (int, float)) and claims["iat"] > now + 300:
        raise ValueError("id_token issued in the future")
    if not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
        raise ValueError("nonce mismatch")
    if claims.get("email_verified") not in (True, "true"):
        raise ValueError("Google email is not verified")
    if not claims.get("sub") or not claims.get("email"):
        raise ValueError("missing sub/email")
    return claims


def _fail(message, mode, invite_token, log_detail=None, user=None):
    audit("auth.google_failed", "user", user.id if user else None, {"reason": log_detail or message}, actor=user)
    db.session.commit()
    flash(message, "error")
    if mode == "invite" and invite_token:
        return redirect(url_for("web.accept_invite", token=invite_token))
    return redirect(url_for("web.login"))


@bp.get("/callback")
@limiter.limit("20 per minute")
def callback():
    if not google_enabled():
        abort(404)
    flow = session.pop("google_flow", None)
    if not flow or time.time() - flow.get("ts", 0) > FLOW_SECONDS:
        return _fail("Sesi login Google kedaluwarsa. Coba lagi.", "login", None, "no_or_expired_flow")
    mode, invite_token = flow["mode"], flow.get("invite")
    if not hmac.compare_digest(request.args.get("state", ""), flow["state"]):
        return _fail("Permintaan login Google tidak valid (state).", mode, invite_token, "state_mismatch")
    if request.args.get("error"):
        return _fail("Login Google dibatalkan.", mode, invite_token, f"google_error:{request.args['error'][:50]}")
    code = request.args.get("code")
    if not code:
        return _fail("Login Google gagal (tidak ada kode).", mode, invite_token, "no_code")
    try:
        tokens = exchange_code(code, flow["verifier"])
        claims = parse_id_token(tokens.get("id_token", ""), flow["nonce"])
    except (ValueError, requests.RequestException) as e:
        current_app.logger.warning("Google login rejected: %s", e)
        return _fail("Login Google gagal diverifikasi.", mode, invite_token, str(e)[:100])

    email, sub = claims["email"].strip().lower(), str(claims["sub"])

    if mode == "invite":
        try:
            user = services.accept_invitation_google(invite_token, email, sub, claims.get("name"))
            db.session.commit()
        except ServiceError as e:
            db.session.rollback()
            return _fail(e.message, mode, invite_token, e.code)
        login_user(user)
        audit("auth.login", "user", user.id, {"method": "google"}, actor=user)
        db.session.commit()
        flash("Akun berhasil diaktifkan dengan Google. Selamat datang!", "ok")
        return redirect(url_for("web.dashboard"))

    user = db.session.scalar(db.select(User).where(User.google_sub == sub))
    if user is None:
        user = db.session.scalar(db.select(User).where(User.email == email))
        if user is None:
            return _fail(f"Akun Google {email} belum terdaftar. Minta undangan dari Admin.", mode, None,
                         "not_invited")
        if user.google_sub and user.google_sub != sub:
            return _fail("Email ini sudah terhubung ke akun Google lain.", mode, None, "sub_mismatch", user)
    if not user.is_active:
        return _fail("Akun dinonaktifkan. Hubungi Admin.", mode, None, "inactive", user)
    if user.google_sub is None:
        user.google_sub = sub
        audit("auth.google_linked", "user", user.id, {"email": email}, actor=user)
    login_user(user)
    audit("auth.login", "user", user.id, {"method": "google"}, actor=user)
    db.session.commit()
    from backend.web import _safe_next
    return redirect(_safe_next(flow.get("next")))
