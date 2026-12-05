"""'Masuk dengan Google' (OIDC + PKCE). Google is simulated: exchange_code is replaced,
so no network and no real Google account are used."""
import base64
import hashlib
import json
import time
from urllib.parse import parse_qs, urlparse

import pytest

from backend import google_auth, services
from backend.extensions import db
from backend.models import AuditLog, Invitation, User
from tests.conftest import make_user

CLIENT_ID = "test-client.apps.googleusercontent.com"


@pytest.fixture()
def gapp(app):
    app.config.update(GOOGLE_CLIENT_ID=CLIENT_ID, GOOGLE_CLIENT_SECRET="test-secret")
    return app


def _jwt(claims):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    return f"{enc({'alg': 'RS256'})}.{enc(claims)}.sig"


def _claims(nonce, **over):
    c = {"iss": "https://accounts.google.com", "aud": CLIENT_ID, "sub": "google-sub-1",
         "email": "alice@test.local", "email_verified": True, "name": "Alice G",
         "iat": int(time.time()), "exp": int(time.time()) + 600, "nonce": nonce}
    c.update(over)
    return c


def _flow(client, monkeypatch, start_qs="mode=login", **claim_over):
    """Run start -> (fake Google) -> callback. Returns the callback response."""
    r = client.get(f"/auth/google/start?{start_qs}")
    assert r.status_code == 302
    q = parse_qs(urlparse(r.headers["Location"]).query)
    state, nonce = q["state"][0], q["nonce"][0]
    seen = {}

    def fake_exchange(code, verifier):
        seen["verifier"], seen["code"] = verifier, code
        return {"id_token": _jwt(_claims(nonce, **claim_over))}

    monkeypatch.setattr(google_auth, "exchange_code", fake_exchange)
    resp = client.get(f"/auth/google/callback?state={state}&code=authcode123")
    resp.seen, resp.challenge = seen, q["code_challenge"][0]
    return resp


def _logged_in_email(client):
    r = client.get("/api/v1/auth/me")
    return r.get_json()["user"]["email"] if r.status_code == 200 else None


def test_disabled_without_config(client):
    assert client.get("/auth/google/start").status_code == 404
    assert client.get("/auth/google/callback").status_code == 404
    assert b"Masuk dengan Google" not in client.get("/login").data


def test_login_page_shows_button_when_enabled(gapp, client):
    assert b"Masuk dengan Google" in client.get("/login").data


def test_start_redirects_with_pkce_state_nonce(gapp, client):
    r = client.get("/auth/google/start?mode=login")
    u = urlparse(r.headers["Location"])
    q = parse_qs(u.query)
    assert u.netloc == "accounts.google.com"
    assert q["client_id"] == [CLIENT_ID] and q["code_challenge_method"] == ["S256"]
    assert q["scope"] == ["openid email profile"] and q["redirect_uri"][0].endswith("/auth/google/callback")
    assert len(q["state"][0]) > 20 and len(q["nonce"][0]) > 20


def test_existing_user_links_and_logs_in(gapp, client, monkeypatch):
    make_user("alice@test.local")
    r = _flow(client, monkeypatch)
    assert r.status_code == 302 and _logged_in_email(client) == "alice@test.local"
    # PKCE: verifier sent to the token endpoint matches the challenge sent to Google
    challenge = base64.urlsafe_b64encode(hashlib.sha256(r.seen["verifier"].encode()).digest()).rstrip(b"=").decode()
    assert challenge == r.challenge
    assert db.session.scalar(db.select(User).where(User.email == "alice@test.local")).google_sub == "google-sub-1"
    assert db.session.scalar(db.select(AuditLog).where(AuditLog.action == "auth.google_linked"))


def test_second_login_uses_sub_even_if_email_changed(gapp, client, monkeypatch):
    u = make_user("alice@test.local")
    u.google_sub = "google-sub-1"
    db.session.commit()
    _flow(client, monkeypatch, email="alice.renamed@gmail.com")
    assert _logged_in_email(client) == "alice@test.local"


def test_uninvited_google_account_is_refused(gapp, client, monkeypatch):
    r = _flow(client, monkeypatch, email="stranger@gmail.com", sub="other")
    assert r.status_code == 302 and r.headers["Location"].endswith("/login")
    assert _logged_in_email(client) is None
    assert db.session.scalar(db.select(User).where(User.email == "stranger@gmail.com")) is None
    assert b"belum terdaftar" in client.get("/login").data


def test_inactive_user_refused(gapp, client, monkeypatch):
    make_user("alice@test.local", active=False)
    _flow(client, monkeypatch)
    assert _logged_in_email(client) is None


def test_email_linked_to_other_google_account_refused(gapp, client, monkeypatch):
    u = make_user("alice@test.local")
    u.google_sub = "someone-else"
    db.session.commit()
    _flow(client, monkeypatch, sub="attacker-sub")
    assert _logged_in_email(client) is None


@pytest.mark.parametrize("over", [
    {"email_verified": False},
    {"aud": "another-app.apps.googleusercontent.com"},
    {"iss": "https://evil.example"},
    {"exp": int(time.time()) - 3600},
    {"nonce": "replayed"},
])
def test_bad_id_token_claims_rejected(gapp, client, monkeypatch, over):
    make_user("alice@test.local")
    _flow(client, monkeypatch, **over)
    assert _logged_in_email(client) is None


def test_state_mismatch_rejected(gapp, client, monkeypatch):
    make_user("alice@test.local")
    client.get("/auth/google/start?mode=login")
    monkeypatch.setattr(google_auth, "exchange_code", lambda c, v: pytest.fail("must not call Google"))
    client.get("/auth/google/callback?state=forged&code=x")
    assert _logged_in_email(client) is None


def test_callback_without_flow_rejected(gapp, client):
    r = client.get("/auth/google/callback?state=a&code=b")
    assert r.status_code == 302 and _logged_in_email(client) is None


def test_flow_cannot_be_replayed(gapp, client, monkeypatch):
    make_user("alice@test.local")
    r = client.get("/auth/google/start?mode=login")
    q = parse_qs(urlparse(r.headers["Location"]).query)
    monkeypatch.setattr(google_auth, "exchange_code",
                        lambda c, v: {"id_token": _jwt(_claims(q["nonce"][0]))})
    url = f"/auth/google/callback?state={q['state'][0]}&code=c"
    client.get(url)
    client.post("/logout")
    client.get(url)   # same state again -> flow already consumed
    assert _logged_in_email(client) is None


def test_open_redirect_blocked(gapp, client, monkeypatch):
    make_user("alice@test.local")
    for target in ("https://evil.example/", "//evil.example", "/\\evil.example"):
        r = _flow(client, monkeypatch, start_qs=f"mode=login&next={target}")
        assert urlparse(r.headers["Location"]).netloc in ("", "localhost"), target
        client.post("/logout")


def _invite(email="new@gmail.com", role="user"):
    admin = make_user("admin@test.local", "admin")
    inv, token = services.create_invitation(email, role, admin)
    db.session.commit()
    return inv, token


def test_invite_accepted_with_matching_google_account(gapp, client, monkeypatch):
    inv, token = _invite(role="admin")
    r = _flow(client, monkeypatch, start_qs=f"mode=invite&token={token}", email="new@gmail.com", sub="g-new")
    assert r.status_code == 302 and _logged_in_email(client) == "new@gmail.com"
    u = db.session.scalar(db.select(User).where(User.email == "new@gmail.com"))
    assert u.role == "admin" and u.google_sub == "g-new" and u.full_name == "Alice G"
    assert db.session.get(Invitation, inv.id).accepted_at is not None
    # Google-only account: no known password works
    client.post("/logout")
    assert client.post("/api/v1/auth/login", json={"email": "new@gmail.com", "password": ""}).status_code == 401


def test_invite_with_different_google_email_refused(gapp, client, monkeypatch):
    inv, token = _invite()
    r = _flow(client, monkeypatch, start_qs=f"mode=invite&token={token}", email="someone.else@gmail.com")
    assert f"/invite/{token}" in r.headers["Location"]
    assert _logged_in_email(client) is None
    assert db.session.get(Invitation, inv.id).accepted_at is None
    assert b"tidak sama dengan email yang diundang" in client.get(f"/invite/{token}").data


def test_used_invite_cannot_be_reused_with_google(gapp, client, monkeypatch):
    _, token = _invite()
    _flow(client, monkeypatch, start_qs=f"mode=invite&token={token}", email="new@gmail.com", sub="g1")
    client.post("/logout")
    _flow(client, monkeypatch, start_qs=f"mode=invite&token={token}", email="new@gmail.com", sub="g2")
    assert db.session.scalar(db.select(User).where(User.google_sub == "g2")) is None


def test_invite_page_shows_google_button(gapp, client):
    _, token = _invite()
    assert b"Aktifkan dengan Google" in client.get(f"/invite/{token}").data
