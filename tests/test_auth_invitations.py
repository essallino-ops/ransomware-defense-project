"""Login/logout, sessions, invitations (expiry, revocation, single use), CSRF."""

from datetime import timedelta

from backend.extensions import db
from backend.models import Invitation, User, utcnow
from tests.conftest import PASSWORD, login, make_user

NEW_PW = "Fresh-Secure-Pass-77"


def test_login_logout_api(client, alice):
    assert client.get("/api/v1/auth/me").status_code == 401
    r = login(client, "alice@test.local")
    assert r.status_code == 200 and r.get_json()["user"]["email"] == "alice@test.local"
    assert "password_hash" not in str(r.get_json())
    assert client.get("/api/v1/auth/me").status_code == 200
    assert client.post("/api/v1/auth/logout").status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401


def test_login_wrong_password_and_unknown_user(client, alice):
    assert login(client, "alice@test.local", "wrong-password-1").status_code == 401
    assert login(client, "nobody@test.local").status_code == 401


def test_web_login_and_logout(client, alice):
    assert client.get("/").status_code == 302  # dashboard requires login
    r = client.post("/login", data={"email": "alice@test.local", "password": PASSWORD})
    assert r.status_code == 302
    assert client.get("/").status_code == 200
    client.post("/logout")
    assert client.get("/").status_code == 302


def test_login_redirect_is_not_open_redirect(client, alice):
    r = client.post("/login?next=https://evil.example/", data={"email": "alice@test.local", "password": PASSWORD})
    assert r.headers["Location"] == "/"


def test_account_lockout_after_failed_logins(client, alice):
    for _ in range(5):
        login(client, "alice@test.local", "bad-password-0")
    r = login(client, "alice@test.local")  # correct password, but locked
    assert r.status_code == 429


def test_deactivated_user_cannot_login_and_session_is_revoked(app, client, admin, alice):
    c_alice = app.test_client()
    assert login(c_alice, "alice@test.local").status_code == 200
    login(client, "admin@test.local")
    assert client.patch(f"/api/v1/users/{alice.id}", json={"is_active": False}).status_code == 200
    assert c_alice.get("/api/v1/auth/me").status_code == 401          # existing session killed
    assert login(app.test_client(), "alice@test.local").status_code == 401  # cannot log in again


def test_admin_can_revoke_sessions(app, client, admin, alice):
    c_alice = app.test_client()
    login(c_alice, "alice@test.local")
    login(client, "admin@test.local")
    assert client.post(f"/api/v1/users/{alice.id}/revoke-sessions").status_code == 200
    assert c_alice.get("/api/v1/auth/me").status_code == 401


def test_no_public_registration_routes(client):
    for path in ("/register", "/signup", "/api/v1/auth/register", "/api/v1/users"):
        assert client.post(path, json={"email": "x@y.z", "password": NEW_PW}).status_code in (401, 404, 405)


def _invite(client, email="new@test.local", role="user"):
    r = client.post("/api/v1/invitations", json={"email": email, "role": role})
    assert r.status_code == 201, r.get_json()
    return r.get_json()


def test_invitation_full_flow(app, client, admin):
    login(client, "admin@test.local")
    inv = _invite(client)
    token = inv["accept_url"].rsplit("/", 1)[1]
    # only the hash is stored
    row = db.session.get(Invitation, __import__("uuid").UUID(inv["id"]))
    assert token not in row.token_hash and len(row.token_hash) == 64
    # web page works and accepting creates the user with the role chosen by the admin
    anon = app.test_client()
    assert anon.get(f"/invite/{token}").status_code == 200
    r = anon.post("/api/v1/invitations/accept", json={"token": token, "full_name": "New", "password": NEW_PW})
    assert r.status_code == 201 and r.get_json()["user"]["role"] == "user"
    assert login(app.test_client(), "new@test.local", NEW_PW).status_code == 200
    # single use
    r = anon.post("/api/v1/invitations/accept", json={"token": token, "full_name": "Again", "password": NEW_PW})
    assert r.status_code == 400 and r.get_json()["error"]["code"] == "invitation_accepted"


def test_invitation_role_admin_set_by_admin_only(app, client, admin, alice):
    login(client, "alice@test.local")
    assert client.post("/api/v1/invitations", json={"email": "x@test.local", "role": "admin"}).status_code == 403
    login(client, "admin@test.local")
    inv = _invite(client, "boss@test.local", "admin")
    token = inv["accept_url"].rsplit("/", 1)[1]
    r = app.test_client().post("/api/v1/invitations/accept",
                               json={"token": token, "full_name": "Boss", "password": NEW_PW, "role": "user"})
    assert r.get_json()["user"]["role"] == "admin"  # role comes from the invitation, not the request


def test_invitation_expired(app, client, admin):
    login(client, "admin@test.local")
    inv = _invite(client)
    token = inv["accept_url"].rsplit("/", 1)[1]
    row = db.session.get(Invitation, __import__("uuid").UUID(inv["id"]))
    row.expires_at = utcnow() - timedelta(minutes=1)
    db.session.commit()
    r = app.test_client().post("/api/v1/invitations/accept", json={"token": token, "full_name": "N", "password": NEW_PW})
    assert r.status_code == 400 and r.get_json()["error"]["code"] == "invitation_expired"
    assert db.session.scalar(db.select(User).where(User.email == "new@test.local")) is None


def test_invitation_revoked(app, client, admin):
    login(client, "admin@test.local")
    inv = _invite(client)
    token = inv["accept_url"].rsplit("/", 1)[1]
    assert client.post(f"/api/v1/invitations/{inv['id']}/revoke").status_code == 200
    r = app.test_client().post("/api/v1/invitations/accept", json={"token": token, "full_name": "N", "password": NEW_PW})
    assert r.get_json()["error"]["code"] == "invitation_revoked"
    assert app.test_client().get(f"/invite/{token}").status_code == 200  # page explains, no form


def test_invitation_invalid_token_and_weak_password(app, client, admin):
    anon = app.test_client()
    r = anon.post("/api/v1/invitations/accept", json={"token": "made-up", "full_name": "N", "password": NEW_PW})
    assert r.get_json()["error"]["code"] == "invitation_invalid"
    login(client, "admin@test.local")
    token = _invite(client)["accept_url"].rsplit("/", 1)[1]
    r = anon.post("/api/v1/invitations/accept", json={"token": token, "full_name": "N", "password": "short"})
    assert r.get_json()["error"]["code"] == "weak_password"


def test_cannot_invite_existing_email(client, admin, alice):
    login(client, "admin@test.local")
    r = client.post("/api/v1/invitations", json={"email": "ALICE@test.local", "role": "user"})
    assert r.status_code == 409


def test_admin_cannot_lock_themselves_out(client, admin):
    login(client, "admin@test.local")
    r = client.patch(f"/api/v1/users/{admin.id}", json={"is_active": False})
    assert r.status_code == 409


def test_create_admin_cli_refuses_second_admin(app, admin):
    runner = app.test_cli_runner()
    r = runner.invoke(args=["create-admin", "--email", "x@test.local", "--name", "X", "--password", "Another-Pass-99"])
    assert r.exit_code != 0 and "already exists" in r.output


def test_create_admin_cli_first_admin(app):
    r = app.test_cli_runner().invoke(args=["create-admin", "--email", "first@test.local", "--name", "First",
                                           "--password", "Initial-Setup-Pass-1"])
    assert r.exit_code == 0, r.output
    assert db.session.scalar(db.select(User).where(User.email == "first@test.local")).role == "admin"
    assert "Initial-Setup-Pass-1" not in r.output


def test_csrf_enforced_on_forms_and_session_api(tmp_path):
    from backend import create_app
    app = create_app("testing", {"EVIDENCE_STORAGE_DIR": str(tmp_path)})  # CSRF ON
    with app.app_context():
        db.create_all()
        make_user("c@test.local")
        c = app.test_client()
        assert c.post("/login", data={"email": "c@test.local", "password": PASSWORD}).status_code == 400
        assert c.post("/api/v1/auth/login", json={"email": "c@test.local", "password": PASSWORD}).status_code == 400
        token = c.get("/api/v1/auth/csrf").get_json()["csrf_token"]
        r = c.post("/api/v1/auth/login", json={"email": "c@test.local", "password": PASSWORD},
                   headers={"X-CSRFToken": token})
        assert r.status_code == 200
        assert c.post("/api/v1/devices", json={"name": "x"}).status_code == 400  # no token -> rejected
        db.session.remove()


def test_security_headers(client):
    r = client.get("/login")
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_health_endpoints(client):
    assert client.get("/healthz").get_json()["status"] == "ok"
    assert client.get("/readyz").get_json()["database"] == "ok"


def test_password_is_hashed(app, alice):
    assert PASSWORD not in alice.password_hash and alice.password_hash.startswith("scrypt:")
