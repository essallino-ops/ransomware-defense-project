import os

import pytest

os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT_RUNTIME", "1")

from backend import create_app  # noqa: E402
from backend.extensions import db  # noqa: E402
from backend.models import User  # noqa: E402
from backend.security import hash_password  # noqa: E402

PASSWORD = "Correct-Horse-42"


@pytest.fixture()
def app(tmp_path):
    app = create_app("testing", {"EVIDENCE_STORAGE_DIR": str(tmp_path / "evidence"),
                                 "WTF_CSRF_ENABLED": False})
    with app.app_context():
        uri = app.config["SQLALCHEMY_DATABASE_URI"]
        if uri.startswith("postgresql"):
            # safety: tests wipe tables, so only ever run against a database named *_test
            assert db.engine.url.database.endswith("_test"), "TEST_DATABASE_URL must point to a *_test database"
            db.drop_all()
        db.create_all()
        yield app
        db.session.remove()
        if app.config["SQLALCHEMY_DATABASE_URI"].startswith("postgresql"):
            db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


def make_user(email, role="user", password=PASSWORD, active=True):
    u = User(email=email, full_name=email.split("@")[0], role=role, password_hash=hash_password(password),
             is_active=active)
    db.session.add(u)
    db.session.commit()
    return u


def login(client, email, password=PASSWORD):
    return client.post("/api/v1/auth/login", json={"email": email, "password": password})


@pytest.fixture()
def admin(app):
    return make_user("admin@test.local", "admin")


@pytest.fixture()
def alice(app):
    return make_user("alice@test.local")


@pytest.fixture()
def bob(app):
    return make_user("bob@test.local")


class AgentTransport:
    """requests-like transport that sends the agent's HTTP calls to the Flask
    test client, and can simulate the network being down."""

    def __init__(self, app):
        self.client = app.test_client()
        self.online = True
        self.calls = 0

    def post(self, url, json=None, headers=None, timeout=None, files=None, data=None, **kw):
        self.calls += 1
        if not self.online:
            raise ConnectionError("simulated network outage")
        path = url.split("://", 1)[1].split("/", 1)[1]
        if files:
            # requests uses (filename, fileobj); the Flask test client uses (fileobj, filename)
            conv = {k: (v[1], v[0]) for k, v in files.items()}
            resp = self.client.post("/" + path, headers=headers, data={**(data or {}), **conv},
                                    content_type="multipart/form-data")
        else:
            resp = self.client.post("/" + path, json=json, headers=headers)
        return _Resp(resp)


class _Resp:
    def __init__(self, r):
        self.status_code = r.status_code
        self._r = r

    def json(self):
        return self._r.get_json()


def pair_device(client, owner_email, name="Laptop", device_type="windows", password=PASSWORD):
    """Create a device as `owner` and pair an agent. Returns (device_json, credential)."""
    c = client.application.test_client()
    assert login(c, owner_email, password).status_code == 200
    r = c.post("/api/v1/devices", json={"name": name, "device_type": device_type})
    assert r.status_code == 201, r.get_json()
    dev = r.get_json()
    r = c.post("/api/v1/agent/pair", json={"activation_code": dev["activation_code"],
                                           "device_info": {"hostname": "HOST", "os": "Windows 11",
                                                           "agent_version": "1.0.0"}})
    assert r.status_code == 201, r.get_json()
    return dev, r.get_json()["credential"]
