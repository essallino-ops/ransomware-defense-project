"""Authorization & data isolation, device pairing/revocation, event ingestion, incidents."""

import uuid
from datetime import timedelta

import pytest

from backend.extensions import db
from backend.models import Device, utcnow
from shared.events import new_event, to_wire
from tests.conftest import login, pair_device


def auth(cred):
    return {"Authorization": f"Bearer {cred}"}


def ev(event_type="file_modified", severity="info", **kw):
    return to_wire(new_event(event_type, severity, "windows_agent", f"{event_type} test", **kw))


# ------------------------------------------------------------------ roles
def test_user_cannot_use_admin_endpoints(client, alice):
    login(client, "alice@test.local")
    for method, path in [("get", "/api/v1/users"), ("get", "/api/v1/invitations"), ("get", "/api/v1/audit-logs"),
                         ("post", "/api/v1/invitations")]:
        assert getattr(client, method)(path, json={}).status_code == 403
    # web admin pages too (not just hidden menu items)
    assert client.get("/admin/users").status_code == 403
    assert client.get("/admin/audit").status_code == 403


def test_anonymous_gets_401_everywhere(client):
    for path in ["/api/v1/devices", "/api/v1/events", "/api/v1/incidents", "/api/v1/evidence", "/api/v1/stats"]:
        assert client.get(path).status_code == 401
    assert client.get("/devices").status_code == 302


def test_multiple_devices_per_user(client, alice):
    names = ["Laptop Windows", "Komputer Windows", "Server Website"]
    for n in names:
        pair_device(client, "alice@test.local", n, "server" if "Server" in n else "windows")
    login(client, "alice@test.local")
    items = client.get("/api/v1/devices").get_json()["items"]
    assert sorted(d["name"] for d in items) == sorted(names)
    assert all(d["credential_status"] == "active" and d["monitoring_status"] == "active" for d in items)
    # duplicate name for the same owner is refused
    assert client.post("/api/v1/devices", json={"name": "Laptop Windows"}).status_code == 409


def test_user_data_isolation(app, client, alice, bob, admin):
    dev_a, cred_a = pair_device(client, "alice@test.local", "A-laptop")
    dev_b, cred_b = pair_device(client, "bob@test.local", "B-laptop")
    c = app.test_client()
    c.post("/api/v1/agent/events", json={"events": [ev("mass_file_change", "critical")]}, headers=auth(cred_a))
    c.post("/api/v1/agent/events", json={"events": [ev("mass_file_change", "critical")]}, headers=auth(cred_b))

    login(client, "bob@test.local")
    # Bob only sees his own
    assert [d["name"] for d in client.get("/api/v1/devices").get_json()["items"]] == ["B-laptop"]
    assert {e["device_id"] for e in client.get("/api/v1/events").get_json()["items"]} == {dev_b["id"]}
    assert {i["device_id"] for i in client.get("/api/v1/incidents").get_json()["items"]} == {dev_b["id"]}
    # direct access to Alice's objects -> 404 (no existence leak)
    a_event = c.application.test_client()
    login(a_event, "alice@test.local")
    a_ev_id = a_event.get("/api/v1/events").get_json()["items"][0]["id"]
    a_inc_id = a_event.get("/api/v1/incidents").get_json()["items"][0]["id"]
    for path in [f"/api/v1/devices/{dev_a['id']}", f"/api/v1/events/{a_ev_id}", f"/api/v1/incidents/{a_inc_id}",
                 f"/devices/{dev_a['id']}", f"/events/{a_ev_id}", f"/incidents/{a_inc_id}"]:
        assert client.get(path).status_code == 404, path
    # cannot act on Alice's device / incident
    assert client.post(f"/api/v1/devices/{dev_a['id']}/revoke").status_code == 404
    assert client.patch(f"/api/v1/incidents/{a_inc_id}", json={"status": "closed"}).status_code == 404
    assert client.post("/api/v1/incidents", json={"device_id": dev_a["id"], "title": "x"}).status_code == 404
    # filtering by someone else's device id returns nothing
    assert client.get(f"/api/v1/events?device_id={dev_a['id']}").get_json()["total"] == 0
    # stats are scoped
    assert client.get("/api/v1/stats").get_json()["total_devices"] == 1
    # admin sees everything
    login(client, "admin@test.local")
    assert client.get("/api/v1/devices").get_json()["total"] == 2
    assert client.get("/api/v1/events").get_json()["total"] == 2
    assert client.get(f"/api/v1/incidents/{a_inc_id}").status_code == 200


def test_malformed_ids_are_404(client, alice):
    login(client, "alice@test.local")
    assert client.get("/api/v1/devices/not-a-uuid").status_code == 404
    assert client.get("/events/../../etc").status_code == 404


# ------------------------------------------------------------ pairing
def test_activation_code_is_single_use(app, client, alice):
    login(client, "alice@test.local")
    code = client.post("/api/v1/devices", json={"name": "PC"}).get_json()["activation_code"]
    anon = app.test_client()
    assert anon.post("/api/v1/agent/pair", json={"activation_code": code}).status_code == 201
    r = anon.post("/api/v1/agent/pair", json={"activation_code": code})
    assert r.status_code == 400 and r.get_json()["error"]["code"] == "invalid_code"


def test_activation_code_expires(app, client, alice):
    login(client, "alice@test.local")
    d = client.post("/api/v1/devices", json={"name": "PC"}).get_json()
    dev = db.session.get(Device, uuid.UUID(d["id"]))
    dev.pairing_expires_at = utcnow() - timedelta(seconds=1)
    db.session.commit()
    assert app.test_client().post("/api/v1/agent/pair", json={"activation_code": d["activation_code"]}).status_code == 400


def test_device_id_alone_is_not_authentication(app, client, alice):
    dev, cred = pair_device(client, "alice@test.local")
    c = app.test_client()
    for header in [dev["id"], f"Bearer {dev['id']}", f"Bearer {dev['id']}.guess", "Bearer x.y", "Basic abc",
                   f"Bearer {cred.split('.')[0]}.wrongsecret"]:
        assert c.post("/api/v1/agent/events", json={"events": [ev()]},
                      headers={"Authorization": header}).status_code == 401
    assert c.post("/api/v1/agent/events", json={"events": [ev()]}, headers=auth(cred)).status_code == 200


def test_unique_credentials_per_device(client, alice):
    _, c1 = pair_device(client, "alice@test.local", "one")
    _, c2 = pair_device(client, "alice@test.local", "two")
    assert c1 != c2 and c1.split(".")[1] != c2.split(".")[1]


def test_credential_revocation(app, client, alice):
    dev, cred = pair_device(client, "alice@test.local")
    c = app.test_client()
    assert c.post("/api/v1/agent/heartbeat", json={}, headers=auth(cred)).status_code == 200
    login(client, "alice@test.local")
    assert client.post(f"/api/v1/devices/{dev['id']}/revoke").get_json()["credential_status"] == "revoked"
    assert c.post("/api/v1/agent/heartbeat", json={}, headers=auth(cred)).status_code == 401
    assert c.post("/api/v1/agent/events", json={"events": [ev()]}, headers=auth(cred)).status_code == 401
    # re-pairing with a new code issues a new working credential
    code = client.post(f"/api/v1/devices/{dev['id']}/pairing-code").get_json()["activation_code"]
    new_cred = c.post("/api/v1/agent/pair", json={"activation_code": code}).get_json()["credential"]
    assert c.post("/api/v1/agent/heartbeat", json={}, headers=auth(new_cred)).status_code == 200
    assert c.post("/api/v1/agent/heartbeat", json={}, headers=auth(cred)).status_code == 401


def test_repairing_revokes_previous_credential(app, client, alice):
    dev, cred = pair_device(client, "alice@test.local")
    login(client, "alice@test.local")
    code = client.post(f"/api/v1/devices/{dev['id']}/pairing-code").get_json()["activation_code"]
    c = app.test_client()
    c.post("/api/v1/agent/pair", json={"activation_code": code})
    assert c.post("/api/v1/agent/heartbeat", json={}, headers=auth(cred)).status_code == 401


def test_admin_disable_device(app, client, alice, admin):
    dev, cred = pair_device(client, "alice@test.local")
    login(client, "alice@test.local")
    assert client.post(f"/api/v1/devices/{dev['id']}/disable").status_code == 403  # admin only
    login(client, "admin@test.local")
    assert client.post(f"/api/v1/devices/{dev['id']}/disable").get_json()["monitoring_status"] == "disabled"
    assert app.test_client().post("/api/v1/agent/heartbeat", json={}, headers=auth(cred)).status_code == 401
    assert client.post(f"/api/v1/devices/{dev['id']}/pairing-code").status_code == 409


def test_heartbeat_marks_device_online(app, client, alice):
    dev, cred = pair_device(client, "alice@test.local")
    app.test_client().post("/api/v1/agent/heartbeat", json={"agent_version": "1.2.3",
                                                             "health": {"queue": 0, "watching": 1}},
                           headers=auth(cred))
    login(client, "alice@test.local")
    d = client.get(f"/api/v1/devices/{dev['id']}").get_json()
    assert d["online"] and d["agent_version"] == "1.2.3" and d["health"]["watching"] == 1


# ------------------------------------------------------------- events
def test_event_validation(app, client, alice):
    _, cred = pair_device(client, "alice@test.local")
    c = app.test_client()
    bad = [
        {"event_uid": "nope"},
        {**ev(), "severity": "apocalyptic"},
        {**ev(), "event_type": "DROP TABLE"},
        {**ev(), "occurred_at": "2026-01-01T00:00:00"},           # no timezone
        {**ev(), "occurred_at": "2099-01-01T00:00:00+00:00"},     # future
        {**ev(), "sha256": "xyz"},
        {**ev(), "src_ip": "999.1.1.1"},
        {**ev(), "details": {"x": "a" * 10_000}},
        "not-an-object",
    ]
    good = ev()
    r = c.post("/api/v1/agent/events", json={"events": bad + [good]}, headers=auth(cred)).get_json()
    assert r["accepted"] == [good["event_uid"]]
    assert len(r["rejected"]) == len(bad)
    assert c.post("/api/v1/agent/events", json={"events": []}, headers=auth(cred)).status_code == 400
    assert c.post("/api/v1/agent/events", json={"events": [ev() for _ in range(501)]},
                  headers=auth(cred)).status_code == 413


def test_duplicate_prevention(app, client, alice):
    _, cred = pair_device(client, "alice@test.local")
    c = app.test_client()
    e = ev("file_modified")
    r1 = c.post("/api/v1/agent/events", json={"events": [e, e]}, headers=auth(cred)).get_json()
    assert r1["accepted"] == [e["event_uid"]] and r1["duplicates"] == [e["event_uid"]]
    r2 = c.post("/api/v1/agent/events", json={"events": [e]}, headers=auth(cred)).get_json()
    assert r2["accepted"] == [] and r2["duplicates"] == [e["event_uid"]]
    login(client, "alice@test.local")
    assert client.get("/api/v1/events").get_json()["total"] == 1


def test_same_uid_on_two_devices_is_not_a_duplicate(app, client, alice):
    _, c1 = pair_device(client, "alice@test.local", "one")
    _, c2 = pair_device(client, "alice@test.local", "two")
    e = ev()
    c = app.test_client()
    assert c.post("/api/v1/agent/events", json={"events": [e]}, headers=auth(c1)).get_json()["accepted"]
    assert c.post("/api/v1/agent/events", json={"events": [e]}, headers=auth(c2)).get_json()["accepted"]


def test_event_is_linked_to_source_device(app, client, alice):
    dev, cred = pair_device(client, "alice@test.local")
    app.test_client().post("/api/v1/agent/events", json={"events": [ev()]}, headers=auth(cred))
    login(client, "alice@test.local")
    item = client.get("/api/v1/events").get_json()["items"][0]
    assert item["device_id"] == dev["id"] and item["device_name"] == "Laptop"


# ---------------------------------------------------------- incidents
def test_incident_auto_creation_and_correlation(app, client, alice):
    dev, cred = pair_device(client, "alice@test.local")
    c = app.test_client()
    c.post("/api/v1/agent/events", json={"events": [ev("suspicious_extension", "high")]}, headers=auth(cred))
    c.post("/api/v1/agent/events", json={"events": [ev("mass_file_change", "critical")]}, headers=auth(cred))
    c.post("/api/v1/agent/events", json={"events": [ev("file_modified", "info")]}, headers=auth(cred))
    login(client, "alice@test.local")
    incs = client.get("/api/v1/incidents").get_json()["items"]
    assert len(incs) == 1                        # correlated into one ransomware incident
    inc = client.get(f"/api/v1/incidents/{incs[0]['id']}").get_json()
    assert inc["severity"] == "critical"          # escalated by the later event
    assert inc["automatic"] and len(inc["events"]) == 2  # the info event is not attached


def test_incident_workflow(app, client, alice):
    dev, cred = pair_device(client, "alice@test.local")
    login(client, "alice@test.local")
    r = client.post("/api/v1/incidents", json={"device_id": dev["id"], "title": "Manual check", "severity": "low"})
    assert r.status_code == 201
    iid = r.get_json()["id"]
    r = client.patch(f"/api/v1/incidents/{iid}", json={"status": "resolved", "note": "False positive"}).get_json()
    assert r["status"] == "resolved" and r["resolved_at"] and r["notes"][0]["body"] == "False positive"
    assert client.patch(f"/api/v1/incidents/{iid}", json={"status": "bogus"}).status_code == 400


def test_audit_log_records_actions(app, client, alice, admin):
    dev, cred = pair_device(client, "alice@test.local")
    login(client, "alice@test.local")
    client.post(f"/api/v1/devices/{dev['id']}/revoke")
    login(client, "admin@test.local")
    actions = [a["action"] for a in client.get("/api/v1/audit-logs?per_page=100").get_json()["items"]]
    for expected in ("device.created", "device.paired", "device.credential_revoked", "auth.login"):
        assert expected in actions


@pytest.mark.parametrize("page", ["/", "/devices", "/events", "/incidents", "/evidence", "/account"])
def test_user_pages_render(client, alice, page):
    pair_device(client, "alice@test.local")
    login(client, "alice@test.local")
    assert client.get(page).status_code == 200


@pytest.mark.parametrize("page", ["/", "/admin/users", "/admin/audit", "/devices"])
def test_admin_pages_render(client, admin, alice, page):
    pair_device(client, "alice@test.local")
    login(client, "admin@test.local")
    r = client.get(page)
    assert r.status_code == 200
    if page == "/":
        assert b"Total Pengguna" in r.data


def test_web_device_and_detail_pages(app, client, alice):
    dev, cred = pair_device(client, "alice@test.local")
    app.test_client().post("/api/v1/agent/events", json={"events": [ev("mass_file_change", "critical")]},
                           headers=auth(cred))
    login(client, "alice@test.local")
    assert client.get(f"/devices/{dev['id']}").status_code == 200
    e = client.get("/api/v1/events").get_json()["items"][0]
    assert client.get(f"/events/{e['id']}").status_code == 200
    assert client.get(f"/incidents/{e['incident_id']}").status_code == 200
    r = client.post("/devices", data={"name": "Web-created", "device_type": "windows"})
    assert r.status_code == 200 and b"Kode aktivasi" in r.data


def test_device_page_shows_device_ip_from_pairing_heartbeat_and_events(app, client, alice):
    from backend.models import Agent
    dev, cred = pair_device(client, "alice@test.local")
    c = app.test_client()
    lan = {"REMOTE_ADDR": "192.168.1.23"}
    c.post("/api/v1/agent/heartbeat", json={}, headers=auth(cred), environ_base=lan)
    with app.app_context():
        assert db.session.scalar(db.select(Agent.last_ip)) == "192.168.1.23"
    c.post("/api/v1/agent/events", json={"events": [ev("mass_file_change", "critical")]}, headers=auth(cred),
           environ_base={"REMOTE_ADDR": "192.168.1.42"})                   # IP refreshed by event uploads too
    login(client, "alice@test.local")
    page = client.get(f"/devices/{dev['id']}").get_data(as_text=True)
    assert "IP terakhir" in page and "<code>192.168.1.42</code>" in page
    assert "bukan alamat penyerang" in page


def test_device_ip_is_not_visible_to_other_users(app, client, alice, bob):
    dev, cred = pair_device(client, "alice@test.local")
    app.test_client().post("/api/v1/agent/heartbeat", json={}, headers=auth(cred),
                           environ_base={"REMOTE_ADDR": "192.168.1.23"})
    login(client, "bob@test.local")
    r = client.get(f"/devices/{dev['id']}")
    assert r.status_code == 404 and b"192.168.1.23" not in r.data


def test_heartbeat_updates_hostname_and_os(app, client, alice):
    dev, cred = pair_device(client, "alice@test.local")
    c = app.test_client()
    c.post("/api/v1/agent/heartbeat", headers=auth(cred),
           json={"hostname": "P-BALAP", "os": "Windows 11 (build 26300, x64)", "agent_version": "1.0.0"})
    with app.app_context():
        d = db.session.scalar(db.select(Device).where(Device.name == dev["name"]))
        assert (d.hostname, d.os_info) == ("P-BALAP", "Windows 11 (build 26300, x64)")
    # empty / wrong-typed values never wipe what is known
    c.post("/api/v1/agent/heartbeat", headers=auth(cred), json={"hostname": "  ", "os": 123})
    login(client, "alice@test.local")
    page = client.get(f"/devices/{dev['id']}").get_data(as_text=True)
    assert "Windows 11 (build 26300, x64)" in page and "P-BALAP" in page
