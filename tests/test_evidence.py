"""Digital forensics: SHA-256 calculation & verification, access control, chain of custody."""

import hashlib
import io
import os

from tests.conftest import login, pair_device
from tests.test_devices_events import auth, ev

CONTENT = b"SIMULATED ransom note - dummy evidence for testing\n" * 20
SHA = hashlib.sha256(CONTENT).hexdigest()


def _upload_as_agent(app, cred, content=CONTENT, sha=None, event_uid=None):
    data = {"file": (io.BytesIO(content), "README_RESTORE_FILES.txt"), "sha256": sha or hashlib.sha256(content).hexdigest()}
    if event_uid:
        data["event_uid"] = event_uid
    return app.test_client().post("/api/v1/agent/evidence", data=data, headers=auth(cred),
                                  content_type="multipart/form-data")


def test_agent_evidence_upload_hash_and_link(app, client, alice):
    dev, cred = pair_device(client, "alice@test.local")
    e = ev("ransom_note_detected", "critical")
    app.test_client().post("/api/v1/agent/events", json={"events": [e]}, headers=auth(cred))
    r = _upload_as_agent(app, cred, event_uid=e["event_uid"])
    assert r.status_code == 201, r.get_json()
    item = r.get_json()
    assert item["sha256"] == SHA and item["size_bytes"] == len(CONTENT)
    assert item["event_id"] and item["incident_id"]          # linked to event and its incident
    assert item["last_verification_ok"] is True
    assert item["device_id"] == dev["id"]


def test_evidence_stored_privately(app, client, alice):
    _, cred = pair_device(client, "alice@test.local")
    item = _upload_as_agent(app, cred).get_json()
    store = app.config["EVIDENCE_STORAGE_DIR"]
    files = [os.path.join(dp, f) for dp, _, fs in os.walk(store) for f in fs]
    assert len(files) == 1 and "README" not in files[0]       # random name, not original filename
    static_dir = os.path.join(app.root_path, "static")
    assert os.path.commonpath([files[0], static_dir]) != static_dir
    assert app.test_client().get(f"/static/{os.path.basename(files[0])}").status_code == 404
    assert "storage_ref" not in item


def test_verify_detects_tampering(app, client, alice):
    _, cred = pair_device(client, "alice@test.local")
    item = _upload_as_agent(app, cred).get_json()
    login(client, "alice@test.local")
    r = client.post(f"/api/v1/evidence/{item['id']}/verify").get_json()
    assert r["ok"] and r["actual_sha256"] == SHA
    # tamper with the stored file
    store = app.config["EVIDENCE_STORAGE_DIR"]
    path = [os.path.join(dp, f) for dp, _, fs in os.walk(store) for f in fs][0]
    with open(path, "ab") as f:
        f.write(b"tampered")
    r = client.post(f"/api/v1/evidence/{item['id']}/verify").get_json()
    assert not r["ok"] and r["result"] == "hash_mismatch"
    assert client.get(f"/api/v1/evidence/{item['id']}").get_json()["last_verification_ok"] is False


def test_claimed_hash_mismatch_is_flagged(app, client, alice):
    _, cred = pair_device(client, "alice@test.local")
    item = _upload_as_agent(app, cred, sha="0" * 64).get_json()
    assert item["last_verification_ok"] is False


def test_evidence_access_control_and_history(app, client, alice, bob, admin):
    _, cred = pair_device(client, "alice@test.local")
    item = _upload_as_agent(app, cred).get_json()
    eid = item["id"]
    login(client, "bob@test.local")
    for path in [f"/api/v1/evidence/{eid}", f"/api/v1/evidence/{eid}/download", f"/evidence/{eid}"]:
        assert client.get(path).status_code == 404
    assert client.post(f"/api/v1/evidence/{eid}/verify").status_code == 404
    assert client.get("/api/v1/evidence").get_json()["total"] == 0

    login(client, "alice@test.local")
    r = client.get(f"/api/v1/evidence/{eid}/download")
    assert r.status_code == 200 and r.data == CONTENT and r.headers["X-Evidence-SHA256"] == SHA
    hist = client.get(f"/api/v1/evidence/{eid}").get_json()["access_history"]
    assert {"collected", "downloaded", "viewed"} <= {h["action"] for h in hist}

    login(client, "admin@test.local")
    assert client.get(f"/api/v1/evidence/{eid}").status_code == 200


def test_manual_upload_from_dashboard(app, client, alice):
    dev, _ = pair_device(client, "alice@test.local")
    login(client, "alice@test.local")
    inc = client.post("/api/v1/incidents", json={"device_id": dev["id"], "title": "Investigate"}).get_json()
    r = client.post("/evidence/upload", data={"incident_id": inc["id"], "description": "screenshot",
                                              "file": (io.BytesIO(b"abc"), "note.txt")},
                    content_type="multipart/form-data")
    assert r.status_code == 302
    items = client.get(f"/api/v1/evidence?incident_id={inc['id']}").get_json()["items"]
    assert items[0]["sha256"] == hashlib.sha256(b"abc").hexdigest()
    assert client.get(r.headers["Location"]).status_code == 200


def test_evidence_size_limit(app, client, alice):
    app.config["MAX_CONTENT_LENGTH"] = 1024
    _, cred = pair_device(client, "alice@test.local")
    r = _upload_as_agent(app, cred, content=b"x" * 5000)
    assert r.status_code == 413
