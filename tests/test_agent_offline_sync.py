"""Windows Agent: SQLite queue, offline synchronisation, pairing, file monitoring, safe simulator."""

import hashlib
import json
import os
import time
from types import SimpleNamespace

import pytest

from agent.fim import Baseline, CANARY_PREFIX, Detector
from agent.paths import PathPolicyError, validate_watch_path
from shared import secretstore
from shared.agent_config import AgentConfig, config_path, load_config, pair
from shared.events import new_event
from shared.queue import EventQueue
from shared.uploader import CredentialRejected, Uploader, check_server_url
from simulator import ransomware_behavior_simulator as sim
from tests.conftest import AgentTransport, login, pair_device

SERVER = "http://localhost"


# ------------------------------------------------------------------ queue
def test_queue_dedup_ack_and_persistence(tmp_path):
    q = EventQueue(str(tmp_path / "q.db"))
    e = new_event("file_modified", "info", "windows_agent", "x")
    assert q.enqueue(e) is True and q.enqueue(e) is False   # unique event id
    q.close()
    q = EventQueue(str(tmp_path / "q.db"))                    # survives restart (e.g. reboot while offline)
    assert [x["event_uid"] for x in q.fetch_batch()] == [e["event_uid"]]
    q.ack([e["event_uid"]])
    assert q.stats()["queued"] == 0


def test_queue_limit_drops_low_severity_first(tmp_path):
    q = EventQueue(str(tmp_path / "q.db"), max_events=5)
    crit = new_event("mass_file_change", "critical", "windows_agent", "c")
    q.enqueue(crit)
    for i in range(10):
        q.enqueue(new_event("file_modified", "info", "windows_agent", f"i{i}"))
    uids = [x["event_uid"] for x in q.fetch_batch(100)]
    assert len(uids) == 5 and crit["event_uid"] in uids
    assert q.stats()["dropped_overflow"] == 6


def test_queue_retention_moves_to_dead_letter(tmp_path):
    q = EventQueue(str(tmp_path / "q.db"), retention_days=0)
    q.enqueue(new_event("file_modified", "info", "windows_agent", "old"))
    time.sleep(0.01)
    q.enforce_limits()
    assert q.stats()["queued"] == 0 and q.stats()["dead_letter"] == 1


def test_server_url_must_be_https():
    assert check_server_url("https://dash.example.com/") == "https://dash.example.com"
    assert check_server_url("http://localhost:5000")
    for bad in ("http://dash.example.com", "ftp://x", "dash.example.com"):
        with pytest.raises(ValueError):
            check_server_url(bad)


# ------------------------------------------------------- offline sync e2e
def _agent(app, client, tmp_path, owner="alice@test.local"):
    dev, cred = pair_device(client, owner)
    transport = AgentTransport(app)
    q = EventQueue(str(tmp_path / "agent_q.db"))
    up = Uploader(q, SERVER, cred, transport=transport, base_delay=0.01, max_delay=0.05)
    return dev, cred, transport, q, up


def test_offline_then_online_sync(app, client, alice, tmp_path):
    dev, cred, net, q, up = _agent(app, client, tmp_path)
    net.online = False
    events = [new_event("file_modified", "info", "windows_agent", f"offline {i}") for i in range(250)]
    events.append(new_event("mass_file_change", "critical", "windows_agent", "burst while offline"))
    for e in events:
        q.enqueue(e)                                   # monitoring continues, events stored locally
    r = up.sync_once()
    assert r["status"] == "offline" and q.stats()["queued"] == 251   # nothing lost
    assert up.consecutive_failures == 1
    # exponential backoff grows (with jitter, capped)
    up.consecutive_failures = 5
    assert 0 < up.next_delay() <= up.max_delay
    up.consecutive_failures = 1

    net.online = True
    time.sleep(0.06)                                   # backoff window passes
    results = up.drain()
    assert [r["status"] for r in results] == ["ok", "ok", "ok", "idle"]   # 3 batches of <=100, then empty
    assert q.stats()["queued"] == 0                    # removed only after acknowledgement
    login(client, "alice@test.local")
    assert client.get("/api/v1/events").get_json()["total"] == 251
    assert client.get("/api/v1/incidents").get_json()["total"] == 1


def test_lost_ack_resend_is_deduplicated(app, client, alice, tmp_path):
    dev, cred, net, q, up = _agent(app, client, tmp_path)
    e = new_event("suspicious_extension", "high", "windows_agent", "x")
    q.enqueue(e)
    # server stores the event but the agent never sees the response (connection dropped)
    net.client.post("/api/v1/agent/events", json={"events": [q.fetch_batch()[0]]},
                    headers={"Authorization": f"Bearer {cred}"})
    assert q.stats()["queued"] == 1
    r = up.sync_once()                                 # retry -> server answers "duplicate" -> acked
    assert r["status"] == "ok" and q.stats()["queued"] == 0
    login(client, "alice@test.local")
    assert client.get("/api/v1/events").get_json()["total"] == 1


def test_rejected_events_go_to_dead_letter(app, client, alice, tmp_path):
    dev, cred, net, q, up = _agent(app, client, tmp_path)
    good = new_event("file_modified", "info", "windows_agent", "ok")
    q.enqueue(good)
    # corrupt a stored payload to simulate an event the server refuses
    bad = new_event("file_modified", "info", "windows_agent", "bad")
    q.enqueue(bad)
    with q._lock:
        q._conn.execute("UPDATE queue SET payload = ? WHERE event_uid = ?",
                        (json.dumps({**json.loads(json.dumps(bad, default=str)), "severity": "nope"}), bad["event_uid"]))
        q._conn.commit()
    up.sync_once()
    assert q.stats() ["queued"] == 0 and q.stats()["dead_letter"] == 1


def test_server_error_keeps_events_and_backs_off(app, client, alice, tmp_path):
    dev, cred, net, q, up = _agent(app, client, tmp_path)
    q.enqueue(new_event("file_modified", "info", "windows_agent", "x"))

    class Down:
        def post(self, *a, **k):
            return SimpleNamespace(status_code=503, json=lambda: {})
    up.transport = Down()
    r = up.sync_once()
    assert r["status"] == "server_error" and q.stats()["queued"] == 1
    assert up.consecutive_failures == 1 and q.fetch_batch() == []   # not retried before the backoff delay


def test_revoked_credential_stops_upload_but_keeps_events(app, client, alice, tmp_path):
    dev, cred, net, q, up = _agent(app, client, tmp_path)
    login(client, "alice@test.local")
    client.post(f"/api/v1/devices/{dev['id']}/revoke")
    q.enqueue(new_event("file_modified", "info", "windows_agent", "x"))
    with pytest.raises(CredentialRejected):
        up.sync_once()
    assert q.stats()["queued"] == 1 and up.sync_once()["status"] == "auth_failed"


def test_heartbeat(app, client, alice, tmp_path):
    dev, cred, net, q, up = _agent(app, client, tmp_path)
    assert up.heartbeat({"agent_version": "1.0.0", "health": {"queued_events": 0}}) is True
    net.online = False
    assert up.heartbeat({}) is False


# ------------------------------------------------------------------ pairing
def test_pair_command_stores_encrypted_credential(app, client, alice, tmp_path):
    login(client, "alice@test.local")
    code = client.post("/api/v1/devices", json={"name": "CLI-PC"}).get_json()["activation_code"]
    cfg = pair(str(tmp_path), SERVER, code, "1.0.0", transport=AgentTransport(app))
    assert cfg.paired and cfg.device_name == "CLI-PC"
    raw = open(config_path(str(tmp_path)), encoding="utf-8").read()
    secret = load_config(str(tmp_path)).credential()
    assert secret.split(".")[1] not in raw                     # not stored in plain text (DPAPI on Windows)
    if os.name == "nt":
        assert '"dpapi:' in raw
    with pytest.raises(RuntimeError):
        pair(str(tmp_path / "x"), SERVER, code, "1.0.0", transport=AgentTransport(app))   # code already used


def test_secretstore_roundtrip():
    assert secretstore.unprotect(secretstore.protect("abc.def")) == "abc.def"


# ------------------------------------------------------------ path policy
def test_watch_path_policy(tmp_path):
    assert validate_watch_path(str(tmp_path)) == str(tmp_path)
    for bad in ["C:\\", "C:\\Windows", "C:\\Program Files", os.path.expanduser("~"),
                os.path.join(os.path.expanduser("~"), "AppData", "Local"), str(tmp_path / "missing")]:
        with pytest.raises(PathPolicyError):
            validate_watch_path(bad)


# ------------------------------------------------------------- detector
@pytest.fixture()
def det(tmp_path):
    cfg = AgentConfig(mass_change_threshold=10, mass_change_window_seconds=10)
    q = EventQueue(str(tmp_path / "dq.db"))
    sink = []
    d = Detector(cfg, q, Baseline(str(tmp_path / "b.db")),
                 evidence_sink=lambda uid, p, sha: sink.append((uid, p, sha)))
    root = tmp_path / "watched"
    root.mkdir()
    d.sink = sink
    return d, q, root


def types(q):
    return [e["event_type"] for e in q.fetch_batch(1000)]


def test_unchanged_content_is_not_reported(det):
    d, q, root = det
    f = root / "a.txt"
    f.write_text("hello")
    d.build_baseline([str(root)])
    d.handle("modified", str(f))
    assert types(q) == []                     # same SHA-256 -> no false positive (audit B4)
    f.write_text("hello world")
    d.handle("modified", str(f))
    evs = q.fetch_batch()
    assert [e["event_type"] for e in evs] == ["file_modified"]
    assert evs[0]["sha256"] == hashlib.sha256(b"hello world").hexdigest()
    assert evs[0]["details"]["previous_sha256"] == hashlib.sha256(b"hello").hexdigest()


def test_suspicious_extension_and_ransom_note(det):
    d, q, root = det
    (root / "report.docx.locked").write_bytes(os.urandom(4096))
    d.handle("created", str(root / "report.docx.locked"))
    note = root / "HOW_TO_DECRYPT_FILES.txt"
    note.write_text("pay us")
    d.handle("created", str(note))
    t = types(q)
    assert "suspicious_extension" in t and "high_entropy_write" in t and "ransom_note_detected" in t
    assert d.sink and d.sink[0][1] == str(note)          # only the ransom note is collected as evidence


def test_canary_file(det):
    d, q, root = det
    [canary] = d.plant_canaries([str(root)])
    assert os.path.basename(canary).startswith(CANARY_PREFIX)
    d.handle("moved", canary, canary + ".locked")
    assert "canary_file_modified" in types(q)


def test_entropy_rewrite_of_known_file(det):
    d, q, root = det
    f = root / "notes.txt"
    f.write_text("plain readable text " * 200)
    d.build_baseline([str(root)])
    f.write_bytes(os.urandom(8192))
    d.handle("modified", str(f))
    assert "high_entropy_write" in types(q)


def test_mass_change_detection(det):
    d, q, root = det
    for i in range(12):
        p = root / f"f{i}.txt"
        p.write_text(f"v{i}")
        d.handle("created", str(p))
    assert types(q).count("mass_file_change") == 1


def test_few_changes_do_not_trigger_mass_alert(det):
    d, q, root = det
    for i in range(5):
        p = root / f"f{i}.txt"
        p.write_text(f"v{i}")
        d.handle("created", str(p))
    assert "mass_file_change" not in types(q)


# -------------------------------------------------- simulator safety
def test_simulator_refuses_folders_without_marker(tmp_path):
    (tmp_path / "my_thesis.docx").write_text("real data")
    with pytest.raises(sim.SandboxError):
        sim.run_simulation(str(tmp_path))
    with pytest.raises(sim.SandboxError):
        sim.init_sandbox(str(tmp_path))                 # non-empty folder refused
    assert (tmp_path / "my_thesis.docx").read_text() == "real data"


def test_simulator_only_touches_dummy_files_and_restores(tmp_path):
    box = sim.init_sandbox(str(tmp_path / "box"))
    sim.setup_dummy_files(box)
    other = os.path.join(box, "not_mine.txt")
    with open(other, "w") as f:
        f.write("keep")
    before = {f: open(os.path.join(box, f), "rb").read() for f in os.listdir(box)}
    assert sim.run_simulation(box, delay=0) == 15
    assert open(other).read() == "keep"
    with pytest.raises(sim.SandboxError):
        sim.run_simulation(box, delay=0)                # second run refused (no data loss)
    assert sim.restore_files(box) == 15
    after = {f: open(os.path.join(box, f), "rb").read() for f in os.listdir(box)}
    assert before == after


# ------------------------------------ full agent + watchdog + simulator e2e
def test_end_to_end_agent_detects_simulated_attack(app, client, alice, tmp_path, monkeypatch):
    from agent.runtime import AgentRuntime, upload_evidence
    from shared.agent_config import save_config
    login(client, "alice@test.local")
    code = client.post("/api/v1/devices", json={"name": "Lab PC"}).get_json()["activation_code"]
    data = str(tmp_path / "agent_data")
    net = AgentTransport(app)
    pair(data, SERVER, code, "1.0.0", transport=net)
    box = sim.init_sandbox(str(tmp_path / "sandbox"))
    sim.setup_dummy_files(box)
    cfg = load_config(data)
    cfg.watch_paths = [box]
    save_config(data, cfg)

    rt = AgentRuntime(data, transport=net)
    rt.start_monitoring()
    try:
        time.sleep(0.5)
        net.online = False                              # attack happens while the PC is offline
        sim.run_simulation(box, delay=0.02)
        deadline = time.time() + 10
        while time.time() < deadline and "ransom_note_detected" not in types(rt.queue):
            time.sleep(0.2)
        time.sleep(1.0)
        queued_types = types(rt.queue)
        assert {"mass_file_change", "suspicious_extension", "ransom_note_detected"} <= set(queued_types)
        assert rt.uploader.sync_once()["status"] == "offline"
        net.online = True
        with rt.queue._lock:                            # fast-forward the backoff timer for the test
            rt.queue._conn.execute("UPDATE queue SET next_attempt_at = '2000-01-01T00:00:00.000000+00:00'")
            rt.queue._conn.commit()
        rt.uploader.consecutive_failures = 0
        drained = rt.uploader.drain()
        assert rt.queue.stats()["queued"] == 0, drained
        assert upload_evidence(rt.uploader, rt.outbox, set()) == 1
        hb = rt.uploader.heartbeat(rt.health())
        assert hb is True
    finally:
        rt.observer.stop()
        rt.observer.join(5)

    ev = client.get("/api/v1/events?per_page=100&severity=critical").get_json()["items"]
    assert {"mass_file_change", "ransom_note_detected"} <= {e["event_type"] for e in ev}
    incs = client.get("/api/v1/incidents").get_json()["items"]
    assert incs and incs[0]["severity"] == "critical" and incs[0]["category"] == "ransomware_activity"
    evidence = client.get("/api/v1/evidence").get_json()["items"]
    note = open(os.path.join(box, sim.RANSOM_NOTE_NAME), "rb").read()
    assert evidence[0]["sha256"] == hashlib.sha256(note).hexdigest() and evidence[0]["incident_id"]
    assert client.post(f"/api/v1/evidence/{evidence[0]['id']}/verify").get_json()["ok"]
    dev = client.get("/api/v1/devices").get_json()["items"][0]
    assert dev["online"] and dev["health"]["watched_folders"] == 1
    assert sim.restore_files(box) == 15                 # recovery


# ------------------------------------------- server monitor -> central API
def test_server_monitor_events_reach_dashboard(app, client, alice, tmp_path):
    from server_monitor import create_monitor_app
    dev, cred = pair_device(client, "alice@test.local", "Server Website", "server")
    mon = create_monitor_app({"DATA_DIR": str(tmp_path / "mon")})
    site = mon.test_client()
    site.get("/database_backup.sql")
    site.get("/?id=1%27%20OR%20%271%27%3D%271")
    ctx = mon.extensions["monitor"]
    up = Uploader(ctx.queue, SERVER, cred, transport=AgentTransport(app))
    assert up.sync_once()["status"] == "ok"
    login(client, "alice@test.local")
    items = client.get(f"/api/v1/events?device_id={dev['id']}").get_json()["items"]
    assert {"honeytoken_triggered", "waf_block"} == {e["event_type"] for e in items}
    assert all(e["source"] == "server_monitor" and e["src_ip"] == "127.0.0.1" for e in items)
    incs = client.get("/api/v1/incidents").get_json()["items"]
    assert any(i["category"] == "reconnaissance" for i in incs)
