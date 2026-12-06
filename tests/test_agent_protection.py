"""Phase 17: versioned backup + restore, pop-up notifications, suspect program
identification, Microsoft Defender (read-only) - agent side and server side."""

import base64
import hashlib
import json
import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

from agent.backup import VersionedBackup
from agent.defender import DefenderMonitor, summarize
from agent.fim import Baseline, Detector
from agent.notifier import Notifier, toast_script
from agent.suspects import SuspectFinder
from shared.agent_config import AgentConfig
from shared.events import to_wire
from shared.queue import EventQueue
from tests.conftest import login, pair_device


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def sha(b):
    return hashlib.sha256(b).hexdigest()


# ================================================================ backup
@pytest.fixture()
def bk(tmp_path):
    clock = Clock()
    return VersionedBackup(str(tmp_path / "backups"), clock=clock), clock, tmp_path


def test_backup_capture_versions_and_dedupe(bk):
    b, clock, tmp = bk
    f = tmp / "doc.txt"
    f.write_bytes(b"v1")
    assert b.capture(str(f)) == sha(b"v1")
    clock.t += 10
    assert b.capture(str(f)) == sha(b"v1")            # unchanged -> no new version
    f.write_bytes(b"v2")
    clock.t += 10
    b.capture(str(f))
    g = tmp / "copy.txt"
    g.write_bytes(b"v2")                               # identical content stored once
    b.capture(str(g))
    assert [v["sha256"] for v in b.versions(str(f))] == [sha(b"v1"), sha(b"v2")]
    blobs = [n for _, _, files in os.walk(b.blob_dir) for n in files]
    assert sorted(blobs) == sorted({sha(b"v1"), sha(b"v2")})
    assert b.stats()["files"] == 2 and b.stats()["versions"] == 3


def test_backup_refuses_content_that_changed_since_detection(bk):
    b, _, tmp = bk
    f = tmp / "doc.txt"
    f.write_bytes(b"encrypted-now")
    assert b.capture(str(f), expected_sha=sha(b"original")) is None
    assert b.versions(str(f)) == []


def test_backup_skips_too_large_files(tmp_path):
    b = VersionedBackup(str(tmp_path / "b"), max_file_bytes=10)
    f = tmp_path / "big.bin"
    f.write_bytes(b"x" * 11)
    assert b.capture(str(f)) is None


def test_restore_picks_version_before_time_into_new_folder(bk):
    b, clock, tmp = bk
    src = tmp / "watched"
    (src / "sub").mkdir(parents=True)
    a, c = src / "a.txt", src / "sub" / "c.txt"
    a.write_bytes(b"good a")
    c.write_bytes(b"good c")
    b.capture(str(a))
    b.capture(str(c))
    attack_time = clock.t + 50
    clock.t += 100
    a.write_bytes(b"later a")                          # a version saved after the cut-off
    b.capture(str(a))
    a.write_bytes(b"ENCRYPTED")                        # what the user has now
    dest = tmp / "restored"
    out = b.restore(str(src), str(dest), before=attack_time)
    assert sorted(r for r, _ in out) == ["a.txt", os.path.join("sub", "c.txt")]
    assert (dest / "a.txt").read_bytes() == b"good a"
    assert (dest / "sub" / "c.txt").read_bytes() == b"good c"
    assert a.read_bytes() == b"ENCRYPTED"              # source folder untouched


def test_restore_refuses_destination_inside_source(bk):
    b, _, tmp = bk
    src = tmp / "watched"
    src.mkdir()
    with pytest.raises(ValueError):
        b.restore(str(src), str(src / "restored"))
    with pytest.raises(ValueError):
        b.restore(str(src), str(src))


def test_restore_skip_filter_and_corruption_check(bk):
    b, _, tmp = bk
    src = tmp / "w"
    src.mkdir()
    (src / "~rdf_canary_1.txt").write_bytes(b"canary")
    (src / "x.txt").write_bytes(b"x")
    b.capture(str(src / "~rdf_canary_1.txt"))
    b.capture(str(src / "x.txt"))
    out = b.restore(str(src), str(tmp / "r1"), skip=Detector.is_canary)
    assert [r for r, _ in out] == ["x.txt"]
    with open(b._blob_path(sha(b"x")), "wb") as f:
        f.write(b"tampered")
    with pytest.raises(RuntimeError):
        b.restore(str(src), str(tmp / "r2"))


def test_prune_keeps_latest_and_respects_quota(tmp_path):
    clock = Clock()
    b = VersionedBackup(str(tmp_path / "b"), quota_bytes=250, keep_versions=3, retention_days=30, clock=clock)
    f = tmp_path / "f.bin"
    for i in range(6):
        f.write_bytes(bytes([i]) * 100)
        clock.t += 1
        b.capture(str(f))
    res = b.prune()
    vs = b.versions(str(f))
    assert vs[-1]["sha256"] == sha(bytes([5]) * 100)   # newest always kept
    assert sum(v["size"] for v in vs) <= 250 and len(vs) == 2
    assert res["versions_deleted"] == 4
    blobs = [n for _, _, files in os.walk(b.blob_dir) for n in files]
    assert sorted(blobs) == sorted(v["sha256"] for v in vs)
    clock.t += 31 * 86400
    b.prune()
    assert len(b.versions(str(f))) == 1                # retention drops old ones, latest stays


@pytest.fixture()
def det_bk(tmp_path):
    q = EventQueue(str(tmp_path / "q.db"))
    b = VersionedBackup(str(tmp_path / "backups"))
    alerts = []
    d = Detector(AgentConfig(mass_change_threshold=5), q, Baseline(str(tmp_path / "base.db")),
                 backup=b, alert_sink=alerts.append)
    root = tmp_path / "watched"
    root.mkdir()
    return d, b, root, alerts


def test_detector_backs_up_good_versions_only(det_bk):
    d, b, root, _ = det_bk
    good = root / "report.txt"
    good.write_text("quarterly numbers " * 50)
    d.build_baseline([str(root)])
    assert len(b.versions(str(good))) == 1
    good.write_text("quarterly numbers, revised " * 50)
    d.handle("modified", str(good))
    assert len(b.versions(str(good))) == 2
    good.write_bytes(os.urandom(8192))                  # encrypted-looking rewrite
    d.handle("modified", str(good))
    assert len(b.versions(str(good))) == 2              # not backed up
    locked = root / "a.docx.locked"
    locked.write_bytes(b"x" * 100)
    d.handle("created", str(locked))
    note = root / "HOW_TO_DECRYPT_FILES.txt"
    note.write_text("pay")
    d.handle("created", str(note))
    assert b.versions(str(locked)) == [] and b.versions(str(note)) == []


def test_detector_calls_alert_sink_for_critical_only(det_bk):
    d, _, root, alerts = det_bk
    f = root / "a.txt"
    f.write_text("hello")
    d.handle("created", str(f))
    assert alerts == []
    (root / "HOW_TO_DECRYPT_FILES.txt").write_text("pay")
    d.handle("created", str(root / "HOW_TO_DECRYPT_FILES.txt"))
    assert [a["event_type"] for a in alerts] == ["ransom_note_detected"]


def test_alert_sink_errors_do_not_stop_detection(tmp_path):
    q = EventQueue(str(tmp_path / "q.db"))

    def boom(ev):
        raise RuntimeError("notifier broken")
    d = Detector(AgentConfig(), q, Baseline(str(tmp_path / "b.db")), alert_sink=boom)
    note = tmp_path / "README_RESTORE_FILES.txt"
    note.write_text("pay")
    d.handle("created", str(note))
    assert "ransom_note_detected" in [e["event_type"] for e in q.fetch_batch()]


def test_cli_restore_and_backup_status(tmp_path, capsys):
    from agent.__main__ import main
    data = tmp_path / "agent_data"
    src = tmp_path / "Penting"
    src.mkdir()
    (src / "a.txt").write_bytes(b"original")
    b = VersionedBackup(str(data / "backups"))
    b.capture(str(src / "a.txt"))
    b._c.close()
    assert main(["--data-dir", str(data), "backup-status"]) == 0
    assert '"versions": 1' in capsys.readouterr().out
    dest = tmp_path / "Pulih"
    assert main(["--data-dir", str(data), "restore", str(src), "--to", str(dest)]) == 0
    assert (dest / "a.txt").read_bytes() == b"original"
    assert main(["--data-dir", str(data), "restore", str(src), "--to", str(dest)]) == 2   # never overwrites
    assert main(["--data-dir", str(data), "restore", str(src), "--to", str(src / "x")]) == 2
    assert main(["--data-dir", str(data), "restore", str(src), "--before", "yesterday"]) == 2


# ============================================================ notifier
class Runner:
    def __init__(self, rc=0):
        self.rc, self.calls = rc, []

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        return SimpleNamespace(returncode=self.rc)


def test_notifier_throttles_and_summarises():
    clock, runner = Clock(0), Runner()
    n = Notifier(min_interval=60, runner=runner, fallback=None, clock=clock, background=False)
    ev = {"event_type": "mass_file_change", "message": "12 files changed"}
    assert n.alert(ev) is True
    assert n.alert(ev) is False and n.alert(ev) is False
    clock.t = 61
    assert n.alert(ev) is True
    assert len(runner.calls) == 2
    assert "+2 peringatan lain" in n.sent[-1][1]
    assert n.sent[0][0].startswith("Ransomware terdeteksi")


def test_notifier_uses_encoded_command_and_escapes_text():
    runner = Runner()
    n = Notifier(runner=runner, fallback=None, background=False)
    n.notify("A <b> & 'quote'", "line", force=True)
    cmd = runner.calls[0]
    assert cmd[0] == "powershell.exe" and "-EncodedCommand" in cmd
    script = base64.b64decode(cmd[cmd.index("-EncodedCommand") + 1]).decode("utf-16-le")
    assert script == toast_script("A <b> & 'quote'", "line")
    assert "&lt;b&gt; &amp; ''quote''" in script        # XML-escaped, PowerShell-quoted


def test_notifier_falls_back_to_message_box():
    shown = []
    n = Notifier(runner=Runner(rc=1), fallback=lambda t, m: shown.append(t), background=False)
    n.notify("T", "M", force=True)
    assert shown == ["T"]
    n2 = Notifier(enabled=False, runner=Runner(), fallback=shown.append, background=False)
    assert n2.notify("T", "M", force=True) is False


# ============================================================ suspects
class FakeProcs:
    def __init__(self):
        self.procs = {}   # pid -> [name, path, writes, start]
        self.open_files = {}

    def list_processes(self):
        return [(pid, p[0], 1) for pid, p in self.procs.items()]

    def details(self, pid):
        p = self.procs.get(pid)
        return (p[1], p[2], p[3]) if p else None

    def holders(self, paths):
        return {pid for pid, files in self.open_files.items() if set(files) & set(paths)}

    def command_lines(self, pids):
        return {pid: f"cmd-{pid}" for pid in pids}


def test_suspects_ranking(tmp_path):
    clock = Clock(10_000)
    src = FakeProcs()
    exe = tmp_path / "evil.exe"
    exe.write_bytes(b"MZ fake")
    src.procs = {100: ["word.exe", r"C:\Program Files\Office\word.exe", 1000, 1000.0],
                 200: ["evil.exe", str(exe), 0, 9_900.0],
                 300: ["backup.exe", r"C:\Program Files\B\backup.exe", 0, 1000.0],
                 400: ["svchost.exe", r"C:\Windows\System32\svchost.exe", 0, 1000.0],
                 999: ["agent.exe", "x", 0, 1000.0]}
    f = SuspectFinder(source=src, interval=3, window=12, clock=clock, own_pids={999})
    f.sample()
    clock.t += 6
    src.procs[200][2] = 50_000_000          # evil wrote 50 MB
    src.procs[300][2] = 80_000_000          # backup tool wrote more, but is old and holds no file
    src.procs[400][2] = 10**9               # system process: ignored
    src.procs[999][2] = 10**9               # the agent itself: ignored
    src.open_files = {200: [str(tmp_path / "a.txt")]}
    top = f.find([str(tmp_path / "a.txt")])
    assert [r["pid"] for r in top] == [200, 300]
    assert set(top[0]["reasons"]) >= {"holds_files", "write_burst", "new_process"}
    assert top[0]["sha256"] == sha(b"MZ fake") and top[0]["command_line"] == "cmd-200"
    assert top[0]["bytes_written_recently"] == 50_000_000
    assert "holds_files" not in top[1]["reasons"]


def test_suspects_without_activity_returns_nothing():
    src = FakeProcs()
    src.procs = {100: ["idle.exe", r"C:\x\idle.exe", 5, 1.0]}
    clock = Clock(10_000)
    f = SuspectFinder(source=src, clock=clock)
    f.sample()
    clock.t += 6
    assert f.find() == []


@pytest.mark.skipif(sys.platform != "win32", reason="Windows API")
def test_windows_process_source_finds_file_holder(tmp_path):
    from agent.suspects import WindowsProcessSource
    s = WindowsProcessSource()
    procs = s.list_processes()
    assert any(pid == os.getpid() for pid, _, _ in procs)
    path, writes, start = s.details(os.getpid())
    assert path.lower().endswith(".exe") and start
    target = tmp_path / "held.txt"
    target.write_text("x")
    child = subprocess.Popen([sys.executable, "-c", f"import time; f=open(r'{target}'); time.sleep(30)"])
    import time

    def child_pids():  # a venv python.exe is a launcher: the real interpreter is its child
        return {child.pid} | {pid for pid, _, ppid in s.list_processes() if ppid == child.pid}
    try:
        for _ in range(50):
            if s.holders([str(target)]) & child_pids():
                break
            time.sleep(0.1)
        assert s.holders([str(target)]) & child_pids()
    finally:
        child.kill()
        child.wait()


# ============================================================ defender
DAY = 86400


def fake_defender(detections=(), realtime=True, antivirus=True):
    return {"available": True,
            "status": {"antivirus": antivirus, "realtime": realtime, "behavior": True, "tamper": True,
                       "mode": "Normal", "signature_age_days": 0, "quick_scan_age_days": 2,
                       "controlled_folder_access": 0},
            "threats": {"7": {"name": "Ransom:Win32/Test", "severity": 5}, "8": {"name": "PUA:Win32/X", "severity": 1}},
            "detections": list(detections)}


def det_rec(did, tid, at):
    return {"id": did, "threat_id": tid, "at": at, "process": r"C:\x\evil.exe", "resources": ["file:_C:\\a"],
            "action_success": True, "status": 106}


@pytest.fixture()
def dmon(tmp_path):
    from datetime import datetime, timezone
    now = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc).timestamp()
    q = EventQueue(str(tmp_path / "q.db"))
    data = {"v": fake_defender()}
    alerts = []
    m = DefenderMonitor(q, str(tmp_path / "defender_state.json"), query=lambda: data["v"], clock=lambda: now,
                        alert_sink=alerts.append)
    return m, q, data, alerts, tmp_path


def test_defender_first_run_ignores_old_history(dmon):
    m, q, data, alerts, _ = dmon
    data["v"] = fake_defender([det_rec("{old}", "8", "2026-05-01T10:00:00.0000000Z"),
                               det_rec("{new}", "7", "2026-12-06T11:30:00.1234567Z")])
    evs = m.poll()
    assert [(e["event_type"], e["severity"]) for e in evs] == [("defender_threat_detected", "critical")]
    assert evs[0]["details"]["threat_name"] == "Ransom:Win32/Test"
    assert alerts and alerts[0]["event_type"] == "defender_threat_detected"
    assert m.poll() == []                                   # seen IDs are remembered


def test_defender_new_detection_after_install_and_state_persists(dmon):
    m, q, data, _, tmp = dmon
    m.poll()
    data["v"] = fake_defender([det_rec("{a}", "8", "2026-01-01T00:00:00Z")])   # old timestamp, but new after install
    evs = m.poll()
    assert [(e["event_type"], e["severity"]) for e in evs] == [("defender_threat_detected", "low")]
    m2 = DefenderMonitor(q, str(tmp / "defender_state.json"), query=lambda: data["v"])
    assert m2.poll() == []


def test_defender_protection_off_reported_on_transition(dmon):
    m, _, data, _, _ = dmon
    assert m.poll() == []
    data["v"] = fake_defender(realtime=False)
    assert [e["event_type"] for e in m.poll()] == ["defender_protection_off"]
    assert m.poll() == []                                   # not repeated while still off
    data["v"] = fake_defender()
    m.poll()
    data["v"] = fake_defender(antivirus=False)
    assert [e["event_type"] for e in m.poll()] == ["defender_protection_off"]


def test_defender_summary_and_unavailable(dmon):
    m, _, data, _, _ = dmon
    m.poll()
    assert m.summary["controlled_folder_access"] == "off" and m.summary["realtime_protection"] is True
    assert summarize({"available": False}) == {"available": False}
    data["v"] = {"available": False}
    assert m.poll() == []


def test_defender_query_is_read_only():
    from agent.defender import QUERY
    lowered = QUERY.lower()
    for forbidden in ("set-mp", "add-mp", "remove-mp", "start-mp", "update-mp", "remove-item", "stop-"):
        assert forbidden not in lowered


# ============================================================ server side
def auth(cred):
    return {"Authorization": f"Bearer {cred}"}


def test_suspect_and_defender_events_create_incidents(app, client, alice):
    from shared.events import new_event
    dev, cred = pair_device(client, "alice@test.local")
    c = app.test_client()
    evs = [new_event("mass_file_change", "critical", "windows_agent", "12 files"),
           new_event("suspect_process", "high", "windows_agent", "Program yang paling dicurigai: evil.exe",
                     details={"suspects": [{"pid": 1, "name": "evil.exe", "reasons": ["holds_files"]}]}),
           new_event("defender_threat_detected", "low", "windows_agent", "Defender: PUA"),
           new_event("defender_protection_off", "high", "windows_agent", "RTP off")]
    r = c.post("/api/v1/agent/events", json={"events": [to_wire(e) for e in evs]}, headers=auth(cred))
    assert len(r.get_json()["accepted"]) == 4
    login(client, "alice@test.local")
    incs = client.get("/api/v1/incidents").get_json()["items"]
    cats = {i["category"]: i for i in incs}
    assert set(cats) == {"ransomware_activity", "malware_detected", "protection_weakened"}
    ransom = client.get(f"/api/v1/incidents/{cats['ransomware_activity']['id']}").get_json()
    assert {e["event_type"] for e in ransom["events"]} == {"mass_file_change", "suspect_process"}
    assert cats["malware_detected"]["severity"] == "medium"


def test_device_page_shows_defender_and_backup_health(app, client, alice):
    dev, cred = pair_device(client, "alice@test.local")
    health = {"uptime_s": 5, "backup": {"files": 3, "versions": 4, "stored_mb": 0.1},
              "defender": {"available": True, "realtime_protection": True, "controlled_folder_access": "off"}}
    assert app.test_client().post("/api/v1/agent/heartbeat", json={"health": health},
                                  headers=auth(cred)).status_code == 200
    login(client, "alice@test.local")
    page = client.get(f"/devices/{dev['id']}").get_data(as_text=True)
    assert "Microsoft Defender (dibaca saja)" in page and "Backup berversi" in page
    assert "realtime_protection" in page and "stored_mb" in page


# ============================================================ runtime wiring
def test_runtime_on_critical_notifies_and_reports_suspects(tmp_path, monkeypatch):
    from agent import runtime as rt_mod
    rt = rt_mod.AgentRuntime.__new__(rt_mod.AgentRuntime)
    q = EventQueue(str(tmp_path / "q.db"))
    rt.queue = q
    rt.backup = VersionedBackup(str(tmp_path / "b"))
    rt.detector = Detector(AgentConfig(), q, Baseline(str(tmp_path / "base.db")))
    rt.notifier = Notifier(runner=Runner(), fallback=None, background=False)
    src = FakeProcs()
    clock = Clock(10_000)
    src.procs = {200: ["evil.exe", None, 0, 9_990.0]}
    rt.suspects = SuspectFinder(source=src, clock=clock)
    rt.suspects.sample()
    clock.t += 6
    src.procs[200][2] = 1_000_000
    import threading
    rt._suspect_lock = threading.Lock()
    rt._last_suspect_scan = -1e9
    started = []
    monkeypatch.setattr(rt_mod.threading, "Thread",
                        lambda target, args=(), daemon=None, **kw: SimpleNamespace(start=lambda: started.append(
                            target(*args))))
    ev = {"event_type": "mass_file_change", "event_uid": "u1", "file_path": str(tmp_path), "details": {}}
    rt.on_critical(ev)
    rt.on_critical(ev)                                      # second within 60 s: no new suspect search
    assert len(started) == 1 and len(rt.notifier.sent) == 1
    sp = [e for e in q.fetch_batch() if e["event_type"] == "suspect_process"]
    assert len(sp) == 1 and sp[0]["details"]["suspects"][0]["name"] == "evil.exe"
    assert "bukan identitas orang" in sp[0]["details"]["note"]
    assert rt.backup.meta("last_critical_at")
    json.dumps(sp[0]["details"])
