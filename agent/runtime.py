"""
agent/runtime.py - wires everything together for `python -m agent run`.

    watchdog observer --> Detector --> EventQueue (SQLite) --> Uploader --> HTTPS --> central API
                                   |-> EvidenceOutbox (ransom notes only)
                                   |-> VersionedBackup (good versions of watched files)
                                   \-> critical events --> Notifier (Windows pop-up)
                                                       \-> SuspectFinder --> `suspect_process` event
    DefenderMonitor (read-only Microsoft Defender status/detections) --> EventQueue

Stop: Ctrl+C, or `python -m agent stop` (creates a STOP file the loop watches).
"""

import hashlib
import json
import os
import shutil
import sqlite3
import threading
import time

from shared.agent_config import device_info, load_config
from shared.queue import EventQueue
from shared.uploader import CredentialRejected, Uploader

from agent import VERSION
from agent.fim import Baseline, Detector, open_shared
from agent.paths import validate_watch_path

STOP_FILE = "STOP"


class EvidenceOutbox:
    """Copies of ransom notes waiting to be uploaded (after their event is acknowledged)."""

    def __init__(self, data_dir):
        self.dir = os.path.join(data_dir, "evidence_outbox")
        os.makedirs(self.dir, exist_ok=True)
        self._lock = threading.Lock()
        self._c = sqlite3.connect(os.path.join(data_dir, "evidence_outbox.db"), check_same_thread=False, timeout=30)
        with self._lock:
            self._c.execute("CREATE TABLE IF NOT EXISTS outbox (event_uid TEXT PRIMARY KEY, file TEXT,"
                            " original_path TEXT, sha256 TEXT, attempts INTEGER DEFAULT 0)")
            self._c.commit()

    def add(self, event_uid, path, sha256):
        dest = os.path.join(self.dir, event_uid + ".bin")
        try:
            with open_shared(path) as src, open(dest, "wb") as out:  # never lock the user's file
                shutil.copyfileobj(src, out)
        except OSError:
            return
        with open(dest, "rb") as f:
            actual = hashlib.sha256(f.read()).hexdigest()
        with self._lock:
            self._c.execute("INSERT OR IGNORE INTO outbox (event_uid, file, original_path, sha256) VALUES (?,?,?,?)",
                            (event_uid, dest, path, actual))
            self._c.commit()

    def pending(self):
        with self._lock:
            return self._c.execute("SELECT event_uid, file, original_path, sha256 FROM outbox WHERE attempts < 10"
                                   ).fetchall()

    def done(self, event_uid, file):
        with self._lock:
            self._c.execute("DELETE FROM outbox WHERE event_uid = ?", (event_uid,))
            self._c.commit()
        try:
            os.remove(file)
        except OSError:
            pass

    def failed(self, event_uid):
        with self._lock:
            self._c.execute("UPDATE outbox SET attempts = attempts + 1 WHERE event_uid = ?", (event_uid,))
            self._c.commit()


def upload_evidence(uploader, outbox, queue_uids):
    """Upload notes whose event has already been acknowledged by the server."""
    sent = 0
    for event_uid, file, original_path, sha in outbox.pending():
        if event_uid in queue_uids:
            continue  # event not yet acknowledged -> server could not link it
        try:
            with open(file, "rb") as f:
                kwargs = {"headers": {"Authorization": f"Bearer {uploader.credential}"},
                          "files": {"file": (os.path.basename(original_path), f)},
                          "data": {"event_uid": event_uid, "sha256": sha, "file_path": original_path},
                          "timeout": 30}
                if uploader.verify_tls is not True:
                    kwargs["verify"] = uploader.verify_tls
                resp = uploader.transport.post(uploader.server_url + "/api/v1/agent/evidence", **kwargs)
        except FileNotFoundError:
            outbox.done(event_uid, file)
            continue
        except Exception:
            outbox.failed(event_uid)
            break  # offline - try again later
        if resp.status_code == 201:
            outbox.done(event_uid, file)
            sent += 1
        else:
            outbox.failed(event_uid)
    return sent


SUSPECT_NOTE = ("Indikator teknis tentang PROGRAM yang aktif saat serangan, bukan identitas orang. "
                "Periksa hash SHA-256 di VirusTotal dan serahkan ke penyidik bila perlu.")


class AgentRuntime:
    def __init__(self, data_dir, transport=None, source="windows_agent"):
        self.data_dir = data_dir
        self.cfg = load_config(data_dir)
        if not self.cfg.paired:
            raise RuntimeError("Agent is not paired yet. Run: python -m agent pair --server URL --code CODE")
        self.queue = EventQueue(os.path.join(data_dir, "event_queue.db"), self.cfg.queue_max_events,
                                self.cfg.queue_retention_days)
        self.baseline = Baseline(os.path.join(data_dir, "baseline.db"))
        self.outbox = EvidenceOutbox(data_dir)
        windows = os.name == "nt" and source == "windows_agent"
        self.backup = self.notifier = self.suspects = self.defender = None
        if self.cfg.backup_enabled:
            from agent.backup import VersionedBackup
            self.backup = VersionedBackup(os.path.join(data_dir, "backups"),
                                          max_file_bytes=self.cfg.backup_max_file_mb * 1024 * 1024,
                                          quota_bytes=self.cfg.backup_quota_mb * 1024 * 1024,
                                          keep_versions=self.cfg.backup_keep_versions,
                                          retention_days=self.cfg.backup_retention_days)
        if windows and self.cfg.notify_enabled:
            from agent.notifier import Notifier
            self.notifier = Notifier(min_interval=self.cfg.notify_min_interval_seconds)
        if windows and self.cfg.suspect_detection:
            from agent.suspects import SuspectFinder
            self.suspects = SuspectFinder()
        self._suspect_lock = threading.Lock()
        self._last_suspect_scan = -1e9
        self.detector = Detector(self.cfg, self.queue, self.baseline, source=source, evidence_sink=self.outbox.add,
                                 backup=self.backup, alert_sink=self.on_critical)
        if windows and self.cfg.defender_enabled:
            from agent.defender import DefenderMonitor
            self.defender = DefenderMonitor(self.queue, os.path.join(data_dir, "defender_state.json"), source=source,
                                            alert_sink=self.on_critical)
        self.uploader = Uploader(self.queue, self.cfg.server_url, self.cfg.credential(), transport=transport,
                                 verify_tls=self.cfg.verify_tls)
        self.stop_event = threading.Event()
        self.started = time.time()
        self.watch_paths = []
        self.observer = None

    # ------------------------------------------------------- critical alerts
    def on_critical(self, event):
        """Called for every critical event: pop-up + (throttled) look for the program behind it."""
        if self.backup is not None:
            self.backup.mark("last_critical_at", time.time())
        if self.notifier is not None:
            self.notifier.alert(event)
        if self.suspects is not None and event.get("event_type") != "defender_threat_detected":
            now = time.monotonic()
            with self._suspect_lock:
                if now - self._last_suspect_scan < 60:
                    return
                self._last_suspect_scan = now
            threading.Thread(target=self._report_suspects, args=(event,), daemon=True).start()

    def _report_suspects(self, event):
        paths = []
        if event.get("file_path"):
            paths.append(event["file_path"])
        paths += [p for p in (event.get("details") or {}).get("sample", []) if isinstance(p, str)]
        try:
            found = self.suspects.find([p for p in paths if os.path.isfile(p)])
        except Exception as e:
            print(f"[agent] suspect search failed: {type(e).__name__}: {e}")
            return
        if not found:
            return
        for r in found:
            r["command_line"] = (r.get("command_line") or "")[:300] or None
            r["path"] = (r.get("path") or "")[:300] or None
        top = found[0]
        self.detector._emit("suspect_process", "high",
                            f"Program yang paling dicurigai: {top['name']} (PID {top['pid']}, "
                            f"alasan: {', '.join(top['reasons'])})",
                            file_path=top.get("path"), sha256=top.get("sha256"),
                            details={"trigger_event_uid": event.get("event_uid"),
                                     "trigger_event_type": event.get("event_type"),
                                     "suspects": found, "note": SUSPECT_NOTE})
        print(f"[agent] suspect_process reported: {[(r['name'], r['pid']) for r in found]}")

    def health(self):
        q = self.queue.stats()
        h = {"uptime_s": int(time.time() - self.started), "watched_folders": len(self.watch_paths),
             "baseline_files": self.baseline.count(), "queued_events": q["queued"],
             "dead_letter": q["dead_letter"], "events_emitted": self.detector.stats["events_emitted"],
             "last_sync": q["last_sync_ok"] or "never"}
        if self.backup is not None:
            try:
                h["backup"] = self.backup.stats()
            except Exception:
                pass
        if self.defender is not None:
            h["defender"] = self.defender.summary
        return {"agent_version": VERSION, **device_info(VERSION), "health": h}

    def _maintenance(self):
        """Background: prune backups once an hour."""
        while not self.stop_event.is_set():
            if self.backup is not None:
                try:
                    self.backup.prune()
                except Exception as e:
                    print(f"[agent] backup prune failed: {type(e).__name__}: {e}")
            self.stop_event.wait(3600)

    def start_monitoring(self):
        from watchdog.observers import Observer
        from agent.watcher import DetectorHandler
        self.watch_paths = []
        for p in self.cfg.watch_paths:
            try:
                self.watch_paths.append(validate_watch_path(p))
            except ValueError as e:
                print(f"[agent] skipping watch path {p!r}: {e}")
        if not self.watch_paths:
            print("[agent] WARNING: no folders to watch. Add one: python -m agent add-path <folder>")
        if self.cfg.create_canary_files:
            self.detector.plant_canaries(self.watch_paths)
        n = self.detector.build_baseline(self.watch_paths)
        print(f"[agent] baseline: {n} files hashed (SHA-256) in {len(self.watch_paths)} folder(s)")
        self.observer = Observer()
        handler = DetectorHandler(self.detector)
        for p in self.watch_paths:
            self.observer.schedule(handler, p, recursive=True)
        self.observer.start()
        self.detector._emit("monitoring_started", "info", f"Agent {VERSION} started monitoring "
                            f"{len(self.watch_paths)} folder(s)", details={"folders": len(self.watch_paths)})

    def run(self):
        stop_file = os.path.join(self.data_dir, STOP_FILE)
        if os.path.exists(stop_file):
            os.remove(stop_file)
        self.start_monitoring()
        up = threading.Thread(target=self.uploader.run_forever, args=(self.stop_event,),
                              kwargs={"heartbeat_interval": self.cfg.heartbeat_seconds, "heartbeat_info": self.health},
                              daemon=True)
        up.start()
        threading.Thread(target=self._maintenance, daemon=True).start()
        if self.suspects is not None:
            threading.Thread(target=self.suspects.run_sampler, args=(self.stop_event,), daemon=True).start()
        if self.defender is not None:
            threading.Thread(target=self.defender.run, args=(self.stop_event,),
                             kwargs={"interval_seconds": max(60, self.cfg.defender_poll_minutes * 60)},
                             daemon=True).start()
        print(f"[agent] running. Device: {self.cfg.device_name or self.cfg.device_id}. Stop with Ctrl+C or "
              f"'python -m agent stop'.")
        try:
            while not self.stop_event.is_set():
                if os.path.exists(stop_file):
                    print("[agent] stop requested")
                    break
                queued = {e["event_uid"] for e in self.queue.fetch_batch(1000)}
                try:
                    upload_evidence(self.uploader, self.outbox, queued)
                except CredentialRejected:
                    pass
                self.stop_event.wait(5)
        except KeyboardInterrupt:
            print("[agent] stopping (Ctrl+C)")
        finally:
            self.stop_event.set()
            if self.observer:
                self.observer.stop()
                self.observer.join(timeout=5)
            up.join(timeout=10)
            print(f"[agent] stopped. {json.dumps(self.queue.stats())}")
