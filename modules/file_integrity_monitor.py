"""
file_integrity_monitor.py

Watches a target directory (by default simulator/sandbox_target, but in a
real deployment this would be your actual web root or document storage) for
the signature *pattern* of ransomware activity: a burst of file
modifications, renames, or new unfamiliar extensions in a short window.

Detection approach (behavior-based, not signature-based):
  - Track file events in a rolling time window.
  - If more than MASS_CHANGE_THRESHOLD files change within
    MASS_CHANGE_WINDOW_SECONDS, raise a "mass_change_alert".
  - Any file that suddenly gains an unexpected extension (e.g. .locked,
    .encrypted, .crypt, .enc) is flagged individually too.

Run standalone:
    python modules/file_integrity_monitor.py /path/to/watch

Requires: pip install watchdog
"""

import sys
import os
import time
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules import db
from modules.alerts import send_alert

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
except ImportError:
    print("Please install watchdog first: pip install watchdog")
    sys.exit(1)

MASS_CHANGE_WINDOW_SECONDS = 5
MASS_CHANGE_THRESHOLD = 5
SUSPICIOUS_EXTENSIONS = {".locked", ".encrypted", ".crypt", ".enc", ".ransom"}

_lock = threading.Lock()
_recent_events = []  # list of timestamps within the window


def _record_event_and_check(path, event_type):
    now = time.time()
    db.insert_fim_event(event_type, path, "")

    ext = os.path.splitext(path)[1].lower()
    if ext in SUSPICIOUS_EXTENSIONS:
        send_alert(
            "Suspicious file extension detected",
            f"File changed to a known ransomware-style extension: {path}",
        )
        db.insert_fim_event("suspicious_extension", path, ext)

    with _lock:
        _recent_events.append(now)
        window_start = now - MASS_CHANGE_WINDOW_SECONDS
        while _recent_events and _recent_events[0] < window_start:
            _recent_events.pop(0)

        if len(_recent_events) >= MASS_CHANGE_THRESHOLD:
            detection_time = now
            send_alert(
                "MASS FILE CHANGE DETECTED (ransomware-like pattern)",
                f"{len(_recent_events)} file changes within "
                f"{MASS_CHANGE_WINDOW_SECONDS}s window. Directory: {path}",
            )
            db.insert_fim_event(
                "mass_change_alert", path,
                f"{len(_recent_events)} changes in {MASS_CHANGE_WINDOW_SECONDS}s"
            )
            # reset so we don't spam one alert per subsequent file
            _recent_events.clear()


class RansomwarePatternHandler(FileSystemEventHandler):
    def on_modified(self, event):
        if not event.is_directory:
            _record_event_and_check(event.src_path, "modified")

    def on_created(self, event):
        if not event.is_directory:
            _record_event_and_check(event.src_path, "created")

    def on_moved(self, event):
        if not event.is_directory:
            _record_event_and_check(event.dest_path, "renamed")

    def on_deleted(self, event):
        if not event.is_directory:
            _record_event_and_check(event.src_path, "deleted")


def start_monitor(path):
    db.init_db()
    os.makedirs(path, exist_ok=True)
    event_handler = RansomwarePatternHandler()
    observer = Observer()
    observer.schedule(event_handler, path, recursive=True)
    observer.start()
    print(f"[file_integrity_monitor] Watching: {path}")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "simulator", "sandbox_target"
    )
    start_monitor(target)
