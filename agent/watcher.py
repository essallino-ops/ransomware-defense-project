"""agent/watcher.py - bridges watchdog notifications to the Detector."""

from watchdog.events import FileSystemEventHandler


class DetectorHandler(FileSystemEventHandler):
    def __init__(self, detector):
        self.detector = detector

    def _safe(self, *args):
        try:
            self.detector.handle(*args)
        except Exception as e:  # never let one bad file stop monitoring
            print(f"[agent] error handling {args[1]!r}: {type(e).__name__}: {e}")

    def on_created(self, event):
        if not event.is_directory:
            self._safe("created", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._safe("modified", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._safe("deleted", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._safe("moved", event.src_path, event.dest_path)
