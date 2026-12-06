"""
agent/fim.py - File Integrity Monitoring & ransomware-behaviour detection.

Pure detection logic (no watchdog import) so it can be unit-tested
deterministically. The watcher feeds it file-system events.

What it looks for (behavioural indicators, not signatures):
  * file content really changed (SHA-256 differs from the baseline) - a
    plain "modified" notification with identical content is ignored, which
    removes the false positives of the original monitor (audit B4)
  * mass change: N different files changed within a short window
  * new ransomware-style extension (.locked, .encrypted, .crypt, ...)
  * ransom-note-like file names (README_RESTORE_FILES.txt, HOW_TO_DECRYPT...)
  * canary (decoy) files created by the agent being modified/renamed/deleted
  * a previously low-entropy file rewritten with near-random (encrypted-looking)
    content

Privacy: events contain file paths, sizes and hashes - never file contents.
The only content ever collected is a small ransom note (attacker-written).
"""

import hashlib
import math
import os
import re
import sqlite3
import threading
import time
from collections import deque

from shared.events import new_event

SUSPICIOUS_EXTENSIONS = {".locked", ".encrypted", ".crypt", ".crypted", ".enc", ".ransom", ".lock",
                         ".locky", ".cerber", ".wncry", ".wcry", ".crypz", ".zepto", ".odin", ".pay2key"}
RANSOM_NOTE_RE = re.compile(
    r"(readme[_\- ]?(restore|decrypt|recover)|how[_\- ]?to[_\- ]?(decrypt|recover|restore)|"
    r"decrypt[_\- ]?(instructions|files)|restore[_\- ]?(my[_\- ]?)?files|your[_\- ]?files[_\- ]?are[_\- ]?encrypted|"
    r"!+readme!+|recovery[_\- ]?instructions)", re.I)
# formats that are legitimately high-entropy (compressed/encoded)
HIGH_ENTROPY_OK = {".zip", ".7z", ".rar", ".gz", ".bz2", ".xz", ".jpg", ".jpeg", ".png", ".gif", ".webp",
                   ".mp3", ".mp4", ".mkv", ".avi", ".mov", ".pdf", ".docx", ".xlsx", ".pptx", ".jar", ".apk",
                   ".msi", ".exe", ".dll", ".cab", ".iso", ".woff", ".woff2"}
CANARY_PREFIX = "~rdf_canary_"
CANARY_TEXT = ("This is a decoy (canary) file created by the Ransomware Defense agent.\n"
               "Do not edit, rename or delete it. Changes to it are reported as a possible ransomware attack.\n")
ENTROPY_SAMPLE = 64 * 1024


def shannon_entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def open_shared(path):
    """Open a file read-only WITHOUT blocking other programs.

    Python's open() on Windows denies FILE_SHARE_DELETE, so while the agent
    hashes a file the user's own applications could not rename or delete it
    ("file is being used by another process"). A monitoring tool must never do
    that, so on Windows the file is opened with read/write/delete sharing."""
    if os.name != "nt":
        return open(path, "rb")
    import ctypes
    import msvcrt
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k32.CreateFileW.restype = wintypes.HANDLE
    GENERIC_READ, SHARE_ALL, OPEN_EXISTING, NORMAL = 0x80000000, 0x1 | 0x2 | 0x4, 3, 0x80
    h = k32.CreateFileW(path, GENERIC_READ, SHARE_ALL, None, OPEN_EXISTING, NORMAL, None)
    if h in (None, wintypes.HANDLE(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY)
    except OSError:
        k32.CloseHandle(h)
        raise
    return os.fdopen(fd, "rb")


def file_digest(path, max_bytes):
    """(sha256, size, entropy_of_first_64KB) or None if unreadable/too big."""
    try:
        size = os.path.getsize(path)
        if size > max_bytes:
            return None, size, None
        sha = hashlib.sha256()
        sample = b""
        with open_shared(path) as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                if len(sample) < ENTROPY_SAMPLE:
                    sample += chunk[:ENTROPY_SAMPLE - len(sample)]
                sha.update(chunk)
        return sha.hexdigest(), size, round(shannon_entropy(sample), 3)
    except (OSError, PermissionError):
        return None


class Baseline:
    """Known-good state of every watched file (SQLite, in the agent data dir)."""

    def __init__(self, path):
        self._lock = threading.Lock()
        self._c = sqlite3.connect(path, timeout=30, check_same_thread=False)
        with self._lock:
            self._c.execute("PRAGMA journal_mode=WAL")
            self._c.execute("CREATE TABLE IF NOT EXISTS baseline (path TEXT PRIMARY KEY, sha256 TEXT, size INTEGER,"
                            " entropy REAL, updated_at REAL)")
            self._c.commit()

    def get(self, path):
        with self._lock:
            r = self._c.execute("SELECT sha256, size, entropy FROM baseline WHERE path = ?", (path,)).fetchone()
        return {"sha256": r[0], "size": r[1], "entropy": r[2]} if r else None

    def put(self, path, sha, size, entropy):
        with self._lock:
            self._c.execute("INSERT OR REPLACE INTO baseline VALUES (?, ?, ?, ?, ?)",
                            (path, sha, size, entropy, time.time()))
            self._c.commit()

    def delete(self, path):
        with self._lock:
            self._c.execute("DELETE FROM baseline WHERE path = ?", (path,))
            self._c.commit()

    def count(self):
        with self._lock:
            return self._c.execute("SELECT COUNT(*) FROM baseline").fetchone()[0]


class Detector:
    def __init__(self, cfg, queue, baseline, source="windows_agent", evidence_sink=None, clock=time.monotonic,
                 backup=None, alert_sink=None):
        self.cfg = cfg
        self.backup = backup              # VersionedBackup: good versions are copied here
        self.alert_sink = alert_sink      # callable(event) for critical events (notifications, suspects)
        self.queue = queue
        self.baseline = baseline
        self.source = source
        self.evidence_sink = evidence_sink  # callable(event_uid, path, sha256) for ransom notes
        self.clock = clock
        self._lock = threading.Lock()
        self._recent = deque()            # (t, path) of real content changes
        self._last_mass_alert = -1e9
        self._info_budget = deque()       # timestamps of info events, rate-limited
        self.stats = {"events_emitted": 0, "changes_seen": 0, "info_suppressed": 0}

    # ------------------------------------------------------------ helpers
    def _emit(self, event_type, severity, message, **kw):
        if severity == "info":
            now = self.clock()
            while self._info_budget and now - self._info_budget[0] > 60:
                self._info_budget.popleft()
            if len(self._info_budget) >= 120:  # max 120 info events/minute
                self.stats["info_suppressed"] += 1
                return None
            self._info_budget.append(now)
        ev = new_event(event_type, severity, self.source, message, **kw)
        self.queue.enqueue(ev)
        self.stats["events_emitted"] += 1
        if severity == "critical" and self.alert_sink:
            try:
                self.alert_sink(ev)
            except Exception as e:  # an alert problem must never stop detection
                print(f"[agent] alert handler error: {type(e).__name__}: {e}")
        return ev

    def looks_malicious(self, path, entropy):
        """Content we must never treat as a good version (encrypted-looking, ransom note, decoy)."""
        name = os.path.basename(path)
        ext = os.path.splitext(name)[1].lower()
        return (self.is_canary(path) or ext in SUSPICIOUS_EXTENSIONS or bool(RANSOM_NOTE_RE.search(name))
                or (entropy is not None and entropy >= self.cfg.entropy_threshold and ext not in HIGH_ENTROPY_OK))

    def _backup(self, path, sha, entropy):
        if self.backup is not None and not self.looks_malicious(path, entropy):
            try:
                self.backup.capture(path, expected_sha=sha)
            except Exception as e:
                print(f"[agent] backup error for {path!r}: {type(e).__name__}: {e}")

    @staticmethod
    def is_canary(path):
        return os.path.basename(path).lower().startswith(CANARY_PREFIX)

    # ---------------------------------------------------------- baseline
    def build_baseline(self, roots):
        n = 0
        for root in roots:
            for dirpath, _dirs, files in os.walk(root):
                for name in files:
                    p = os.path.join(dirpath, name)
                    d = file_digest(p, self.cfg.max_hash_bytes)
                    if d and d[0]:
                        self.baseline.put(p, *d)
                        self._backup(p, d[0], d[2])
                        n += 1
        return n

    def plant_canaries(self, roots):
        planted = []
        for root in roots:
            p = os.path.join(root, f"{CANARY_PREFIX}do_not_touch.txt")
            if not os.path.exists(p):
                with open(p, "w", encoding="utf-8") as f:
                    f.write(CANARY_TEXT)
            d = file_digest(p, self.cfg.max_hash_bytes)
            if d and d[0]:
                self.baseline.put(p, *d)
            planted.append(p)
        return planted

    # ------------------------------------------------------------ events
    def handle(self, kind, path, dest_path=None):
        """kind: created | modified | deleted | moved"""
        now = self.clock()
        target = dest_path if kind == "moved" else path
        if os.path.basename(target).lower().endswith((".tmp", ".part")) or os.path.basename(target).startswith("~$"):
            return  # editor temp files
        # Duplicate OS notifications for one save are harmless: the content hash
        # is unchanged the second time, so no event is produced.
        if self.is_canary(path) or (dest_path and self.is_canary(dest_path)):
            self._emit("canary_file_modified", "critical",
                       f"Decoy (canary) file was {kind}: {os.path.basename(path)}",
                       file_path=target[:1024], details={"action": kind, "original_path": path[:1024]})
            self._count_change(target, now)
            return

        old = self.baseline.get(path)
        changed = False
        details = {"action": kind}
        sha = None
        if kind == "deleted":
            if old is not None:
                self.baseline.delete(path)
                changed = True
                details["previous_sha256"] = old["sha256"]
                self._emit("file_deleted", "info", f"File deleted: {os.path.basename(path)}",
                           file_path=path[:1024], details=details)
        else:
            if kind == "moved":
                self.baseline.delete(path)
            d = file_digest(target, self.cfg.max_hash_bytes)
            if d is None:
                return
            sha, size, entropy = d
            if sha is None:  # too large to hash
                return
            prev = old if kind == "moved" else self.baseline.get(target)
            if prev is None or prev["sha256"] != sha or kind == "moved":
                changed = True
                self.baseline.put(target, sha, size, entropy)
                details.update({"size": size, "entropy": entropy})
                if prev:
                    details["previous_sha256"] = prev["sha256"]
                if kind == "moved":
                    details["renamed_from"] = path[:1024]
                ev_type = {"created": "file_created", "modified": "file_modified", "moved": "file_renamed"}[kind]
                self._emit(ev_type, "info", f"File {ev_type.split('_')[1]}: {os.path.basename(target)}",
                           file_path=target[:1024], sha256=sha, details=details)
                self._check_indicators(kind, path, target, sha, size, entropy, prev)
                self._backup(target, sha, entropy)
        if changed:
            self._count_change(target, now)

    def _check_indicators(self, kind, src, target, sha, size, entropy, prev):
        name = os.path.basename(target)
        ext = os.path.splitext(name)[1].lower()
        if ext in SUSPICIOUS_EXTENSIONS:
            self._emit("suspicious_extension", "high", f"File now has ransomware-style extension '{ext}': {name}",
                       file_path=target[:1024], sha256=sha, details={"extension": ext, "renamed_from": src[:1024]
                                                                      if kind == "moved" else None})
        if RANSOM_NOTE_RE.search(name):
            ev = self._emit("ransom_note_detected", "critical", f"Ransom-note-like file appeared: {name}",
                            file_path=target[:1024], sha256=sha, details={"size": size})
            if ev and self.evidence_sink and self.cfg.collect_ransom_notes and size <= self.cfg.ransom_note_max_bytes:
                self.evidence_sink(ev["event_uid"], target, sha)
        if (entropy is not None and entropy >= self.cfg.entropy_threshold and ext not in HIGH_ENTROPY_OK
                and size >= 512 and (prev is None or prev.get("entropy") is None
                                     or prev["entropy"] < self.cfg.entropy_threshold - 1.0)):
            if prev is not None or ext in SUSPICIOUS_EXTENSIONS:
                self._emit("high_entropy_write", "high",
                           f"File rewritten with encrypted-looking content (entropy {entropy}/8): {name}",
                           file_path=target[:1024], sha256=sha,
                           details={"entropy": entropy, "previous_entropy": prev.get("entropy") if prev else None})

    def _count_change(self, path, now):
        with self._lock:
            self.stats["changes_seen"] += 1
            self._recent.append((now, path))
            window = self.cfg.mass_change_window_seconds
            while self._recent and now - self._recent[0][0] > window:
                self._recent.popleft()
            distinct = {p for _, p in self._recent}
            fire = (len(distinct) >= self.cfg.mass_change_threshold and now - self._last_mass_alert > 60)
            if fire:
                self._last_mass_alert = now
                sample = sorted(distinct)[:10]
                self._recent.clear()
        if fire:
            folder = os.path.dirname(path)
            self._emit("mass_file_change", "critical",
                       f"{len(distinct)} files changed within {window}s (ransomware-like pattern) in {folder}",
                       file_path=folder[:1024],
                       details={"files_changed": len(distinct), "window_seconds": window, "sample": sample})
