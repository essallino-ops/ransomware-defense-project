"""
server_monitor/storage.py
Local forensic web-request log for the protected site (SQLite, WAL mode).

Only security-relevant data is stored, already redacted (see redaction.py).
Security events are NOT stored here: they go to the shared EventQueue and
are synchronised to the central platform.
"""

import json
import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone


def _now():
    return datetime.now(timezone.utc).isoformat()


class RequestLogStore:
    def __init__(self, path, retention_days=30):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.retention_days = retention_days
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, timeout=30, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript("""
                CREATE TABLE IF NOT EXISTS request_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    method TEXT,
                    path TEXT,
                    user_agent TEXT,
                    query_string TEXT,
                    body_excerpt TEXT,
                    body_length INTEGER,
                    status_code INTEGER,
                    flagged_as_malicious INTEGER DEFAULT 0,
                    waf_reason TEXT,
                    duration_ms INTEGER
                );
                CREATE INDEX IF NOT EXISTS ix_request_log_ts ON request_log(timestamp);
                CREATE TABLE IF NOT EXISTS ip_enrichment (
                    ip_address TEXT PRIMARY KEY,
                    data TEXT,
                    last_checked TEXT
                );
            """)
            self._conn.commit()

    def log_request(self, **row):
        row.setdefault("timestamp", _now())
        cols = ", ".join(row)
        marks = ", ".join("?" for _ in row)
        with self._lock:
            self._conn.execute(f"INSERT INTO request_log ({cols}) VALUES ({marks})", tuple(row.values()))
            self._conn.commit()

    def save_enrichment(self, ip, data):
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO ip_enrichment (ip_address, data, last_checked) VALUES (?, ?, ?)",
                (ip, json.dumps(data), _now()),
            )
            self._conn.commit()

    def recent(self, limit=100):
        with self._lock:
            rows = self._conn.execute("SELECT * FROM request_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def stats(self):
        with self._lock:
            c = self._conn
            return {
                "total_requests": c.execute("SELECT COUNT(*) FROM request_log").fetchone()[0],
                "malicious_requests": c.execute(
                    "SELECT COUNT(*) FROM request_log WHERE flagged_as_malicious=1").fetchone()[0],
                "unique_ips": c.execute("SELECT COUNT(DISTINCT ip_address) FROM request_log").fetchone()[0],
            }

    def purge_old(self):
        cutoff = (datetime.now(timezone.utc) - timedelta(days=self.retention_days)).isoformat()
        with self._lock:
            n = self._conn.execute("DELETE FROM request_log WHERE timestamp < ?", (cutoff,)).rowcount
            self._conn.commit()
        return n
