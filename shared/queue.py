"""
shared/queue.py
Local SQLite event queue used by the Windows Agent and the Server Monitor.

Why: monitoring must keep working when the internet (or the central server)
is down. Every event is written here first, with its own unique event_uid.
The uploader sends batches to the central API and an event is deleted from
this queue ONLY after the server acknowledges it (accepted or duplicate).

Safety limits:
  - max_events: hard cap on queue size; when full the oldest low-severity
    events are dropped first (critical/high are kept as long as possible).
  - retention_days: events that could not be delivered for this long are
    moved to the dead-letter table instead of being retried forever.
"""

import json
import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

from shared.events import SEVERITY_RANK, to_wire, validate_event, EventValidationError


def _now():
    return datetime.now(timezone.utc)


class EventQueue:
    def __init__(self, path, max_events=50_000, retention_days=30):
        self.path = path
        self.max_events = max_events
        self.retention = timedelta(days=retention_days)
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, timeout=30, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            c = self._conn
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
            c.executescript("""
                CREATE TABLE IF NOT EXISTS queue (
                    event_uid TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    severity_rank INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at TEXT NOT NULL,
                    last_error TEXT
                );
                CREATE INDEX IF NOT EXISTS ix_queue_next ON queue(next_attempt_at);
                CREATE TABLE IF NOT EXISTS dead_letter (
                    event_uid TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    reason TEXT,
                    moved_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS kv (
                    key TEXT PRIMARY KEY,
                    value TEXT
                );
            """)
            c.commit()

    # ---------------------------------------------------------------- write
    def enqueue(self, event):
        """Validate and store an event. Returns True if newly queued."""
        ev = validate_event(event)
        now = _now().isoformat(timespec="microseconds")
        with self._lock:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO queue (event_uid, payload, severity_rank, created_at, next_attempt_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (ev["event_uid"], json.dumps(to_wire(ev)), SEVERITY_RANK[ev["severity"]], now, now),
            )
            self._conn.commit()
            inserted = cur.rowcount == 1
        if inserted:
            self.enforce_limits()
        return inserted

    def enforce_limits(self):
        with self._lock:
            c = self._conn
            cutoff = (_now() - self.retention).isoformat(timespec="microseconds")
            c.execute(
                "INSERT OR REPLACE INTO dead_letter (event_uid, payload, reason, moved_at)"
                " SELECT event_uid, payload, 'retention_expired', ? FROM queue WHERE created_at < ?",
                (_now().isoformat(timespec="microseconds"), cutoff),
            )
            c.execute("DELETE FROM queue WHERE created_at < ?", (cutoff,))
            n = c.execute("SELECT COUNT(*) FROM queue").fetchone()[0]
            overflow = n - self.max_events
            if overflow > 0:
                c.execute(
                    "DELETE FROM queue WHERE event_uid IN ("
                    " SELECT event_uid FROM queue ORDER BY severity_rank ASC, created_at ASC LIMIT ?)",
                    (overflow,),
                )
                self._kv_incr(c, "dropped_overflow", overflow)
            c.commit()

    # ----------------------------------------------------------------- read
    def fetch_batch(self, limit=100):
        now = _now().isoformat(timespec="microseconds")
        with self._lock:
            rows = self._conn.execute(
                "SELECT event_uid, payload FROM queue WHERE next_attempt_at <= ?"
                " ORDER BY severity_rank DESC, created_at ASC LIMIT ?",
                (now, limit),
            ).fetchall()
        return [json.loads(r["payload"]) for r in rows]

    def ack(self, uids):
        """Remove events the server acknowledged (accepted or duplicate)."""
        if not uids:
            return 0
        with self._lock:
            cur = self._conn.executemany("DELETE FROM queue WHERE event_uid = ?", [(u,) for u in uids])
            self._conn.commit()
            return cur.rowcount

    def mark_retry(self, uids, delay_seconds, error):
        when = (_now() + timedelta(seconds=delay_seconds)).isoformat(timespec="microseconds")
        with self._lock:
            self._conn.executemany(
                "UPDATE queue SET attempts = attempts + 1, next_attempt_at = ?, last_error = ? WHERE event_uid = ?",
                [(when, str(error)[:500], u) for u in uids],
            )
            self._conn.commit()

    def dead_letter(self, uid, reason):
        with self._lock:
            row = self._conn.execute("SELECT payload FROM queue WHERE event_uid = ?", (uid,)).fetchone()
            if row:
                self._conn.execute(
                    "INSERT OR REPLACE INTO dead_letter (event_uid, payload, reason, moved_at) VALUES (?, ?, ?, ?)",
                    (uid, row["payload"], str(reason)[:500], _now().isoformat(timespec="microseconds")),
                )
                self._conn.execute("DELETE FROM queue WHERE event_uid = ?", (uid,))
                self._conn.commit()

    def stats(self):
        with self._lock:
            c = self._conn
            return {
                "queued": c.execute("SELECT COUNT(*) FROM queue").fetchone()[0],
                "dead_letter": c.execute("SELECT COUNT(*) FROM dead_letter").fetchone()[0],
                "dropped_overflow": int(self._kv_get(c, "dropped_overflow") or 0),
                "last_sync_ok": self._kv_get(c, "last_sync_ok"),
                "last_sync_status": self._kv_get(c, "last_sync_status"),
            }

    # ------------------------------------------------------------------- kv
    def set_state(self, key, value):
        with self._lock:
            self._conn.execute("INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)", (key, str(value)))
            self._conn.commit()

    def get_state(self, key):
        with self._lock:
            return self._kv_get(self._conn, key)

    @staticmethod
    def _kv_get(c, key):
        row = c.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def _kv_incr(self, c, key, n):
        cur = int(self._kv_get(c, key) or 0)
        c.execute("INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)", (key, str(cur + n)))

    def close(self):
        with self._lock:
            self._conn.close()


__all__ = ["EventQueue", "EventValidationError"]
