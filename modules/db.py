"""
db.py
Lightweight SQLite storage for all security events captured by the system:
- every HTTP request (for traffic/forensic logging)
- WAF detections (blocked malicious requests)
- honeytoken triggers (bait file access)
- threat-intel enrichment results for each source IP

Kept as a separate module so the storage layer can be swapped later
(e.g. for Postgres or Elasticsearch) without touching the Flask routes.
"""

import sqlite3
import os
from datetime import datetime, timezone

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "security_events.db")


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS request_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            method TEXT,
            path TEXT,
            user_agent TEXT,
            query_string TEXT,
            body_snippet TEXT,
            status_code INTEGER,
            flagged_as_malicious INTEGER DEFAULT 0,
            waf_reason TEXT
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS honeytoken_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            user_agent TEXT,
            token_name TEXT,
            method TEXT
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS fim_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            event_type TEXT,
            file_path TEXT,
            detail TEXT
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS ip_enrichment (
            ip_address TEXT PRIMARY KEY,
            country TEXT,
            isp TEXT,
            asn TEXT,
            abuse_score INTEGER,
            is_tor INTEGER DEFAULT 0,
            raw_json TEXT,
            last_checked TEXT
        )
    """)

    conn.commit()
    conn.close()


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def insert_request_log(ip, method, path, user_agent, query_string, body_snippet,
                        status_code, flagged, waf_reason):
    conn = get_connection()
    conn.execute(
        """INSERT INTO request_log
           (timestamp, ip_address, method, path, user_agent, query_string,
            body_snippet, status_code, flagged_as_malicious, waf_reason)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (now_iso(), ip, method, path, user_agent, query_string,
         body_snippet, status_code, int(flagged), waf_reason)
    )
    conn.commit()
    conn.close()


def insert_honeytoken_event(ip, user_agent, token_name, method):
    conn = get_connection()
    conn.execute(
        """INSERT INTO honeytoken_events (timestamp, ip_address, user_agent, token_name, method)
           VALUES (?, ?, ?, ?, ?)""",
        (now_iso(), ip, user_agent, token_name, method)
    )
    conn.commit()
    conn.close()


def upsert_ip_enrichment(ip, country, isp, asn, abuse_score, is_tor, raw_json):
    conn = get_connection()
    conn.execute(
        """INSERT INTO ip_enrichment (ip_address, country, isp, asn, abuse_score, is_tor, raw_json, last_checked)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(ip_address) DO UPDATE SET
             country=excluded.country, isp=excluded.isp, asn=excluded.asn,
             abuse_score=excluded.abuse_score, is_tor=excluded.is_tor,
             raw_json=excluded.raw_json, last_checked=excluded.last_checked""",
        (ip, country, isp, asn, abuse_score, int(is_tor), raw_json, now_iso())
    )
    conn.commit()
    conn.close()


def get_recent_requests(limit=100):
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM request_log ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_recent_honeytoken_events(limit=50):
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM honeytoken_events ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_ip_enrichment(ip):
    conn = get_connection()
    row = conn.execute(
        "SELECT * FROM ip_enrichment WHERE ip_address = ?", (ip,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def insert_fim_event(event_type, file_path, detail):
    conn = get_connection()
    conn.execute(
        "INSERT INTO fim_events (timestamp, event_type, file_path, detail) VALUES (?, ?, ?, ?)",
        (now_iso(), event_type, file_path, detail)
    )
    conn.commit()
    conn.close()


def get_recent_fim_events(limit=50):
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM fim_events ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_stats():
    conn = get_connection()
    total = conn.execute("SELECT COUNT(*) c FROM request_log").fetchone()["c"]
    malicious = conn.execute("SELECT COUNT(*) c FROM request_log WHERE flagged_as_malicious=1").fetchone()["c"]
    honeytoken_hits = conn.execute("SELECT COUNT(*) c FROM honeytoken_events").fetchone()["c"]
    unique_ips = conn.execute("SELECT COUNT(DISTINCT ip_address) c FROM request_log").fetchone()["c"]
    fim_alerts = conn.execute("SELECT COUNT(*) c FROM fim_events WHERE event_type='mass_change_alert'").fetchone()["c"]
    conn.close()
    return {
        "total_requests": total,
        "malicious_requests": malicious,
        "honeytoken_hits": honeytoken_hits,
        "unique_ips": unique_ips,
        "fim_alerts": fim_alerts,
    }
