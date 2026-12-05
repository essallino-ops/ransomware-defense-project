"""
backend/seed.py - development demo data (never runs in production).

Creates (only if missing): one admin, User A with three devices (two Windows
PCs and a website server), User B with one laptop, and a few realistic
events sent through the real ingestion pipeline (so incidents get created).

Passwords are random and written to data/DEV_CREDENTIALS.txt (git-ignored);
they are never printed.
"""

import os
import secrets
from datetime import timedelta

from backend.config import PROJECT_ROOT
from backend.extensions import db
from backend.models import Device, User, utcnow
from backend.security import hash_password
from backend import services
from shared.events import new_event


def _pw():
    return "Dev-" + secrets.token_urlsafe(12) + "9a"


def seed_demo_data():
    created = []
    creds = {}
    people = [("admin@example.test", "Admin Demo", "admin"),
              ("user.a@example.test", "User A", "user"),
              ("user.b@example.test", "User B", "user")]
    users = {}
    for email, name, role in people:
        u = db.session.scalar(db.select(User).where(User.email == email))
        if u is None:
            pw = _pw()
            u = User(email=email, full_name=name, role=role, password_hash=hash_password(pw))
            db.session.add(u)
            db.session.flush()
            creds[email] = pw
            created.append(email)
        users[email] = u

    plan = [("user.a@example.test", "Laptop Windows", "windows"),
            ("user.a@example.test", "Komputer Windows", "windows"),
            ("user.a@example.test", "Server Website", "server"),
            ("user.b@example.test", "Laptop User B", "windows")]
    for email, name, dtype in plan:
        owner = users[email]
        if db.session.scalar(db.select(Device).where(Device.owner_id == owner.id, Device.name == name)):
            continue
        device, code = services.create_device(owner, name, dtype)
        _, agent, _cred = services.pair_agent(code, {"hostname": name.replace(" ", "-").upper(),
                                                     "os": "Windows 11" if dtype == "windows" else "Linux",
                                                     "agent_version": "1.0.0"})
        now = utcnow()
        if dtype == "windows":
            evs = [new_event("monitoring_started", "info", "windows_agent", "Agent mulai memantau folder yang diizinkan",
                             occurred_at=now - timedelta(minutes=30))]
            if name == "Laptop Windows":
                evs += [new_event("suspicious_extension", "high", "windows_agent",
                                  "File berubah menjadi ekstensi .locked",
                                  file_path=r"C:\RDF-Sandbox\dummy_document_3.txt.locked",
                                  occurred_at=now - timedelta(minutes=5)),
                        new_event("mass_file_change", "critical", "windows_agent",
                                  "15 file berubah dalam 5 detik (pola mirip ransomware)",
                                  details={"files_changed": 15, "window_seconds": 5},
                                  occurred_at=now - timedelta(minutes=4))]
        else:
            evs = [new_event("waf_block", "medium", "server_monitor", "WAF memblokir sql_injection dari 203.0.113.50",
                             src_ip="203.0.113.50", details={"rule": "sql_injection", "path": "/"}),
                   new_event("honeytoken_triggered", "high", "server_monitor",
                             "Honeytoken 'database_backup.sql' diakses dari 203.0.113.50",
                             src_ip="203.0.113.50", details={"token": "database_backup.sql"})]
        services.ingest_events(agent, evs)
        created.append(f"device:{name}")
    db.session.commit()

    if creds:
        path = os.path.join(PROJECT_ROOT, "data", "DEV_CREDENTIALS.txt")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write("# Development-only accounts created by `flask seed-demo`. Do not use in production.\n")
            for email, pw in creds.items():
                f.write(f"{email}\t{pw}\n")
        return f"Created: {', '.join(created)}. Passwords written to data/DEV_CREDENTIALS.txt (git-ignored)."
    return f"Created: {', '.join(created) or 'nothing (already seeded)'}."
