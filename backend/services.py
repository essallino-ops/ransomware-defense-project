"""
backend/services.py
Business logic shared by the HTML dashboard and the JSON API, so both
paths enforce exactly the same rules.
"""

import re
import secrets

from flask import current_app
from sqlalchemy import func

from backend.audit import audit
from backend.evidence_storage import LocalEvidenceStorage
from backend.extensions import db
from backend.models import (
    Agent, Device, DEVICE_TYPES, Evidence, EvidenceAccess, Incident, IncidentNote,
    INCIDENT_STATUSES, Invitation, ROLES, SecurityEvent, SEVERITIES, User, as_utc, utcnow,
)
from backend.security import (
    hash_password, hash_token, make_agent_credential, new_pairing_code, new_token,
    normalise_pairing_code, password_problems, revoke_sessions,
)
from shared.events import SEVERITY_RANK, EventValidationError, validate_event

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")


class ServiceError(Exception):
    def __init__(self, message, code="invalid_request", status=400):
        super().__init__(message)
        self.message, self.code, self.status = message, code, status


def normalise_email(email):
    email = (email or "").strip().lower()
    if len(email) > 254 or not EMAIL_RE.match(email):
        raise ServiceError("Alamat email tidak valid.", "invalid_email")
    return email


# =============================================================== invitations
def create_invitation(email, role, created_by):
    email = normalise_email(email)
    if role not in ROLES:
        raise ServiceError("Role tidak valid.", "invalid_role")
    if db.session.scalar(db.select(User).where(User.email == email)):
        raise ServiceError("Email ini sudah terdaftar.", "email_exists", 409)
    # one pending invitation per email: revoke older pending ones
    for old in db.session.scalars(db.select(Invitation).where(
            Invitation.email == email, Invitation.accepted_at.is_(None), Invitation.revoked_at.is_(None))):
        old.revoked_at = utcnow()
    token = new_token(32)
    inv = Invitation(email=email, role=role, token_hash=hash_token(token), created_by_id=created_by.id,
                     expires_at=utcnow() + current_app.config["INVITATION_TTL"])
    db.session.add(inv)
    db.session.flush()
    audit("invitation.created", "invitation", inv.id, {"email": email, "role": role})
    return inv, token


def find_invitation(token):
    """Return (invitation, problem). problem is None when it can be used."""
    if not token or len(token) > 200:
        return None, "invalid"
    inv = db.session.scalar(db.select(Invitation).where(Invitation.token_hash == hash_token(token)))
    if inv is None:
        return None, "invalid"
    if inv.status != "pending":
        return inv, inv.status
    return inv, None


def accept_invitation(token, full_name, password):
    inv, problem = find_invitation(token)
    if problem:
        raise ServiceError({"invalid": "Undangan tidak valid.", "expired": "Undangan sudah kedaluwarsa.",
                            "revoked": "Undangan sudah dibatalkan.", "accepted": "Undangan sudah dipakai."}[problem],
                           f"invitation_{problem}", 400)
    full_name = (full_name or "").strip()
    if not 1 <= len(full_name) <= 120:
        raise ServiceError("Nama wajib diisi (maks 120 karakter).", "invalid_name")
    problems = password_problems(password, inv.email)
    if problems:
        raise ServiceError(" ".join(problems), "weak_password")
    if db.session.scalar(db.select(User).where(User.email == inv.email)):
        raise ServiceError("Email ini sudah terdaftar.", "email_exists", 409)
    user = User(email=inv.email, full_name=full_name, password_hash=hash_password(password), role=inv.role)
    db.session.add(user)
    db.session.flush()
    # single use: mark accepted in the same transaction
    inv.accepted_at = utcnow()
    inv.accepted_user_id = user.id
    audit("invitation.accepted", "invitation", inv.id, {"email": inv.email}, actor=user)
    return user


def accept_invitation_google(token, google_email, google_sub, full_name):
    """Activate an invitation with a verified Google account instead of a password.
    The Google email must be exactly the invited email."""
    inv, problem = find_invitation(token)
    if problem:
        raise ServiceError({"invalid": "Undangan tidak valid.", "expired": "Undangan sudah kedaluwarsa.",
                            "revoked": "Undangan sudah dibatalkan.", "accepted": "Undangan sudah dipakai."}[problem],
                           f"invitation_{problem}", 400)
    if normalise_email(google_email) != inv.email:
        raise ServiceError(f"Akun Google ({google_email}) tidak sama dengan email yang diundang. "
                           "Pilih akun Google yang benar.", "google_email_mismatch", 403)
    if db.session.scalar(db.select(User).where(User.email == inv.email)):
        raise ServiceError("Email ini sudah terdaftar.", "email_exists", 409)
    if db.session.scalar(db.select(User).where(User.google_sub == google_sub)):
        raise ServiceError("Akun Google ini sudah terhubung ke pengguna lain.", "google_in_use", 409)
    name = (full_name or "").strip()[:120] or inv.email.split("@")[0]
    # Google-only account: the stored hash is of a random secret nobody knows,
    # so password login is impossible for this account.
    user = User(email=inv.email, full_name=name, password_hash=hash_password(secrets.token_urlsafe(32)),
                role=inv.role, google_sub=google_sub)
    db.session.add(user)
    db.session.flush()
    inv.accepted_at = utcnow()
    inv.accepted_user_id = user.id
    audit("invitation.accepted", "invitation", inv.id, {"email": inv.email, "method": "google"}, actor=user)
    return user


def revoke_invitation(inv):
    if inv.status != "pending":
        raise ServiceError("Hanya undangan berstatus pending yang bisa dibatalkan.", "not_pending", 409)
    inv.revoked_at = utcnow()
    audit("invitation.revoked", "invitation", inv.id, {"email": inv.email})


# ===================================================================== users
def update_user(target, actor, role=None, is_active=None):
    if target.id == actor.id and (is_active is False or (role and role != "admin")):
        raise ServiceError("Anda tidak bisa menonaktifkan atau menurunkan role akun sendiri.", "self_lockout", 409)
    changes = {}
    if role is not None:
        if role not in ROLES:
            raise ServiceError("Role tidak valid.", "invalid_role")
        if role != target.role:
            changes["role"] = [target.role, role]
            target.role = role
            revoke_sessions(target)
    if is_active is not None and bool(is_active) != target.is_active:
        changes["is_active"] = [target.is_active, bool(is_active)]
        target.is_active = bool(is_active)
        if not target.is_active:
            revoke_sessions(target)
    if changes:
        audit("user.updated", "user", target.id, changes)
    return changes


def change_password(user, current, new):
    from backend.security import verify_password
    if not verify_password(user, current):
        raise ServiceError("Password saat ini salah.", "wrong_password", 403)
    problems = password_problems(new, user.email)
    if problems:
        raise ServiceError(" ".join(problems), "weak_password")
    user.password_hash = hash_password(new)
    revoke_sessions(user)
    audit("user.password_changed", "user", user.id)


# =================================================================== devices
def _issue_pairing_code(device):
    code = new_pairing_code()
    device.pairing_code_hash = hash_token(normalise_pairing_code(code))
    device.pairing_expires_at = utcnow() + current_app.config["PAIRING_CODE_TTL"]
    return code


def create_device(owner, name, device_type):
    name = (name or "").strip()
    if not 1 <= len(name) <= 100:
        raise ServiceError("Nama perangkat wajib diisi (maks 100 karakter).", "invalid_name")
    if device_type not in DEVICE_TYPES:
        raise ServiceError("Tipe perangkat tidak valid.", "invalid_type")
    if db.session.scalar(db.select(Device).where(Device.owner_id == owner.id, Device.name == name)):
        raise ServiceError("Anda sudah punya perangkat dengan nama ini.", "duplicate_name", 409)
    device = Device(owner_id=owner.id, name=name, device_type=device_type)
    db.session.add(device)
    db.session.flush()
    code = _issue_pairing_code(device)
    audit("device.created", "device", device.id, {"name": name, "type": device_type, "owner": str(owner.id)})
    return device, code


def regenerate_pairing_code(device):
    if device.monitoring_status == "disabled":
        raise ServiceError("Perangkat dinonaktifkan. Aktifkan dulu.", "device_disabled", 409)
    code = _issue_pairing_code(device)
    audit("device.pairing_code_issued", "device", device.id)
    return code


def pair_agent(code, info, ip=None):
    code = normalise_pairing_code(code)
    if not code or len(code) > 32:
        raise ServiceError("Kode aktivasi tidak valid.", "invalid_code", 400)
    device = db.session.scalar(db.select(Device).where(Device.pairing_code_hash == hash_token(code)))
    if device is None or device.pairing_expires_at is None or as_utc(device.pairing_expires_at) <= utcnow():
        raise ServiceError("Kode aktivasi tidak valid atau kedaluwarsa.", "invalid_code", 400)
    if device.monitoring_status == "disabled":
        raise ServiceError("Perangkat dinonaktifkan.", "device_disabled", 403)
    # one-time use: burn the code immediately
    device.pairing_code_hash = None
    device.pairing_expires_at = None
    # a device has exactly one active credential: revoke older ones
    for old in device.agents.filter(Agent.revoked_at.is_(None)):
        old.revoked_at = utcnow()
        old.revoked_reason = "replaced by new pairing"
    agent = Agent(device_id=device.id, credential_hash="pending", agent_version=_clip(info.get("agent_version"), 32))
    db.session.add(agent)
    db.session.flush()
    credential, cred_hash = make_agent_credential(agent.id)
    agent.credential_hash = cred_hash
    device.credential_status = "active"
    device.monitoring_status = "active"
    device.agent_version = agent.agent_version
    device.hostname = _clip(info.get("hostname"), 255)
    device.os_info = _clip(info.get("os"), 255)
    device.last_seen_at = utcnow()
    agent.last_seen_at = utcnow()
    agent.last_ip = ip
    audit("device.paired", "device", device.id, {"agent_id": str(agent.id)}, agent=agent)
    return device, agent, credential


def revoke_device_credentials(device, reason="revoked by user"):
    n = 0
    for agent in device.agents.filter(Agent.revoked_at.is_(None)):
        agent.revoked_at = utcnow()
        agent.revoked_reason = reason[:200]
        n += 1
    device.credential_status = "revoked"
    if device.monitoring_status == "active":
        device.monitoring_status = "pending"
    audit("device.credential_revoked", "device", device.id, {"agents_revoked": n, "reason": reason[:200]})
    return n


def set_device_enabled(device, enabled):
    if enabled:
        device.monitoring_status = "active" if device.credential_status == "active" else "pending"
        audit("device.enabled", "device", device.id)
    else:
        revoke_device_credentials(device, "device disabled")
        device.monitoring_status = "disabled"
        device.pairing_code_hash = None
        audit("device.disabled", "device", device.id)


def record_heartbeat(agent, info, ip=None):
    now = utcnow()
    agent.last_seen_at = now
    agent.last_ip = ip
    dev = agent.device
    dev.last_seen_at = now
    if info.get("agent_version"):
        dev.agent_version = agent.agent_version = _clip(info.get("agent_version"), 32)
    # The agent re-detects these on every heartbeat, so a renamed computer or an OS upgrade
    # (e.g. Windows 10 -> 11) shows up without pairing again. Only non-empty strings are taken.
    if isinstance(info.get("hostname"), str) and info["hostname"].strip():
        dev.hostname = _clip(info["hostname"].strip(), 255)
    if isinstance(info.get("os"), str) and info["os"].strip():
        dev.os_info = _clip(info["os"].strip(), 255)
    health = info.get("health")
    if isinstance(health, dict) and len(str(health)) < 4000:
        dev.last_health = health


def _clip(value, n):
    return str(value)[:n] if value is not None else None


# ==================================================================== events
INCIDENT_RULES = {
    # event_type: (title, category, minimum incident severity)
    "mass_file_change": ("Indikasi ransomware: perubahan file massal", "ransomware_activity", "critical"),
    "ransom_note_detected": ("Indikasi ransomware: catatan tebusan terdeteksi", "ransomware_activity", "critical"),
    "canary_file_modified": ("Indikasi ransomware: file kanari diubah", "ransomware_activity", "critical"),
    "suspicious_extension": ("Ekstensi file mencurigakan (pola ransomware)", "ransomware_activity", "high"),
    "high_entropy_write": ("Penulisan file berentropi tinggi (kemungkinan terenkripsi)", "ransomware_activity", "high"),
    "honeytoken_triggered": ("Honeytoken diakses (indikasi pengintaian)", "reconnaissance", "high"),
    # joins the same ransomware incident: indicators about WHICH PROGRAM was active (not who the person is)
    "suspect_process": ("Program dicurigai sebagai pelaku ransomware", "ransomware_activity", "high"),
    "defender_threat_detected": ("Microsoft Defender mendeteksi ancaman", "malware_detected", "medium"),
    "defender_protection_off": ("Perlindungan Microsoft Defender tidak aktif", "protection_weakened", "high"),
}
CORRELATION_WINDOW_MINUTES = 60


def ingest_events(agent, raw_events, ip=None):
    """Validate, de-duplicate, store and correlate a batch of events.
    Returns the acknowledgement the agent needs to clear its queue."""
    from datetime import timedelta
    device = agent.device
    accepted, duplicates, rejected = [], [], []
    seen_in_batch = set()
    valid = []
    for raw in raw_events:
        uid = raw.get("event_uid") if isinstance(raw, dict) else None
        try:
            ev = validate_event(raw)
        except EventValidationError as e:
            rejected.append({"event_uid": str(uid) if uid else None, "error": str(e)})
            continue
        if ev["event_uid"] in seen_in_batch:
            duplicates.append(ev["event_uid"])
            continue
        seen_in_batch.add(ev["event_uid"])
        valid.append(ev)

    if valid:
        import uuid as _uuid
        uids = [_uuid.UUID(e["event_uid"]) for e in valid]
        existing = {str(u) for u in db.session.scalars(db.select(SecurityEvent.event_uid).where(
            SecurityEvent.device_id == device.id, SecurityEvent.event_uid.in_(uids)))}
        for ev in valid:
            if ev["event_uid"] in existing:
                duplicates.append(ev["event_uid"])
                continue
            row = SecurityEvent(
                event_uid=_uuid.UUID(ev["event_uid"]), device_id=device.id, agent_id=agent.id,
                event_type=ev["event_type"], severity=ev["severity"], source=ev["source"],
                message=ev["message"], file_path=ev["file_path"], sha256=ev["sha256"],
                src_ip=ev["src_ip"], details=ev["details"], occurred_at=ev["occurred_at"],
            )
            db.session.add(row)
            _correlate(row, device, timedelta(minutes=CORRELATION_WINDOW_MINUTES))
            accepted.append(ev["event_uid"])
    now = utcnow()
    agent.last_seen_at = now
    if ip:
        agent.last_ip = ip[:45]
    device.last_seen_at = now
    return {"accepted": accepted, "duplicates": duplicates, "rejected": rejected}


def _correlate(event, device, window):
    rule = INCIDENT_RULES.get(event.event_type)
    if rule is None and event.severity != "critical":
        return None
    title, category, min_sev = rule or (f"Event kritis: {event.event_type}", "critical_event", "critical")
    severity = max(event.severity, min_sev, key=lambda s: SEVERITY_RANK[s])
    db.session.flush()
    since = utcnow() - window
    incident = db.session.scalar(
        db.select(Incident).where(
            Incident.device_id == device.id, Incident.category == category,
            Incident.status.in_(("open", "investigating")), Incident.last_event_at >= since,
        ).order_by(Incident.created_at.desc()).limit(1))
    if incident is None:
        incident = Incident(device_id=device.id, title=title, category=category, severity=severity,
                            summary=event.message, last_event_at=utcnow())
        db.session.add(incident)
        db.session.flush()
        audit("incident.created_automatically", "incident", incident.id,
              {"event_type": event.event_type, "device": str(device.id)})
    else:
        if SEVERITY_RANK[severity] > SEVERITY_RANK[incident.severity]:
            incident.severity = severity
        incident.last_event_at = utcnow()
    event.incident_id = incident.id
    return incident


# ================================================================= incidents
def create_incident(device, title, severity, summary, actor):
    title = (title or "").strip()
    if not 1 <= len(title) <= 200:
        raise ServiceError("Judul insiden wajib diisi (maks 200 karakter).", "invalid_title")
    if severity not in SEVERITIES:
        raise ServiceError("Severity tidak valid.", "invalid_severity")
    inc = Incident(device_id=device.id, title=title, category="manual", severity=severity,
                   summary=(summary or "")[:5000], created_by_id=actor.id, last_event_at=utcnow())
    db.session.add(inc)
    db.session.flush()
    audit("incident.created", "incident", inc.id, {"title": title})
    return inc


def update_incident(inc, actor, status=None, severity=None, note=None):
    changes = {}
    if status is not None and status != inc.status:
        if status not in INCIDENT_STATUSES:
            raise ServiceError("Status tidak valid.", "invalid_status")
        changes["status"] = [inc.status, status]
        inc.status = status
        inc.resolved_at = utcnow() if status in ("resolved", "closed") else None
    if severity is not None and severity != inc.severity:
        if severity not in SEVERITIES:
            raise ServiceError("Severity tidak valid.", "invalid_severity")
        changes["severity"] = [inc.severity, severity]
        inc.severity = severity
    if note:
        note = note.strip()[:5000]
        if note:
            db.session.add(IncidentNote(incident_id=inc.id, author_id=actor.id, body=note))
            changes["note_added"] = True
    if changes:
        audit("incident.updated", "incident", inc.id, changes)
    return changes


# ================================================================== evidence
def evidence_storage():
    return LocalEvidenceStorage(current_app.config["EVIDENCE_STORAGE_DIR"])


def log_evidence_access(evidence, action, result=None, user=None, agent=None, ip=None):
    db.session.add(EvidenceAccess(evidence_id=evidence.id, user_id=user.id if user else None,
                                  agent_id=agent.id if agent else None, action=action, result=result,
                                  ip_address=ip))


def store_evidence(stream, *, device, filename, content_type, source, metadata, user=None, agent=None,
                   event=None, incident=None, claimed_sha256=None, ip=None):
    filename = re.sub(r"[^\w.\- ()]", "_", (filename or "evidence.bin"))[:255] or "evidence.bin"
    max_bytes = current_app.config["MAX_CONTENT_LENGTH"]
    ref, sha, size = evidence_storage().save(stream, max_bytes)
    ev = Evidence(device_id=device.id, event_id=event.id if event else None,
                  incident_id=incident.id if incident else (event.incident_id if event else None),
                  source=source, original_filename=filename, content_type=(content_type or "")[:100] or None,
                  sha256=sha, size_bytes=size, storage_ref=ref,
                  collected_by_user_id=user.id if user else None, collected_by_agent_id=agent.id if agent else None,
                  collection_metadata=metadata or {}, last_verified_at=utcnow(),
                  last_verification_ok=(claimed_sha256 is None or claimed_sha256.lower() == sha))
    db.session.add(ev)
    db.session.flush()
    log_evidence_access(ev, "collected", "hash_match" if ev.last_verification_ok else "hash_mismatch_on_upload",
                        user=user, agent=agent, ip=ip)
    audit("evidence.collected", "evidence", ev.id, {"sha256": sha, "size": size, "source": source},
          actor=user, agent=agent)
    return ev


def verify_evidence(ev, user=None, ip=None):
    storage = evidence_storage()
    if not storage.exists(ev.storage_ref):
        ok, result, actual = False, "file_missing", None
    else:
        actual = storage.sha256(ev.storage_ref)
        ok = actual == ev.sha256
        result = "hash_match" if ok else "hash_mismatch"
    ev.last_verified_at = utcnow()
    ev.last_verification_ok = ok
    log_evidence_access(ev, "verified", result, user=user, ip=ip)
    audit("evidence.verified", "evidence", ev.id, {"result": result}, actor=user)
    return {"ok": ok, "result": result, "expected_sha256": ev.sha256, "actual_sha256": actual}


# ===================================================================== stats
def dashboard_stats(user):
    from backend.authz import scope
    cfg = current_app.config
    cutoff = utcnow() - cfg["DEVICE_OFFLINE_AFTER"]
    dq = scope(db.select(func.count(Device.id)), Device, user)
    total_devices = db.session.scalar(dq)
    online = db.session.scalar(dq.where(Device.last_seen_at >= cutoff, Device.monitoring_status == "active"))
    events_q = scope(db.select(func.count(SecurityEvent.id)), SecurityEvent, user)
    inc_q = scope(db.select(func.count(Incident.id)), Incident, user)
    stats = {
        "total_devices": total_devices,
        "online_devices": online,
        "offline_devices": total_devices - online,
        "security_events": db.session.scalar(events_q),
        "events_24h": db.session.scalar(events_q.where(SecurityEvent.received_at >= utcnow() - _td(hours=24))),
        "open_incidents": db.session.scalar(inc_q.where(Incident.status.in_(("open", "investigating", "contained")))),
        "critical_incidents": db.session.scalar(inc_q.where(
            Incident.severity == "critical", Incident.status.in_(("open", "investigating", "contained")))),
        "evidence_items": db.session.scalar(scope(db.select(func.count(Evidence.id)), Evidence, user)),
    }
    if user.is_admin:
        stats["total_users"] = db.session.scalar(db.select(func.count(User.id)))
        stats["active_users"] = db.session.scalar(db.select(func.count(User.id)).where(User.is_active.is_(True)))
        stats["pending_invitations"] = db.session.scalar(db.select(func.count(Invitation.id)).where(
            Invitation.accepted_at.is_(None), Invitation.revoked_at.is_(None), Invitation.expires_at > utcnow()))
    return stats


def _td(**kw):
    from datetime import timedelta
    return timedelta(**kw)
