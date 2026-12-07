"""
backend/models.py
Central database schema (PostgreSQL in the cloud; SQLite only for quick
local development and the automated tests). Managed with Alembic
migrations (`flask --app wsgi db upgrade`).

Ownership model:
    users 1 ──< devices 1 ──< agents (credentials)
                      1 ──< security_events >── incidents
                      1 ──< incidents
                      1 ──< evidence >── evidence_access_log
A user can see a row only if it belongs to one of their devices
(admins see everything). This is enforced in backend/authz.py on every
query, not by hiding menu items.
"""

import uuid
from datetime import datetime, timezone

from sqlalchemy import CheckConstraint, Index, UniqueConstraint
from sqlalchemy.types import JSON, Uuid

from backend.extensions import db

ROLES = ("admin", "user")
DEVICE_TYPES = ("windows", "server", "other")
MONITORING_STATUSES = ("pending", "active", "paused", "disabled")
CREDENTIAL_STATUSES = ("none", "active", "revoked")
SEVERITIES = ("info", "low", "medium", "high", "critical")
INCIDENT_STATUSES = ("open", "investigating", "contained", "resolved", "closed")


def utcnow():
    return datetime.now(timezone.utc)


def as_utc(dt):
    """SQLite returns naive datetimes; normalise everything to aware UTC."""
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def as_display_tz(dt, offset_hours=7):
    """Aware datetime converted to the dashboard's display zone (fixed UTC offset)."""
    from datetime import timedelta
    dt = as_utc(dt)
    return dt.astimezone(timezone(timedelta(hours=offset_hours))) if dt else None


def _enum_check(column, values, name):
    vals = ", ".join(f"'{v}'" for v in values)
    return CheckConstraint(f"{column} IN ({vals})", name=name)


TS = db.DateTime(timezone=True)


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(Uuid, primary_key=True, default=uuid.uuid4)
    email = db.Column(db.String(254), nullable=False, unique=True)
    full_name = db.Column(db.String(120), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(16), nullable=False, default="user")
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    session_version = db.Column(db.Integer, nullable=False, default=1)
    failed_logins = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(TS)
    created_at = db.Column(TS, nullable=False, default=utcnow)
    updated_at = db.Column(TS, nullable=False, default=utcnow, onupdate=utcnow)
    last_login_at = db.Column(TS)
    # Google account "sub" (stable ID) once the user has signed in with Google; unique
    google_sub = db.Column(db.String(255), unique=True)

    devices = db.relationship("Device", back_populates="owner", lazy="dynamic")

    __table_args__ = (_enum_check("role", ROLES, "ck_users_role"),)

    @property
    def is_admin(self):
        return self.role == "admin"


class Invitation(db.Model):
    __tablename__ = "invitations"
    id = db.Column(Uuid, primary_key=True, default=uuid.uuid4)
    email = db.Column(db.String(254), nullable=False, index=True)
    role = db.Column(db.String(16), nullable=False, default="user")
    token_hash = db.Column(db.String(64), nullable=False, unique=True)  # sha256 hex; raw token never stored
    created_by_id = db.Column(Uuid, db.ForeignKey("users.id", ondelete="SET NULL"))
    created_at = db.Column(TS, nullable=False, default=utcnow)
    expires_at = db.Column(TS, nullable=False)
    accepted_at = db.Column(TS)
    accepted_user_id = db.Column(Uuid, db.ForeignKey("users.id", ondelete="SET NULL"))
    revoked_at = db.Column(TS)

    created_by = db.relationship("User", foreign_keys=[created_by_id])

    __table_args__ = (_enum_check("role", ROLES, "ck_invitations_role"),)

    @property
    def status(self):
        if self.accepted_at:
            return "accepted"
        if self.revoked_at:
            return "revoked"
        if as_utc(self.expires_at) <= utcnow():
            return "expired"
        return "pending"


class Device(db.Model):
    __tablename__ = "devices"
    id = db.Column(Uuid, primary_key=True, default=uuid.uuid4)
    owner_id = db.Column(Uuid, db.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True)
    name = db.Column(db.String(100), nullable=False)
    device_type = db.Column(db.String(16), nullable=False, default="windows")
    monitoring_status = db.Column(db.String(16), nullable=False, default="pending")
    credential_status = db.Column(db.String(16), nullable=False, default="none")
    agent_version = db.Column(db.String(32))
    hostname = db.Column(db.String(255))
    os_info = db.Column(db.String(255))
    last_seen_at = db.Column(TS)
    last_health = db.Column(JSON)
    # one-time activation (pairing) code; only its hash is stored
    pairing_code_hash = db.Column(db.String(64), unique=True)
    pairing_expires_at = db.Column(TS)
    created_at = db.Column(TS, nullable=False, default=utcnow)
    updated_at = db.Column(TS, nullable=False, default=utcnow, onupdate=utcnow)

    owner = db.relationship("User", back_populates="devices")
    agents = db.relationship("Agent", back_populates="device", lazy="dynamic")

    __table_args__ = (
        UniqueConstraint("owner_id", "name", name="uq_devices_owner_name"),
        _enum_check("device_type", DEVICE_TYPES, "ck_devices_type"),
        _enum_check("monitoring_status", MONITORING_STATUSES, "ck_devices_monitoring"),
        _enum_check("credential_status", CREDENTIAL_STATUSES, "ck_devices_credential"),
    )

    def is_online(self, offline_after):
        return bool(self.last_seen_at) and utcnow() - as_utc(self.last_seen_at) <= offline_after


class Agent(db.Model):
    """An installed agent instance = one unique credential for one device."""
    __tablename__ = "agents"
    id = db.Column(Uuid, primary_key=True, default=uuid.uuid4)
    device_id = db.Column(Uuid, db.ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    credential_hash = db.Column(db.String(64), nullable=False, unique=True)  # sha256 of the secret part
    agent_version = db.Column(db.String(32))
    created_at = db.Column(TS, nullable=False, default=utcnow)
    last_seen_at = db.Column(TS)
    last_ip = db.Column(db.String(45))
    revoked_at = db.Column(TS)
    revoked_reason = db.Column(db.String(200))

    device = db.relationship("Device", back_populates="agents")

    @property
    def is_active(self):
        return self.revoked_at is None


class SecurityEvent(db.Model):
    __tablename__ = "security_events"
    id = db.Column(Uuid, primary_key=True, default=uuid.uuid4)
    event_uid = db.Column(Uuid, nullable=False)  # generated by the agent; used for de-duplication
    device_id = db.Column(Uuid, db.ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    agent_id = db.Column(Uuid, db.ForeignKey("agents.id", ondelete="SET NULL"))
    incident_id = db.Column(Uuid, db.ForeignKey("incidents.id", ondelete="SET NULL"), index=True)
    event_type = db.Column(db.String(64), nullable=False)
    severity = db.Column(db.String(16), nullable=False)
    source = db.Column(db.String(64), nullable=False)
    message = db.Column(db.String(1000), nullable=False)
    file_path = db.Column(db.String(1024))
    sha256 = db.Column(db.String(64))
    src_ip = db.Column(db.String(45))
    details = db.Column(JSON, nullable=False, default=dict)
    occurred_at = db.Column(TS, nullable=False)
    received_at = db.Column(TS, nullable=False, default=utcnow)

    device = db.relationship("Device")
    incident = db.relationship("Incident", back_populates="events")

    __table_args__ = (
        UniqueConstraint("device_id", "event_uid", name="uq_events_device_uid"),
        Index("ix_events_device_occurred", "device_id", "occurred_at"),
        Index("ix_events_severity_received", "severity", "received_at"),
        _enum_check("severity", SEVERITIES, "ck_events_severity"),
    )


class Incident(db.Model):
    __tablename__ = "incidents"
    id = db.Column(Uuid, primary_key=True, default=uuid.uuid4)
    device_id = db.Column(Uuid, db.ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    category = db.Column(db.String(64), nullable=False)
    severity = db.Column(db.String(16), nullable=False)
    status = db.Column(db.String(16), nullable=False, default="open")
    summary = db.Column(db.Text)
    created_by_id = db.Column(Uuid, db.ForeignKey("users.id", ondelete="SET NULL"))  # NULL = automatic
    assigned_to_id = db.Column(Uuid, db.ForeignKey("users.id", ondelete="SET NULL"))
    created_at = db.Column(TS, nullable=False, default=utcnow)
    updated_at = db.Column(TS, nullable=False, default=utcnow, onupdate=utcnow)
    last_event_at = db.Column(TS)
    resolved_at = db.Column(TS)

    device = db.relationship("Device")
    events = db.relationship("SecurityEvent", back_populates="incident", lazy="dynamic")
    notes = db.relationship("IncidentNote", back_populates="incident", order_by="IncidentNote.created_at",
                            cascade="all, delete-orphan")

    __table_args__ = (
        _enum_check("severity", SEVERITIES, "ck_incidents_severity"),
        _enum_check("status", INCIDENT_STATUSES, "ck_incidents_status"),
        Index("ix_incidents_status_severity", "status", "severity"),
    )


class IncidentNote(db.Model):
    __tablename__ = "incident_notes"
    id = db.Column(Uuid, primary_key=True, default=uuid.uuid4)
    incident_id = db.Column(Uuid, db.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    author_id = db.Column(Uuid, db.ForeignKey("users.id", ondelete="SET NULL"))
    body = db.Column(db.Text, nullable=False)
    created_at = db.Column(TS, nullable=False, default=utcnow)

    incident = db.relationship("Incident", back_populates="notes")
    author = db.relationship("User")


class Evidence(db.Model):
    __tablename__ = "evidence"
    id = db.Column(Uuid, primary_key=True, default=uuid.uuid4)
    device_id = db.Column(Uuid, db.ForeignKey("devices.id", ondelete="RESTRICT"), nullable=False, index=True)
    event_id = db.Column(Uuid, db.ForeignKey("security_events.id", ondelete="SET NULL"), index=True)
    incident_id = db.Column(Uuid, db.ForeignKey("incidents.id", ondelete="SET NULL"), index=True)
    source = db.Column(db.String(64), nullable=False)          # agent_upload | manual_upload | ...
    original_filename = db.Column(db.String(255), nullable=False)
    content_type = db.Column(db.String(100))
    sha256 = db.Column(db.String(64), nullable=False, index=True)
    size_bytes = db.Column(db.BigInteger, nullable=False)
    storage_ref = db.Column(db.String(255), nullable=False)    # key inside private storage, never a public URL
    collected_at = db.Column(TS, nullable=False, default=utcnow)
    collected_by_user_id = db.Column(Uuid, db.ForeignKey("users.id", ondelete="SET NULL"))
    collected_by_agent_id = db.Column(Uuid, db.ForeignKey("agents.id", ondelete="SET NULL"))
    collection_metadata = db.Column(JSON, nullable=False, default=dict)
    last_verified_at = db.Column(TS)
    last_verification_ok = db.Column(db.Boolean)

    device = db.relationship("Device")
    event = db.relationship("SecurityEvent")
    incident = db.relationship("Incident")
    collected_by_user = db.relationship("User")
    access_log = db.relationship("EvidenceAccess", back_populates="evidence", order_by="EvidenceAccess.at.desc()",
                                 lazy="dynamic")

    __table_args__ = (CheckConstraint("size_bytes >= 0", name="ck_evidence_size"),)


class EvidenceAccess(db.Model):
    """Chain of custody: every view/download/verify of an evidence item."""
    __tablename__ = "evidence_access_log"
    id = db.Column(db.BigInteger().with_variant(db.Integer, "sqlite"), primary_key=True, autoincrement=True)
    evidence_id = db.Column(Uuid, db.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = db.Column(Uuid, db.ForeignKey("users.id", ondelete="SET NULL"))
    agent_id = db.Column(Uuid, db.ForeignKey("agents.id", ondelete="SET NULL"))
    action = db.Column(db.String(32), nullable=False)  # collected | viewed | downloaded | verified
    result = db.Column(db.String(64))
    ip_address = db.Column(db.String(45))
    at = db.Column(TS, nullable=False, default=utcnow)

    evidence = db.relationship("Evidence", back_populates="access_log")
    user = db.relationship("User")


class AuditLog(db.Model):
    __tablename__ = "audit_logs"
    id = db.Column(db.BigInteger().with_variant(db.Integer, "sqlite"), primary_key=True, autoincrement=True)
    at = db.Column(TS, nullable=False, default=utcnow, index=True)
    actor_user_id = db.Column(Uuid, db.ForeignKey("users.id", ondelete="SET NULL"), index=True)
    actor_agent_id = db.Column(Uuid, db.ForeignKey("agents.id", ondelete="SET NULL"))
    action = db.Column(db.String(64), nullable=False, index=True)
    target_type = db.Column(db.String(32))
    target_id = db.Column(db.String(64))
    ip_address = db.Column(db.String(45))
    details = db.Column(JSON, nullable=False, default=dict)

    actor = db.relationship("User")
