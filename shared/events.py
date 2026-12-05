"""
shared/events.py
Event schema shared by the Windows Agent, the Server Monitor and the
central API, so all three agree on what a valid security event looks like.

The central API re-validates everything (never trust the client), but the
agents use the same rules so bad events are caught before they are queued.
"""

import ipaddress
import json
import re
import uuid
from datetime import datetime, timedelta, timezone

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

_NAME_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

MAX_MESSAGE_LEN = 1000
MAX_PATH_LEN = 1024
MAX_DETAILS_BYTES = 8 * 1024
MAX_FUTURE_SKEW = timedelta(minutes=10)
MAX_EVENT_AGE = timedelta(days=365)


class EventValidationError(ValueError):
    pass


def utcnow():
    return datetime.now(timezone.utc)


def parse_ts(value):
    """Parse an ISO-8601 timestamp; naive values are rejected (ambiguous)."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as e:
            raise EventValidationError("occurred_at is not a valid ISO-8601 timestamp") from e
    else:
        raise EventValidationError("occurred_at must be a string")
    if dt.tzinfo is None:
        raise EventValidationError("occurred_at must include a timezone")
    return dt.astimezone(timezone.utc)


def new_event(event_type, severity, source, message, *, file_path=None,
              sha256=None, src_ip=None, details=None, occurred_at=None):
    """Build an event dict (used by agents). Validates before returning."""
    ev = {
        "event_uid": str(uuid.uuid4()),
        "event_type": event_type,
        "severity": severity,
        "source": source,
        "occurred_at": (occurred_at or utcnow()).isoformat(),
        "message": message,
        "file_path": file_path,
        "sha256": sha256,
        "src_ip": src_ip,
        "details": details or {},
    }
    return validate_event(ev)


def validate_event(raw, now=None):
    """Return a cleaned copy of the event or raise EventValidationError."""
    if not isinstance(raw, dict):
        raise EventValidationError("event must be an object")
    now = now or utcnow()
    out = {}

    try:
        out["event_uid"] = str(uuid.UUID(str(raw.get("event_uid"))))
    except (ValueError, TypeError) as e:
        raise EventValidationError("event_uid must be a UUID") from e

    for key in ("event_type", "source"):
        val = raw.get(key)
        if not isinstance(val, str) or not _NAME_RE.match(val):
            raise EventValidationError(f"{key} must match [a-z0-9_]{{1,64}}")
        out[key] = val

    sev = raw.get("severity")
    if sev not in SEVERITIES:
        raise EventValidationError(f"severity must be one of {', '.join(SEVERITIES)}")
    out["severity"] = sev

    ts = parse_ts(raw.get("occurred_at"))
    if ts > now + MAX_FUTURE_SKEW:
        raise EventValidationError("occurred_at is too far in the future")
    if ts < now - MAX_EVENT_AGE:
        raise EventValidationError("occurred_at is too old")
    out["occurred_at"] = ts

    msg = raw.get("message")
    if not isinstance(msg, str) or not msg.strip():
        raise EventValidationError("message is required")
    out["message"] = msg[:MAX_MESSAGE_LEN]

    fp = raw.get("file_path")
    if fp is not None:
        if not isinstance(fp, str) or len(fp) > MAX_PATH_LEN:
            raise EventValidationError("file_path must be a string <= 1024 chars")
    out["file_path"] = fp

    sha = raw.get("sha256")
    if sha is not None:
        if not isinstance(sha, str) or not _SHA256_RE.match(sha.lower()):
            raise EventValidationError("sha256 must be 64 hex characters")
        sha = sha.lower()
    out["sha256"] = sha

    ip = raw.get("src_ip")
    if ip is not None:
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError as e:
            raise EventValidationError("src_ip is not a valid IP address") from e
    out["src_ip"] = ip

    details = raw.get("details") or {}
    if not isinstance(details, dict):
        raise EventValidationError("details must be an object")
    if len(json.dumps(details, default=str)) > MAX_DETAILS_BYTES:
        raise EventValidationError("details is larger than 8 KB")
    out["details"] = details
    return out


def to_wire(ev):
    """JSON-serialisable form of a validated event."""
    d = dict(ev)
    if isinstance(d.get("occurred_at"), datetime):
        d["occurred_at"] = d["occurred_at"].isoformat()
    return d
