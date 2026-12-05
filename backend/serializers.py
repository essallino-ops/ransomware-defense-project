"""JSON representations. Secrets (password/token/credential hashes) are never serialised."""

from flask import current_app

from backend.models import as_utc


def _ts(dt):
    return as_utc(dt).isoformat() if dt else None


def user_json(u):
    return {"id": str(u.id), "email": u.email, "full_name": u.full_name, "role": u.role,
            "is_active": u.is_active, "created_at": _ts(u.created_at), "last_login_at": _ts(u.last_login_at)}


def invitation_json(i):
    return {"id": str(i.id), "email": i.email, "role": i.role, "status": i.status,
            "created_at": _ts(i.created_at), "expires_at": _ts(i.expires_at), "accepted_at": _ts(i.accepted_at),
            "revoked_at": _ts(i.revoked_at)}


def device_json(d):
    return {"id": str(d.id), "name": d.name, "device_type": d.device_type, "owner_id": str(d.owner_id),
            "owner_email": d.owner.email if d.owner else None,
            "agent_version": d.agent_version, "hostname": d.hostname, "os_info": d.os_info,
            "last_seen_at": _ts(d.last_seen_at),
            "online": d.is_online(current_app.config["DEVICE_OFFLINE_AFTER"]),
            "monitoring_status": d.monitoring_status, "credential_status": d.credential_status,
            "pairing_pending": d.pairing_code_hash is not None,
            "health": d.last_health, "created_at": _ts(d.created_at)}


def event_json(e):
    return {"id": str(e.id), "event_uid": str(e.event_uid), "device_id": str(e.device_id),
            "device_name": e.device.name if e.device else None,
            "incident_id": str(e.incident_id) if e.incident_id else None,
            "event_type": e.event_type, "severity": e.severity, "source": e.source, "message": e.message,
            "file_path": e.file_path, "sha256": e.sha256, "src_ip": e.src_ip, "details": e.details,
            "occurred_at": _ts(e.occurred_at), "received_at": _ts(e.received_at)}


def incident_json(i, with_notes=False):
    d = {"id": str(i.id), "device_id": str(i.device_id), "device_name": i.device.name if i.device else None,
         "title": i.title, "category": i.category, "severity": i.severity, "status": i.status,
         "summary": i.summary, "created_at": _ts(i.created_at), "updated_at": _ts(i.updated_at),
         "last_event_at": _ts(i.last_event_at), "resolved_at": _ts(i.resolved_at),
         "automatic": i.created_by_id is None}
    if with_notes:
        d["notes"] = [{"author": n.author.email if n.author else None, "body": n.body, "created_at": _ts(n.created_at)}
                      for n in i.notes]
    return d


def evidence_json(e):
    return {"id": str(e.id), "device_id": str(e.device_id), "event_id": str(e.event_id) if e.event_id else None,
            "incident_id": str(e.incident_id) if e.incident_id else None, "source": e.source,
            "original_filename": e.original_filename, "content_type": e.content_type, "sha256": e.sha256,
            "size_bytes": e.size_bytes, "collected_at": _ts(e.collected_at),
            "collection_metadata": e.collection_metadata, "last_verified_at": _ts(e.last_verified_at),
            "last_verification_ok": e.last_verification_ok}


def audit_json(a):
    return {"id": a.id, "at": _ts(a.at), "actor": a.actor.email if a.actor else None,
            "actor_agent_id": str(a.actor_agent_id) if a.actor_agent_id else None, "action": a.action,
            "target_type": a.target_type, "target_id": a.target_id, "ip_address": a.ip_address,
            "details": a.details}
