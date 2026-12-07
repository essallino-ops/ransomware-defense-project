"""
backend/api_v1.py - versioned JSON API (/api/v1).

Two kinds of callers:
  * people (dashboard / scripts): session cookie + CSRF header (X-CSRFToken)
  * agents (Windows Agent, Server Monitor): `Authorization: Bearer <credential>`
    - no cookies, CSRF-exempt, every request re-checks the credential

Errors always look like: {"error": {"code": "...", "message": "..."}}
"""

from flask import Blueprint, current_app, g, jsonify, request, send_file
from flask_wtf.csrf import generate_csrf
from sqlalchemy.exc import IntegrityError

from backend import serializers as S
from backend.audit import audit
from backend.authz import get_scoped_or_404, parse_uuid_or_404, scope
from backend.extensions import csrf, db, limiter
from backend.models import (
    AuditLog, Device, as_utc, Evidence, Incident, Invitation, SecurityEvent, SEVERITIES, User,
)
from backend.security import (
    agent_required, api_admin_required, api_error, api_login_required, is_locked, login_user,
    logout_user, register_failed_login, revoke_sessions, verify_password,
)
from backend import services
from backend.services import ServiceError

bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")


@bp.errorhandler(ServiceError)
def _service_error(e):
    db.session.rollback()
    return api_error(e.status, e.code, e.message)


def body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ServiceError("Request body must be a JSON object.", "invalid_json")
    return data


def paginate(query, serializer):
    try:
        page = max(1, int(request.args.get("page", 1)))
        per_page = min(100, max(1, int(request.args.get("per_page", 25))))
    except ValueError:
        raise ServiceError("page/per_page must be integers.", "invalid_pagination")
    total = db.session.scalar(db.select(db.func.count()).select_from(query.order_by(None).subquery()))
    rows = db.session.scalars(query.limit(per_page).offset((page - 1) * per_page)).all()
    return jsonify({"items": [serializer(r) for r in rows], "page": page, "per_page": per_page, "total": total})


# ============================================================== auth
@bp.get("/auth/csrf")
def auth_csrf():
    return jsonify({"csrf_token": generate_csrf()})


@bp.post("/auth/login")
@limiter.limit("10 per minute")
def auth_login():
    data = body()
    email = (data.get("email") or "").strip().lower()
    user = db.session.scalar(db.select(User).where(User.email == email)) if email else None
    if user is not None and is_locked(user):
        return api_error(429, "account_locked", "Too many failed attempts. Try again later.")
    if not verify_password(user, data.get("password")) or not user.is_active:
        register_failed_login(user)
        audit("auth.login_failed", "user", user.id if user else None, {"email": email[:254]}, actor=user)
        db.session.commit()
        return api_error(401, "invalid_login", "Invalid email or password")
    login_user(user)
    audit("auth.login", "user", user.id, actor=user)
    db.session.commit()
    return jsonify({"user": S.user_json(user), "csrf_token": generate_csrf()})


@bp.post("/auth/logout")
@api_login_required
def auth_logout():
    audit("auth.logout", "user", g.user.id)
    db.session.commit()
    logout_user()
    return jsonify({"ok": True})


@bp.get("/auth/me")
@api_login_required
def auth_me():
    return jsonify({"user": S.user_json(g.user)})


# ======================================================== invitations
@bp.get("/invitations")
@api_admin_required
def invitations_list():
    q = db.select(Invitation).order_by(Invitation.created_at.desc())
    return paginate(q, S.invitation_json)


@bp.post("/invitations")
@api_admin_required
def invitations_create():
    data = body()
    inv, token = services.create_invitation(data.get("email"), data.get("role", "user"), g.user)
    db.session.commit()
    out = S.invitation_json(inv)
    # The raw token is shown exactly once; only its hash is stored.
    out["accept_url"] = _invite_url(token)
    return jsonify(out), 201


def _invite_url(token):
    base = current_app.config.get("PUBLIC_BASE_URL") or request.host_url.rstrip("/")
    return f"{base}/invite/{token}"


@bp.post("/invitations/<inv_id>/revoke")
@api_admin_required
def invitations_revoke(inv_id):
    inv = db.session.get(Invitation, parse_uuid_or_404(inv_id)) or _404()
    services.revoke_invitation(inv)
    db.session.commit()
    return jsonify(S.invitation_json(inv))


@bp.post("/invitations/accept")
@limiter.limit("10 per minute")
def invitations_accept():
    data = body()
    user = services.accept_invitation(data.get("token"), data.get("full_name"), data.get("password"))
    db.session.commit()
    return jsonify({"user": S.user_json(user)}), 201


# ============================================================== users
@bp.get("/users")
@api_admin_required
def users_list():
    return paginate(db.select(User).order_by(User.created_at), S.user_json)


@bp.patch("/users/<user_id>")
@api_admin_required
def users_update(user_id):
    target = db.session.get(User, parse_uuid_or_404(user_id)) or _404()
    data = body()
    services.update_user(target, g.user, role=data.get("role"),
                         is_active=data["is_active"] if "is_active" in data else None)
    db.session.commit()
    return jsonify(S.user_json(target))


@bp.post("/users/<user_id>/revoke-sessions")
@api_admin_required
def users_revoke_sessions(user_id):
    target = db.session.get(User, parse_uuid_or_404(user_id)) or _404()
    revoke_sessions(target)
    audit("user.sessions_revoked", "user", target.id)
    db.session.commit()
    return jsonify({"ok": True})


# ============================================================ devices
@bp.get("/devices")
@api_login_required
def devices_list():
    q = scope(db.select(Device), Device, g.user).order_by(Device.created_at)
    if g.user.is_admin and request.args.get("owner_id"):
        q = q.where(Device.owner_id == parse_uuid_or_404(request.args["owner_id"]))
    return paginate(q, S.device_json)


@bp.post("/devices")
@api_login_required
def devices_create():
    data = body()
    owner = g.user
    if data.get("owner_id") and g.user.is_admin:  # admins may register a device for a user
        owner = db.session.get(User, parse_uuid_or_404(data["owner_id"])) or _404()
    device, code = services.create_device(owner, data.get("name"), data.get("device_type", "windows"))
    db.session.commit()
    out = S.device_json(device)
    out["activation_code"] = code  # shown once
    out["activation_expires_at"] = as_utc(device.pairing_expires_at).isoformat()
    return jsonify(out), 201


@bp.get("/devices/<device_id>")
@api_login_required
def devices_get(device_id):
    return jsonify(S.device_json(get_scoped_or_404(Device, device_id, g.user)))


@bp.post("/devices/<device_id>/pairing-code")
@api_login_required
def devices_pairing_code(device_id):
    device = get_scoped_or_404(Device, device_id, g.user)
    code = services.regenerate_pairing_code(device)
    db.session.commit()
    return jsonify({"activation_code": code, "activation_expires_at": as_utc(device.pairing_expires_at).isoformat()})


@bp.post("/devices/<device_id>/revoke")
@api_login_required
def devices_revoke(device_id):
    device = get_scoped_or_404(Device, device_id, g.user)
    services.revoke_device_credentials(device, (request.get_json(silent=True) or {}).get("reason") or "revoked")
    db.session.commit()
    return jsonify(S.device_json(device))


@bp.post("/devices/<device_id>/disable")
@api_admin_required
def devices_disable(device_id):
    device = get_scoped_or_404(Device, device_id, g.user)
    services.set_device_enabled(device, False)
    db.session.commit()
    return jsonify(S.device_json(device))


@bp.post("/devices/<device_id>/enable")
@api_admin_required
def devices_enable(device_id):
    device = get_scoped_or_404(Device, device_id, g.user)
    services.set_device_enabled(device, True)
    db.session.commit()
    return jsonify(S.device_json(device))


# ======================================================= agent (device)
@bp.post("/agent/pair")
@csrf.exempt
@limiter.limit("10 per minute")
def agent_pair():
    data = body()
    info = data.get("device_info") if isinstance(data.get("device_info"), dict) else {}
    device, agent, credential = services.pair_agent(data.get("activation_code"), info, request.remote_addr)
    db.session.commit()
    return jsonify({"device_id": str(device.id), "agent_id": str(agent.id), "device_name": device.name,
                    "credential": credential}), 201


@bp.post("/agent/heartbeat")
@csrf.exempt
@agent_required
@limiter.limit("30 per minute")
def agent_heartbeat():
    services.record_heartbeat(g.agent, request.get_json(silent=True) or {}, request.remote_addr)
    db.session.commit()
    return jsonify({"ok": True, "monitoring_status": g.device.monitoring_status})


@bp.post("/agent/events")
@csrf.exempt
@agent_required
@limiter.limit("120 per minute")
def agent_events():
    data = body()
    events = data.get("events")
    if not isinstance(events, list) or not events:
        return api_error(400, "invalid_batch", "'events' must be a non-empty list")
    if len(events) > current_app.config["MAX_EVENTS_PER_BATCH"]:
        return api_error(413, "batch_too_large", f"max {current_app.config['MAX_EVENTS_PER_BATCH']} events per batch")
    agent_id = g.agent.id
    for attempt in range(2):
        try:
            result = services.ingest_events(g.agent, events, ip=request.remote_addr)
            db.session.commit()
            return jsonify(result)
        except IntegrityError:
            # a concurrent upload inserted the same event_uid; retry -> reported as duplicate
            db.session.rollback()
            g.agent = db.session.get(type(g.agent), agent_id)
    return api_error(409, "conflict", "could not store batch, retry later")


@bp.post("/agent/evidence")
@csrf.exempt
@agent_required
@limiter.limit("30 per minute")
def agent_evidence():
    f = request.files.get("file")
    if f is None:
        return api_error(400, "missing_file", "multipart field 'file' is required")
    event = None
    if request.form.get("event_uid"):
        event = db.session.scalar(db.select(SecurityEvent).where(
            SecurityEvent.device_id == g.device.id,
            SecurityEvent.event_uid == parse_uuid_or_404(request.form["event_uid"])))
    meta = {"reported_path": request.form.get("file_path", "")[:1024],
            "collected_on_host": g.device.hostname, "agent_version": g.agent.agent_version}
    ev = services.store_evidence(f.stream, device=g.device, filename=f.filename, content_type=f.mimetype,
                                 source="agent_upload", metadata=meta, agent=g.agent, event=event,
                                 claimed_sha256=request.form.get("sha256"), ip=request.remote_addr)
    db.session.commit()
    return jsonify(S.evidence_json(ev)), 201


# ============================================================= events
@bp.get("/events")
@api_login_required
def events_list():
    q = scope(db.select(SecurityEvent), SecurityEvent, g.user).order_by(SecurityEvent.occurred_at.desc())
    if request.args.get("device_id"):
        q = q.where(SecurityEvent.device_id == parse_uuid_or_404(request.args["device_id"]))
    if request.args.get("severity") in SEVERITIES:
        q = q.where(SecurityEvent.severity == request.args["severity"])
    if request.args.get("event_type"):
        q = q.where(SecurityEvent.event_type == request.args["event_type"][:64])
    return paginate(q, S.event_json)


@bp.get("/events/<event_id>")
@api_login_required
def events_get(event_id):
    return jsonify(S.event_json(get_scoped_or_404(SecurityEvent, event_id, g.user)))


# ========================================================== incidents
@bp.get("/incidents")
@api_login_required
def incidents_list():
    q = scope(db.select(Incident), Incident, g.user).order_by(Incident.created_at.desc())
    if request.args.get("status"):
        q = q.where(Incident.status == request.args["status"][:16])
    if request.args.get("device_id"):
        q = q.where(Incident.device_id == parse_uuid_or_404(request.args["device_id"]))
    return paginate(q, S.incident_json)


@bp.post("/incidents")
@api_login_required
def incidents_create():
    data = body()
    device = get_scoped_or_404(Device, data.get("device_id"), g.user)
    inc = services.create_incident(device, data.get("title"), data.get("severity", "medium"),
                                   data.get("summary"), g.user)
    db.session.commit()
    return jsonify(S.incident_json(inc)), 201


@bp.get("/incidents/<incident_id>")
@api_login_required
def incidents_get(incident_id):
    inc = get_scoped_or_404(Incident, incident_id, g.user)
    out = S.incident_json(inc, with_notes=True)
    out["events"] = [S.event_json(e) for e in inc.events.order_by(SecurityEvent.occurred_at.desc()).limit(200)]
    return jsonify(out)


@bp.patch("/incidents/<incident_id>")
@api_login_required
def incidents_update(incident_id):
    inc = get_scoped_or_404(Incident, incident_id, g.user)
    data = body()
    services.update_incident(inc, g.user, status=data.get("status"), severity=data.get("severity"),
                             note=data.get("note"))
    db.session.commit()
    return jsonify(S.incident_json(inc, with_notes=True))


# =========================================================== evidence
@bp.get("/evidence")
@api_login_required
def evidence_list():
    q = scope(db.select(Evidence), Evidence, g.user).order_by(Evidence.collected_at.desc())
    if request.args.get("incident_id"):
        q = q.where(Evidence.incident_id == parse_uuid_or_404(request.args["incident_id"]))
    return paginate(q, S.evidence_json)


@bp.post("/evidence")
@api_login_required
def evidence_upload():
    f = request.files.get("file")
    if f is None:
        return api_error(400, "missing_file", "multipart field 'file' is required")
    device = get_scoped_or_404(Device, request.form.get("device_id"), g.user)
    incident = None
    if request.form.get("incident_id"):
        incident = get_scoped_or_404(Incident, request.form["incident_id"], g.user)
        if incident.device_id != device.id:
            return api_error(400, "inconsistent", "incident belongs to a different device")
    ev = services.store_evidence(f.stream, device=device, filename=f.filename, content_type=f.mimetype,
                                 source="manual_upload", metadata={"description": request.form.get("description", "")[:1000]},
                                 user=g.user, incident=incident, claimed_sha256=request.form.get("sha256"),
                                 ip=request.remote_addr)
    db.session.commit()
    return jsonify(S.evidence_json(ev)), 201


@bp.get("/evidence/<evidence_id>")
@api_login_required
def evidence_get(evidence_id):
    ev = get_scoped_or_404(Evidence, evidence_id, g.user)
    services.log_evidence_access(ev, "viewed", user=g.user, ip=request.remote_addr)
    db.session.commit()
    out = S.evidence_json(ev)
    out["access_history"] = [{"action": a.action, "result": a.result, "at": as_utc(a.at).isoformat(),
                              "user": a.user.email if a.user else None, "agent_id": str(a.agent_id) if a.agent_id else None}
                             for a in ev.access_log.limit(100)]
    return jsonify(out)


@bp.post("/evidence/<evidence_id>/verify")
@api_login_required
def evidence_verify(evidence_id):
    ev = get_scoped_or_404(Evidence, evidence_id, g.user)
    result = services.verify_evidence(ev, user=g.user, ip=request.remote_addr)
    db.session.commit()
    return jsonify(result)


@bp.get("/evidence/<evidence_id>/download")
@api_login_required
def evidence_download(evidence_id):
    ev = get_scoped_or_404(Evidence, evidence_id, g.user)
    storage = services.evidence_storage()
    if not storage.exists(ev.storage_ref):
        return api_error(410, "file_missing", "evidence file is missing from storage")
    services.log_evidence_access(ev, "downloaded", user=g.user, ip=request.remote_addr)
    audit("evidence.downloaded", "evidence", ev.id)
    db.session.commit()
    resp = send_file(storage.path(ev.storage_ref), mimetype="application/octet-stream", as_attachment=True,
                     download_name=ev.original_filename)
    resp.headers["X-Evidence-SHA256"] = ev.sha256
    return resp


# ========================================================= audit/stats
@bp.get("/audit-logs")
@api_admin_required
def audit_logs():
    q = db.select(AuditLog).order_by(AuditLog.at.desc())
    if request.args.get("action"):
        q = q.where(AuditLog.action == request.args["action"][:64])
    return paginate(q, S.audit_json)


@bp.get("/stats")
@api_login_required
def stats():
    return jsonify(services.dashboard_stats(g.user))


def _404():
    from flask import abort
    abort(404)
