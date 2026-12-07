"""
backend/web.py - server-rendered dashboard pages.

All pages use the same services + authorization helpers as the JSON API.
Every form is protected by CSRF (Flask-WTF). One-time secrets (invitation
links, device activation codes) are rendered directly in the POST response
and never stored in the session cookie.
"""

from urllib.parse import urlparse

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, url_for

from backend.audit import audit
from backend.authz import get_scoped_or_404, parse_uuid_or_404, scope
from backend.extensions import db, limiter
from backend.models import (
    AuditLog, Device, DEVICE_TYPES, Evidence, Incident, INCIDENT_STATUSES, Invitation, ROLES,
    SecurityEvent, SEVERITIES, User,
)
from backend.security import (
    admin_required, is_locked, login_required, login_user, logout_user, register_failed_login,
    revoke_sessions, verify_password,
)
from backend import services
from backend.services import ServiceError
from backend.google_auth import google_enabled

bp = Blueprint("web", __name__)
PER_PAGE = 25


@bp.app_context_processor
def inject():
    return {"current_user": g.get("user"), "SEVERITIES": SEVERITIES, "INCIDENT_STATUSES": INCIDENT_STATUSES,
            "DEVICE_TYPES": DEVICE_TYPES, "ROLES": ROLES,
            "offline_after": current_app.config["DEVICE_OFFLINE_AFTER"],
            "google_login": google_enabled()}


def _page():
    try:
        return max(1, int(request.args.get("page", 1)))
    except ValueError:
        return 1


def _paged(query):
    page = _page()
    total = db.session.scalar(db.select(db.func.count()).select_from(query.order_by(None).subquery()))
    rows = db.session.scalars(query.limit(PER_PAGE).offset((page - 1) * PER_PAGE)).all()
    return rows, {"page": page, "pages": max(1, -(-total // PER_PAGE)), "total": total}


def _safe_next(target):
    if (target and urlparse(target).netloc == "" and target.startswith("/")
            and not target.startswith(("//", "/\\")) and "\\" not in target):
        return target
    return url_for("web.dashboard")


# ================================================================ auth
@bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    if g.get("user"):
        return redirect(url_for("web.dashboard"))
    error = None
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()[:254]
        user = db.session.scalar(db.select(User).where(User.email == email)) if email else None
        if user is not None and is_locked(user):
            error = "Terlalu banyak percobaan gagal. Coba lagi dalam beberapa menit."
        elif verify_password(user, request.form.get("password")) and user.is_active:
            login_user(user)
            audit("auth.login", "user", user.id, actor=user)
            db.session.commit()
            return redirect(_safe_next(request.args.get("next")))
        else:
            register_failed_login(user)
            audit("auth.login_failed", "user", user.id if user else None, {"email": email}, actor=user)
            db.session.commit()
            error = "Email atau password salah."
    return render_template("login.html", error=error), (401 if error else 200)


@bp.post("/logout")
def logout():
    if g.get("user"):
        audit("auth.logout", "user", g.user.id)
        db.session.commit()
    logout_user()
    return redirect(url_for("web.login"))


@bp.route("/invite/<token>", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def accept_invite(token):
    inv, problem = services.find_invitation(token)
    error = None
    if request.method == "POST" and not problem:
        if request.form.get("password") != request.form.get("password_confirm"):
            error = "Konfirmasi password tidak sama."
        else:
            try:
                user = services.accept_invitation(token, request.form.get("full_name"), request.form.get("password"))
                db.session.commit()
                login_user(user)
                db.session.commit()
                flash("Akun berhasil diaktifkan. Selamat datang!", "ok")
                return redirect(url_for("web.dashboard"))
            except ServiceError as e:
                db.session.rollback()
                error = e.message
    return render_template("invite_accept.html", inv=inv if not problem else None, problem=problem, error=error,
                           min_len=current_app.config["PASSWORD_MIN_LENGTH"], invite_token=token)


@bp.route("/account", methods=["GET", "POST"])
@login_required
def account():
    if request.method == "POST":
        try:
            if request.form.get("new_password") != request.form.get("new_password_confirm"):
                raise ServiceError("Konfirmasi password tidak sama.")
            services.change_password(g.user, request.form.get("current_password"), request.form.get("new_password"))
            db.session.commit()
            logout_user()
            flash("Password diubah. Silakan login kembali (semua sesi lain sudah dicabut).", "ok")
            return redirect(url_for("web.login"))
        except ServiceError as e:
            db.session.rollback()
            flash(e.message, "error")
    return render_template("account.html", min_len=current_app.config["PASSWORD_MIN_LENGTH"])


@bp.post("/account/logout-everywhere")
@login_required
def logout_everywhere():
    revoke_sessions(g.user)
    audit("user.sessions_revoked", "user", g.user.id)
    db.session.commit()
    logout_user()
    flash("Semua sesi telah dicabut.", "ok")
    return redirect(url_for("web.login"))


# =========================================================== dashboard
@bp.get("/")
@login_required
def dashboard():
    u = g.user
    stats = services.dashboard_stats(u)
    devices = db.session.scalars(scope(db.select(Device), Device, u).order_by(Device.last_seen_at.desc().nullslast())
                                 .limit(8)).all()
    events = db.session.scalars(scope(db.select(SecurityEvent), SecurityEvent, u)
                                .order_by(SecurityEvent.received_at.desc()).limit(10)).all()
    incidents = db.session.scalars(scope(db.select(Incident), Incident, u)
                                   .where(Incident.status.in_(("open", "investigating", "contained")))
                                   .order_by(Incident.created_at.desc()).limit(8)).all()
    activity = []
    if u.is_admin:
        activity = db.session.scalars(db.select(AuditLog).order_by(AuditLog.at.desc()).limit(10)).all()
    return render_template("dashboard.html", stats=stats, devices=devices, events=events, incidents=incidents,
                           activity=activity)


# ============================================================= devices
@bp.get("/devices")
@login_required
def devices():
    q = scope(db.select(Device), Device, g.user).order_by(Device.created_at.desc())
    rows, pg = _paged(q)
    owners = db.session.scalars(db.select(User).where(User.is_active.is_(True)).order_by(User.email)).all() \
        if g.user.is_admin else []
    return render_template("devices.html", devices=rows, pg=pg, owners=owners)


@bp.post("/devices")
@login_required
def devices_create():
    owner = g.user
    if g.user.is_admin and request.form.get("owner_id"):
        owner = db.session.get(User, parse_uuid_or_404(request.form["owner_id"])) or abort(404)
    try:
        device, code = services.create_device(owner, request.form.get("name"), request.form.get("device_type"))
        db.session.commit()
    except ServiceError as e:
        db.session.rollback()
        flash(e.message, "error")
        return redirect(url_for("web.devices"))
    return render_template("device_code.html", device=device, code=code, new=True)


@bp.get("/devices/<device_id>")
@login_required
def device_detail(device_id):
    d = get_scoped_or_404(Device, device_id, g.user)
    events = db.session.scalars(db.select(SecurityEvent).where(SecurityEvent.device_id == d.id)
                                .order_by(SecurityEvent.occurred_at.desc()).limit(20)).all()
    incidents = db.session.scalars(db.select(Incident).where(Incident.device_id == d.id)
                                   .order_by(Incident.created_at.desc()).limit(10)).all()
    agents = d.agents.order_by(None).all()
    active = [a for a in agents if not a.revoked_at]
    current = max(active or agents, key=lambda a: a.last_seen_at or a.created_at, default=None)
    return render_template("device_detail.html", d=d, events=events, incidents=incidents, agents=agents,
                           current_agent=current)


@bp.post("/devices/<device_id>/pairing-code")
@login_required
def device_pairing_code(device_id):
    d = get_scoped_or_404(Device, device_id, g.user)
    try:
        code = services.regenerate_pairing_code(d)
        db.session.commit()
    except ServiceError as e:
        db.session.rollback()
        flash(e.message, "error")
        return redirect(url_for("web.device_detail", device_id=d.id))
    return render_template("device_code.html", device=d, code=code, new=False)


@bp.post("/devices/<device_id>/revoke")
@login_required
def device_revoke(device_id):
    d = get_scoped_or_404(Device, device_id, g.user)
    services.revoke_device_credentials(d, "revoked from dashboard")
    db.session.commit()
    flash("Credential perangkat dicabut. Agent tidak bisa lagi mengirim data sampai dipasangkan ulang.", "ok")
    return redirect(url_for("web.device_detail", device_id=d.id))


@bp.post("/devices/<device_id>/<action>")
@admin_required
def device_toggle(device_id, action):
    if action not in ("disable", "enable"):
        abort(404)
    d = get_scoped_or_404(Device, device_id, g.user)
    services.set_device_enabled(d, action == "enable")
    db.session.commit()
    flash(f"Perangkat {'diaktifkan' if action == 'enable' else 'dinonaktifkan'}.", "ok")
    return redirect(url_for("web.device_detail", device_id=d.id))


# ============================================================== events
@bp.get("/events")
@login_required
def events():
    q = scope(db.select(SecurityEvent), SecurityEvent, g.user).order_by(SecurityEvent.occurred_at.desc())
    f = {"severity": request.args.get("severity", ""), "device_id": request.args.get("device_id", ""),
         "event_type": request.args.get("event_type", "")[:64]}
    if f["severity"] in SEVERITIES:
        q = q.where(SecurityEvent.severity == f["severity"])
    if f["device_id"]:
        q = q.where(SecurityEvent.device_id == parse_uuid_or_404(f["device_id"]))
    if f["event_type"]:
        q = q.where(SecurityEvent.event_type == f["event_type"])
    rows, pg = _paged(q)
    devs = db.session.scalars(scope(db.select(Device), Device, g.user).order_by(Device.name)).all()
    return render_template("events.html", events=rows, pg=pg, f=f, devices=devs)


@bp.get("/events/<event_id>")
@login_required
def event_detail(event_id):
    e = get_scoped_or_404(SecurityEvent, event_id, g.user)
    evidence = db.session.scalars(db.select(Evidence).where(Evidence.event_id == e.id)).all()
    return render_template("event_detail.html", e=e, evidence=evidence)


# =========================================================== incidents
@bp.get("/incidents")
@login_required
def incidents():
    q = scope(db.select(Incident), Incident, g.user).order_by(Incident.created_at.desc())
    status = request.args.get("status", "")
    if status in INCIDENT_STATUSES:
        q = q.where(Incident.status == status)
    rows, pg = _paged(q)
    devs = db.session.scalars(scope(db.select(Device), Device, g.user).order_by(Device.name)).all()
    return render_template("incidents.html", incidents=rows, pg=pg, status=status, devices=devs)


@bp.post("/incidents")
@login_required
def incidents_create():
    d = get_scoped_or_404(Device, request.form.get("device_id"), g.user)
    try:
        inc = services.create_incident(d, request.form.get("title"), request.form.get("severity"),
                                       request.form.get("summary"), g.user)
        db.session.commit()
        return redirect(url_for("web.incident_detail", incident_id=inc.id))
    except ServiceError as e:
        db.session.rollback()
        flash(e.message, "error")
        return redirect(url_for("web.incidents"))


@bp.route("/incidents/<incident_id>", methods=["GET", "POST"])
@login_required
def incident_detail(incident_id):
    inc = get_scoped_or_404(Incident, incident_id, g.user)
    if request.method == "POST":
        try:
            services.update_incident(inc, g.user, status=request.form.get("status") or None,
                                     severity=request.form.get("severity") or None, note=request.form.get("note"))
            db.session.commit()
            flash("Insiden diperbarui.", "ok")
        except ServiceError as e:
            db.session.rollback()
            flash(e.message, "error")
        return redirect(url_for("web.incident_detail", incident_id=inc.id))
    events = inc.events.order_by(SecurityEvent.occurred_at.desc()).limit(200).all()
    evidence = db.session.scalars(db.select(Evidence).where(Evidence.incident_id == inc.id)
                                  .order_by(Evidence.collected_at.desc())).all()
    return render_template("incident_detail.html", inc=inc, events=events, evidence=evidence)


# ============================================================ evidence
@bp.get("/evidence")
@login_required
def evidence_list():
    q = scope(db.select(Evidence), Evidence, g.user).order_by(Evidence.collected_at.desc())
    rows, pg = _paged(q)
    return render_template("evidence.html", items=rows, pg=pg)


@bp.post("/evidence/upload")
@login_required
def evidence_upload():
    inc = get_scoped_or_404(Incident, request.form.get("incident_id"), g.user)
    f = request.files.get("file")
    if not f or not f.filename:
        flash("Pilih file terlebih dahulu.", "error")
        return redirect(url_for("web.incident_detail", incident_id=inc.id))
    try:
        ev = services.store_evidence(f.stream, device=inc.device, filename=f.filename, content_type=f.mimetype,
                                     source="manual_upload",
                                     metadata={"description": request.form.get("description", "")[:1000]},
                                     user=g.user, incident=inc, ip=request.remote_addr)
        db.session.commit()
    except Exception as e:  # storage errors (size, disk) shown to the user
        db.session.rollback()
        flash(f"Upload gagal: {e}", "error")
        return redirect(url_for("web.incident_detail", incident_id=inc.id))
    flash(f"Bukti tersimpan. SHA-256: {ev.sha256}", "ok")
    return redirect(url_for("web.evidence_detail", evidence_id=ev.id))


@bp.get("/evidence/<evidence_id>")
@login_required
def evidence_detail(evidence_id):
    ev = get_scoped_or_404(Evidence, evidence_id, g.user)
    services.log_evidence_access(ev, "viewed", user=g.user, ip=request.remote_addr)
    db.session.commit()
    history = ev.access_log.limit(100).all()
    return render_template("evidence_detail.html", ev=ev, history=history)


@bp.post("/evidence/<evidence_id>/verify")
@login_required
def evidence_verify(evidence_id):
    ev = get_scoped_or_404(Evidence, evidence_id, g.user)
    r = services.verify_evidence(ev, user=g.user, ip=request.remote_addr)
    db.session.commit()
    flash("Integritas cocok: SHA-256 sama dengan saat dikumpulkan." if r["ok"]
          else f"PERINGATAN: verifikasi gagal ({r['result']}).", "ok" if r["ok"] else "error")
    return redirect(url_for("web.evidence_detail", evidence_id=ev.id))


# =============================================================== admin
@bp.get("/admin/users")
@admin_required
def admin_users():
    users = db.session.scalars(db.select(User).order_by(User.created_at)).all()
    invitations = db.session.scalars(db.select(Invitation).order_by(Invitation.created_at.desc()).limit(50)).all()
    device_counts = dict(db.session.execute(db.select(Device.owner_id, db.func.count(Device.id))
                                            .group_by(Device.owner_id)).all())
    return render_template("admin_users.html", users=users, invitations=invitations, device_counts=device_counts)


@bp.post("/admin/invitations")
@admin_required
def admin_invite():
    try:
        inv, token = services.create_invitation(request.form.get("email"), request.form.get("role", "user"), g.user)
        db.session.commit()
    except ServiceError as e:
        db.session.rollback()
        flash(e.message, "error")
        return redirect(url_for("web.admin_users"))
    base = current_app.config.get("PUBLIC_BASE_URL") or request.host_url.rstrip("/")
    return render_template("invite_created.html", inv=inv, link=f"{base}/invite/{token}")


@bp.post("/admin/invitations/<inv_id>/revoke")
@admin_required
def admin_invite_revoke(inv_id):
    inv = db.session.get(Invitation, parse_uuid_or_404(inv_id)) or abort(404)
    try:
        services.revoke_invitation(inv)
        db.session.commit()
        flash("Undangan dibatalkan.", "ok")
    except ServiceError as e:
        db.session.rollback()
        flash(e.message, "error")
    return redirect(url_for("web.admin_users"))


@bp.post("/admin/users/<user_id>")
@admin_required
def admin_user_update(user_id):
    target = db.session.get(User, parse_uuid_or_404(user_id)) or abort(404)
    action = request.form.get("action")
    try:
        if action == "deactivate":
            services.update_user(target, g.user, is_active=False)
        elif action == "activate":
            services.update_user(target, g.user, is_active=True)
        elif action == "role":
            services.update_user(target, g.user, role=request.form.get("role"))
        elif action == "revoke_sessions":
            revoke_sessions(target)
            audit("user.sessions_revoked", "user", target.id)
        else:
            abort(400)
        db.session.commit()
        flash("Perubahan pengguna disimpan.", "ok")
    except ServiceError as e:
        db.session.rollback()
        flash(e.message, "error")
    return redirect(url_for("web.admin_users"))


@bp.get("/admin/audit")
@admin_required
def admin_audit():
    q = db.select(AuditLog).order_by(AuditLog.at.desc())
    action = request.args.get("action", "")[:64]
    if action:
        q = q.where(AuditLog.action == action)
    rows, pg = _paged(q)
    actions = db.session.scalars(db.select(AuditLog.action).distinct().order_by(AuditLog.action)).all()
    return render_template("admin_audit.html", logs=rows, pg=pg, action=action, actions=actions)
