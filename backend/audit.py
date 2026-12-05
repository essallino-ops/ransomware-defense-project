"""backend/audit.py - append-only audit trail for security-relevant actions."""

from flask import g, has_request_context, request

from backend.extensions import db
from backend.models import AuditLog


def audit(action, target_type=None, target_id=None, details=None, actor=None, agent=None):
    """Add an audit entry to the current DB session (committed with the caller's change)."""
    if has_request_context():
        actor = actor if actor is not None else g.get("user")
        agent = agent if agent is not None else g.get("agent")
        ip = request.remote_addr
    else:
        ip = None
    entry = AuditLog(
        actor_user_id=actor.id if actor else None,
        actor_agent_id=agent.id if agent else None,
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        ip_address=ip,
        details=details or {},
    )
    db.session.add(entry)
    return entry
