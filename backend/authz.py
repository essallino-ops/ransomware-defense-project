"""
backend/authz.py
Data-ownership rules, applied to EVERY query that returns user data.

    admin -> all rows
    user  -> only rows that belong to a device whose owner_id == user.id

`get_scoped_or_404` deliberately answers 404 (not 403) for other people's
objects so IDs of foreign records cannot be confirmed by probing.
"""

import uuid

from flask import abort

from backend.extensions import db
from backend.models import Device, Evidence, Incident, SecurityEvent


def device_ids_subquery(user):
    return db.select(Device.id).where(Device.owner_id == user.id)


def scope(query, model, user):
    """Restrict a select() on Device/SecurityEvent/Incident/Evidence to the user."""
    if user.is_admin:
        return query
    if model is Device:
        return query.where(Device.owner_id == user.id)
    if model in (SecurityEvent, Incident, Evidence):
        return query.where(model.device_id.in_(device_ids_subquery(user)))
    raise ValueError(f"no ownership rule for {model}")


def parse_uuid_or_404(value):
    try:
        return uuid.UUID(str(value))
    except ValueError:
        abort(404)


def get_scoped_or_404(model, obj_id, user):
    oid = parse_uuid_or_404(obj_id)
    obj = db.session.scalar(scope(db.select(model).where(model.id == oid), model, user))
    if obj is None:
        abort(404)
    return obj


def can_access_device(user, device):
    return user.is_admin or device.owner_id == user.id
