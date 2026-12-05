"""Alembic migrations: upgrade from empty DB produces exactly the model schema.

Runs on SQLite always, and on PostgreSQL when TEST_DATABASE_URL points at one.
"""

import os

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from flask_migrate import downgrade, upgrade
from sqlalchemy import inspect

from backend import create_app
from backend.extensions import db

EXPECTED = {"users", "invitations", "devices", "agents", "security_events", "incidents", "incident_notes",
            "evidence", "evidence_access_log", "audit_logs"}


def _check(app):
    with app.app_context():
        upgrade()
        insp = inspect(db.engine)
        assert EXPECTED <= set(insp.get_table_names())
        fks = {fk["referred_table"] for fk in insp.get_foreign_keys("security_events")}
        assert {"devices", "agents", "incidents"} <= fks
        uniques = {tuple(u["column_names"]) for u in insp.get_unique_constraints("security_events")}
        assert ("device_id", "event_uid") in uniques
        with db.engine.connect() as conn:
            diff = compare_metadata(MigrationContext.configure(conn), db.metadata)
        assert diff == [], f"models and migrations differ: {diff}"
        downgrade(revision="base")
        assert not (EXPECTED & set(inspect(db.engine).get_table_names()))


def test_migrations_sqlite(tmp_path):
    uri = "sqlite:///" + str(tmp_path / "m.db").replace("\\", "/")
    _check(create_app("testing", {"SQLALCHEMY_DATABASE_URI": uri}))


@pytest.mark.postgres
@pytest.mark.skipif(not (os.environ.get("TEST_DATABASE_URL") or "").startswith("postgres"),
                    reason="TEST_DATABASE_URL (PostgreSQL) not configured")
def test_migrations_postgres():
    app = create_app("testing")
    with app.app_context():
        assert db.engine.url.database.endswith("_test")
        db.drop_all()
        with db.engine.begin() as c:
            c.execute(db.text("DROP TABLE IF EXISTS alembic_version"))
    _check(app)
