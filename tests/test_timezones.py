"""Times labelled "UTC" must really be UTC, even when the database hands back
timestamps in another zone (a PostgreSQL server installed with Asia/Jakarta did)."""
from datetime import datetime, timedelta, timezone

from flask import render_template_string

from backend.extensions import db

WIB = timezone(timedelta(hours=7))


def test_template_filter_and_macro_convert_to_utc(app):
    local = datetime(2026, 12, 5, 23, 29, tzinfo=WIB)        # = 16:29 UTC
    with app.test_request_context():
        assert render_template_string("{{ (t|utc).strftime('%H:%M') }}", t=local) == "16:29"
        html = render_template_string('{% from "_macros.html" import ts %}{{ ts(t) }}', t=local)
    assert "2026-12-05 16:29:00 UTC" in html
    assert 'datetime="2026-12-05T16:29:00+00:00"' in html


def test_naive_datetime_is_treated_as_utc(app):
    with app.test_request_context():
        assert render_template_string("{{ (t|utc).isoformat() }}", t=datetime(2026, 1, 1, 8, 0)) == "2026-01-01T08:00:00+00:00"


def test_postgres_session_uses_utc(app):
    if db.engine.dialect.name != "postgresql":
        return  # only meaningful on PostgreSQL
    with app.app_context():
        assert db.session.execute(db.text("SHOW timezone")).scalar() == "UTC"
