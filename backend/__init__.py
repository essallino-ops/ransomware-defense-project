"""
backend - Central Flask API + Web Dashboard of the
Ransomware Defense & Digital Forensics platform.

    create_app("development" | "testing" | "production")
"""

import logging
import os

from dotenv import load_dotenv

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(_ROOT, ".env"))  # local secrets file, never committed

# Windows cannot load compiled extension DLLs from very long paths (> 260 chars).
# When the project lives in such a folder, fall back to the pure-Python
# implementations of SQLAlchemy (slower, functionally identical).
if os.name == "nt" and len(_ROOT) > 150:
    os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT_RUNTIME", "1")

from flask import Flask, g, jsonify, render_template, request  # noqa: E402
from flask_wtf.csrf import CSRFError  # noqa: E402
from werkzeug.exceptions import HTTPException  # noqa: E402
from werkzeug.middleware.proxy_fix import ProxyFix  # noqa: E402

from backend.config import CONFIGS  # noqa: E402
from backend.extensions import csrf, db, limiter, migrate  # noqa: E402

log = logging.getLogger("backend")


def create_app(config_name=None, overrides=None):
    config_name = config_name or os.environ.get("APP_ENV", "development")
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.from_object(CONFIGS[config_name])
    app.config.update(overrides or {})
    _check_config(app)

    if app.config["TRUSTED_PROXY_COUNT"] > 0:
        n = app.config["TRUSTED_PROXY_COUNT"]
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=n, x_proto=n, x_host=n)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    db.init_app(app)
    migrate.init_app(app, db, directory=os.path.join(_ROOT, "migrations"))
    csrf.init_app(app)
    app.config.setdefault("RATELIMIT_DEFAULTS", app.config.get("RATELIMIT_DEFAULT"))
    limiter.init_app(app)
    from backend import models  # noqa: F401  (register tables)
    app.add_template_filter(models.as_utc, "utc")
    app.add_template_filter(lambda dt: models.as_display_tz(dt, app.config["DISPLAY_TZ_OFFSET_HOURS"]), "local")
    app.add_template_global(app.config["DISPLAY_TZ_NAME"], "tz_name")

    from backend.security import load_current_user
    app.before_request(load_current_user)

    from backend.api_v1 import bp as api_bp
    from backend.web import bp as web_bp
    app.register_blueprint(api_bp)
    app.register_blueprint(web_bp)
    from backend.google_auth import bp as google_bp
    app.register_blueprint(google_bp)

    from backend.cli import register_cli
    register_cli(app)

    _register_error_handlers(app)
    _register_security_headers(app)
    _register_health(app)
    return app


def _check_config(app):
    if not app.config.get("SECRET_KEY"):
        if app.config["ENV_NAME"] == "production":
            raise RuntimeError("SECRET_KEY environment variable is required in production")
        app.config["SECRET_KEY"] = os.urandom(32).hex()
        log.warning("SECRET_KEY not set: using a random key (sessions reset on restart). Set it in .env")
    if not app.config.get("SQLALCHEMY_DATABASE_URI"):
        raise RuntimeError("DATABASE_URL environment variable is required")
    uri = app.config["SQLALCHEMY_DATABASE_URI"]
    if uri.startswith("postgres://"):  # some hosts still hand out the old scheme
        uri = "postgresql://" + uri[len("postgres://"):]
    if uri.startswith("postgresql://"):
        uri = "postgresql+psycopg://" + uri[len("postgresql://"):]
    app.config["SQLALCHEMY_DATABASE_URI"] = uri
    if uri.startswith("postgresql"):
        # always talk UTC, whatever timezone the PostgreSQL server was installed with
        opts = dict(app.config.get("SQLALCHEMY_ENGINE_OPTIONS") or {})
        connect_args = dict(opts.get("connect_args") or {})
        connect_args.setdefault("options", "-c timezone=UTC")
        opts["connect_args"] = connect_args
        app.config["SQLALCHEMY_ENGINE_OPTIONS"] = opts
    if app.config["ENV_NAME"] == "production" and uri.startswith("sqlite"):
        raise RuntimeError("Production must use PostgreSQL (DATABASE_URL=postgresql://...)")


def _wants_json():
    return request.path.startswith("/api/")


def _register_error_handlers(app):
    @app.errorhandler(CSRFError)
    def csrf_error(e):
        if _wants_json():
            return jsonify({"error": {"code": "csrf_failed", "message": e.description}}), 400
        return render_template("error.html", code=400, message="Sesi formulir kedaluwarsa. Muat ulang halaman."), 400

    @app.errorhandler(HTTPException)
    def http_error(e):
        if _wants_json():
            return jsonify({"error": {"code": e.name.lower().replace(" ", "_"), "message": e.description}}), e.code
        return render_template("error.html", code=e.code, message=e.name), e.code

    @app.errorhandler(Exception)
    def unhandled(e):
        db.session.rollback()
        log.exception("Unhandled error on %s %s", request.method, request.path)
        if _wants_json():
            return jsonify({"error": {"code": "internal_error", "message": "Internal server error"}}), 500
        return render_template("error.html", code=500, message="Terjadi kesalahan internal."), 500


def _register_security_headers(app):
    @app.after_request
    def headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
        if request.is_secure:
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if g.get("user") is not None or request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp


def _register_health(app):
    @app.get("/healthz")
    @limiter.exempt
    def healthz():
        return {"status": "ok"}

    @app.get("/readyz")
    @limiter.exempt
    def readyz():
        try:
            db.session.execute(db.text("SELECT 1"))
            return {"status": "ready", "database": "ok"}
        except Exception:
            log.exception("readiness check failed")
            return {"status": "not_ready", "database": "error"}, 503
