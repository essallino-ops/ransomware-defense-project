"""
server_monitor
Protects and monitors a website (the original project's Flask demo site),
hardened and connected to the central platform.

Pipeline for every request (see create_monitor_app):
  1. resolve client IP (X-Forwarded-For only from configured trusted proxies)
  2. honeytoken check (before the WAF, so bait hits are always recorded)
  3. rate limit (bounded memory, throttled alerts)
  4. WAF signature inspection (multi-round decoding)
  5. after the response: log the REAL status code, redacted, to local SQLite
  6. security events -> local SQLite queue -> central API (shared.uploader)
  7. background threat-intel enrichment for public IPs only
"""

import os
import time

from flask import Flask, abort, g, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix

from shared.events import new_event
from shared.queue import EventQueue
from server_monitor import honeytoken, waf
from server_monitor.alerts import Alerter
from server_monitor.ratelimit import RateLimiter
from server_monitor.redaction import redact_query, redact_text
from server_monitor.storage import RequestLogStore
from server_monitor.threat_intel import ThreatIntel

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULTS = {
    "DATA_DIR": os.path.join(PROJECT_ROOT, "data", "server_monitor"),
    "TRUSTED_PROXY_COUNT": 0,          # set to 1 when running behind nginx/a load balancer
    "RATE_LIMIT_MAX": 60,
    "RATE_LIMIT_WINDOW": 10,
    "THREAT_INTEL_ENABLED": False,     # opt-in: sends public IPs to ipinfo.io / AbuseIPDB
    "MAX_CONTENT_LENGTH": 1 * 1024 * 1024,
    "LOG_RETENTION_DAYS": 30,
}


class MonitorContext:
    def __init__(self, cfg):
        os.makedirs(cfg["DATA_DIR"], exist_ok=True)
        self.cfg = cfg
        self.store = RequestLogStore(os.path.join(cfg["DATA_DIR"], "requests.db"), cfg["LOG_RETENTION_DAYS"])
        self.queue = EventQueue(os.path.join(cfg["DATA_DIR"], "event_queue.db"))
        self.limiter = RateLimiter(cfg["RATE_LIMIT_MAX"], cfg["RATE_LIMIT_WINDOW"])
        self.alerter = Alerter()
        self.intel = ThreatIntel(enabled=cfg["THREAT_INTEL_ENABLED"], on_result=self.store.save_enrichment)

    def emit(self, event_type, severity, message, **kw):
        """Queue a security event for the central platform."""
        ev = new_event(event_type, severity, "server_monitor", message, **kw)
        self.queue.enqueue(ev)
        return ev


def create_monitor_app(overrides=None):
    cfg = dict(DEFAULTS)
    for key in DEFAULTS:
        env = os.environ.get(f"MONITOR_{key}")
        if env is not None:
            cfg[key] = env if isinstance(DEFAULTS[key], str) else type(DEFAULTS[key])(int(env))
    cfg.update(overrides or {})

    app = Flask(__name__, template_folder="templates")
    app.config["MAX_CONTENT_LENGTH"] = cfg["MAX_CONTENT_LENGTH"]
    if int(cfg["TRUSTED_PROXY_COUNT"]) > 0:
        n = int(cfg["TRUSTED_PROXY_COUNT"])
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=n, x_proto=n, x_host=n)
    ctx = MonitorContext(cfg)
    app.extensions["monitor"] = ctx

    @app.before_request
    def security_pipeline():
        g.start = time.monotonic()
        g.waf_reason = None
        g.flagged = False
        g.body_excerpt = None
        ip = request.remote_addr or "0.0.0.0"
        ua = request.headers.get("User-Agent", "")[:300]

        # 1) honeytoken first (audit B1)
        token = honeytoken.match(request.path)
        if token:
            g.flagged, g.waf_reason = True, f"honeytoken:{token}"
            ctx.emit("honeytoken_triggered", "high",
                     f"Honeytoken '{token}' accessed from {ip}",
                     src_ip=ip, details={"token": token, "method": request.method, "user_agent": ua})
            ctx.alerter.send("Honeytoken triggered", f"Bait '{token}' accessed. Source IP: {ip}", key=f"ht:{ip}:{token}")
            ctx.intel.submit(ip)
            return honeytoken.FAKE_CONTENTS[token], 200, {"Content-Type": "text/plain; charset=utf-8"}

        # 2) rate limit
        if ctx.limiter.hit(ip):
            g.flagged, g.waf_reason = True, "rate_limit_exceeded"
            if ctx.limiter.should_alert(ip):
                ctx.emit("rate_limit_exceeded", "medium", f"Rate limit exceeded by {ip}",
                         src_ip=ip, details={"limit": cfg["RATE_LIMIT_MAX"], "window_s": cfg["RATE_LIMIT_WINDOW"]})
                ctx.alerter.send("Rate limit exceeded", f"IP {ip} exceeded the request rate.", key=f"rl:{ip}")
            abort(429)

        # 3) WAF
        body = ""
        if request.content_length and request.mimetype in (
                "application/x-www-form-urlencoded", "application/json", "text/plain", "text/xml", "application/xml"):
            body = request.get_data(as_text=True)[:waf.MAX_INSPECT_CHARS]
        malicious, rule, fragment = waf.inspect_request(
            request.path, request.query_string.decode("latin-1"), body, request.headers)
        if malicious:
            g.flagged, g.waf_reason = True, rule
            g.body_excerpt = redact_text(body)
            ctx.emit("waf_block", "medium", f"WAF blocked {rule} from {ip}", src_ip=ip,
                     details={"rule": rule, "match": redact_text(fragment, 120), "path": request.path[:300],
                              "method": request.method, "user_agent": ua})
            ctx.alerter.send("WAF blocked a request", f"IP {ip} rule={rule} path={request.path[:200]}",
                             key=f"waf:{ip}:{rule}")
            ctx.intel.submit(ip)
            abort(403)

    @app.after_request
    def log_and_harden(resp):
        # Security headers for the protected site
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        resp.headers.setdefault("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        # Real status code is logged here (audit B2). Static files are not logged.
        if not request.path.startswith("/static/"):
            ctx.store.log_request(
                ip_address=request.remote_addr or "0.0.0.0",
                method=request.method,
                path=request.path[:500],
                user_agent=request.headers.get("User-Agent", "")[:300],
                query_string=redact_query(request.query_string.decode("latin-1")),
                body_excerpt=getattr(g, "body_excerpt", None),
                body_length=request.content_length or 0,
                status_code=resp.status_code,
                flagged_as_malicious=int(getattr(g, "flagged", False)),
                waf_reason=getattr(g, "waf_reason", None),
                duration_ms=int((time.monotonic() - g.get("start", time.monotonic())) * 1000),
            )
        return resp

    @app.route("/")
    def home():
        return render_template("site_index.html")

    @app.route("/healthz")
    def healthz():
        return {"status": "ok", "queue": ctx.queue.stats()}

    @app.errorhandler(413)
    def too_large(_e):
        return "Request too large", 413

    return app
