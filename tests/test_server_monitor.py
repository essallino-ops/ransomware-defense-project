"""Server Monitor: regression tests for every audit finding fixed in Phase 2."""

import pytest

from server_monitor import create_monitor_app
from server_monitor.ratelimit import RateLimiter
from server_monitor.redaction import redact_query, redact_text
from server_monitor.threat_intel import ThreatIntel, is_public_ip
from server_monitor import waf


@pytest.fixture()
def mon(tmp_path):
    app = create_monitor_app({"DATA_DIR": str(tmp_path), "RATE_LIMIT_MAX": 20})
    app.testing = True
    ctx = app.extensions["monitor"]
    return app.test_client(), ctx


def queued_types(ctx):
    return [e["event_type"] for e in ctx.queue.fetch_batch(1000)]


def test_home_ok_and_security_headers(mon):
    c, _ = mon
    r = c.get("/")
    assert r.status_code == 200
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors" in r.headers["Content-Security-Policy"]


def test_no_public_dashboard(mon):
    """Audit S1: the old public /dashboard and /api/stats are gone from the protected site."""
    c, _ = mon
    assert c.get("/dashboard").status_code == 404
    assert c.get("/api/stats").status_code == 404


@pytest.mark.parametrize("path", ["/database_backup.sql", "/admin_credentials.txt", "/wp-config.php.bak", "/.env.backup"])
def test_every_honeytoken_is_recorded(mon, path):
    """Audit B1: /wp-config.php.bak used to be blocked by the WAF before being recorded."""
    c, ctx = mon
    r = c.get(path)
    assert r.status_code == 200
    assert "honeytoken" in r.get_data(as_text=True).lower() or "decoy" in r.get_data(as_text=True).lower()
    assert queued_types(ctx) == ["honeytoken_triggered"]


def test_real_status_code_logged(mon):
    """Audit B2: a 404 used to be stored as 200."""
    c, ctx = mon
    assert c.get("/does-not-exist").status_code == 404
    assert ctx.store.recent(1)[0]["status_code"] == 404


def test_sqli_blocked_single_and_double_encoded(mon):
    """Audit S5: double URL-encoding bypassed the WAF."""
    c, ctx = mon
    assert c.get("/?id=1%27%20OR%20%271%27%3D%271").status_code == 403
    assert c.get("/?id=1%2527%2520OR%2520%25271%2527%253D%25271").status_code == 403
    assert queued_types(ctx).count("waf_block") == 2


def test_benign_text_not_blocked(mon):
    """Audit S13: 'hello -- world' was a false positive."""
    c, _ = mon
    assert c.post("/", data="hello -- world", content_type="text/plain").status_code == 405  # route is GET only, not 403


def test_xss_and_traversal_blocked(mon):
    c, _ = mon
    assert c.get("/?q=<script>alert(1)</script>").status_code == 403
    assert c.get("/static/..%2f..%2fetc/passwd").status_code in (403, 404)
    assert c.get("/?f=../../etc/passwd").status_code == 403


def test_spoofed_xff_ignored_without_trusted_proxy(mon):
    """Audit S3: X-Forwarded-For was trusted from anyone."""
    c, ctx = mon
    c.get("/", headers={"X-Forwarded-For": "8.8.8.8"})
    assert ctx.store.recent(1)[0]["ip_address"] == "127.0.0.1"


def test_rotating_xff_cannot_bypass_rate_limit(mon):
    c, ctx = mon
    codes = [c.get("/", headers={"X-Forwarded-For": f"1.1.1.{i}"}).status_code for i in range(30)]
    assert codes.count(429) == 10
    # alert/event throttled: only one rate-limit event for the burst (audit S8)
    assert queued_types(ctx).count("rate_limit_exceeded") == 1


def test_trusted_proxy_mode_uses_xff(tmp_path):
    app = create_monitor_app({"DATA_DIR": str(tmp_path), "TRUSTED_PROXY_COUNT": 1})
    c = app.test_client()
    c.get("/", headers={"X-Forwarded-For": "203.0.113.7"})
    assert app.extensions["monitor"].store.recent(1)[0]["ip_address"] == "203.0.113.7"


def test_password_not_stored(mon):
    """Audit S2: request bodies (with passwords) were stored and shown publicly."""
    c, ctx = mon
    c.post("/?password=hunter2&x=1", data="user=a&password=secret123")
    c.post("/", data="user=a&password=secret123&q=<script>x</script>")  # blocked -> excerpt kept, redacted
    dump = str(ctx.store.recent(10)) + str(ctx.queue.fetch_batch(100))
    assert "secret123" not in dump and "hunter2" not in dump


def test_request_size_limit(mon):
    c, _ = mon
    assert c.post("/", data="a" * (2 * 1024 * 1024), content_type="text/plain").status_code == 413


def test_ratelimiter_memory_bounded():
    rl = RateLimiter(max_requests=5, window_seconds=10, max_tracked=100)
    for i in range(10_000):
        rl.hit(f"ip{i}")
    assert rl.tracked() == 100


def test_redaction_helpers():
    assert "secret" not in redact_query("user=bob&password=secret&api_key=secret")
    assert "user=bob" in redact_query("user=bob&password=secret")
    assert "s3cr3t" not in redact_text("token=s3cr3t and pwd: s3cr3t")


def test_threat_intel_only_public_ips():
    """Audit S4/S11: private/invalid values must never reach third-party APIs."""
    calls = []
    ti = ThreatIntel(enabled=True, http_get=lambda url, headers=None: calls.append(url) or {})
    for bad in ["10.1.2.3", "172.16.5.4", "192.168.0.1", "127.0.0.1", "::1", "fd00::1",
                "169.254.1.1", "8.8.8.8/../../x", "1.2.3.4&key=x", "not-an-ip"]:
        assert ti.submit(bad) is False
    assert not is_public_ip("172.31.255.255")
    ti.lookup("8.8.8.8")
    assert calls == ["https://ipinfo.io/8.8.8.8/json"]


def test_waf_rules_direct():
    assert waf.inspect_request("/", "id=1 UNION SELECT pass FROM users", "", {})[0]
    assert waf.inspect_request("/", "cmd=;whoami", "", {})[0]
    assert not waf.inspect_request("/", "q=union station tickets", "", {})[0]
    assert not waf.inspect_request("/", "", "a normal comment -- with dashes", {})[0]
