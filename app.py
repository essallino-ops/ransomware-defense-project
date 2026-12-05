"""
app.py
Main entry point.

What this does end-to-end for every request that hits the site:
 1. logging_middleware records IP, method, path, UA, query string, body
 2. waf.inspect_request checks it against attack signatures
 3. if malicious -> request is blocked (403) and flagged in the log
 4. if rate limit exceeded -> request is throttled (429)
 5. honeytoken routes are registered separately; any hit on them is an
    automatic high-confidence alert
 6. a background-ish enrichment call looks up the source IP's network
    info (country/ISP/ASN/abuse score) the first time we see it
 7. /dashboard renders all of this so you can see it happening live

Run with:  python app.py
Then visit http://localhost:5000/ and http://localhost:5000/dashboard
"""

from flask import Flask, request, jsonify, render_template, abort
import os
from urllib.parse import unquote_plus

from modules import db, waf, threat_intel
from modules.honeytoken import register_honeytoken_routes
from modules.alerts import send_alert

app = Flask(__name__)

# Keep track of which IPs we've already enriched this run, so we don't
# hammer the free APIs on every single request from the same visitor.
_enriched_ips = set()


def get_client_ip():
    # Respect X-Forwarded-For if running behind a reverse proxy (nginx, etc.)
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr


@app.before_request
def security_pipeline():
    ip = get_client_ip()
    ua = request.headers.get("User-Agent", "")
    body_text = ""
    try:
        body_text = request.get_data(as_text=True)[:2000]  # cap stored size
    except Exception:
        pass

    # --- Rate limiting ---
    if waf.check_rate_limit(ip):
        db.insert_request_log(
            ip, request.method, request.path, ua, request.query_string.decode(),
            body_text, 429, True, "rate_limit_exceeded"
        )
        send_alert("Rate limit exceeded", f"IP {ip} exceeded the request rate limit.")
        abort(429)

    # --- WAF signature inspection ---
    # Browsers/clients URL-encode special characters (') -> %27, space -> %20, etc),
    # so we must decode before pattern-matching or encoded payloads slip through.
    decoded_path = unquote_plus(request.path)
    decoded_query = unquote_plus(request.query_string.decode())
    decoded_body = unquote_plus(body_text) if body_text else body_text

    is_malicious, reason = waf.inspect_request(
        decoded_path, decoded_query, decoded_body, request.headers
    )

    status_code = 403 if is_malicious else 200
    db.insert_request_log(
        ip, request.method, request.path, ua, request.query_string.decode(),
        body_text, status_code, is_malicious, reason
    )

    if is_malicious:
        send_alert(
            "WAF blocked a request",
            f"IP: {ip}\nPath: {request.path}\nReason: {reason}\nUser-Agent: {ua}",
        )
        abort(403)

    # --- Passive threat-intel enrichment (first time we see this IP) ---
    if ip not in _enriched_ips:
        _enriched_ips.add(ip)
        try:
            threat_intel.enrich_ip(ip)
        except Exception as e:
            print(f"[enrichment] skipped for {ip}: {e}")


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/dashboard")
def dashboard():
    stats = db.get_stats()
    recent_requests = db.get_recent_requests(limit=100)
    honeytoken_events = db.get_recent_honeytoken_events(limit=50)
    fim_events = db.get_recent_fim_events(limit=50)

    # attach enrichment info to each request row for display
    for row in recent_requests:
        row["enrichment"] = db.get_ip_enrichment(row["ip_address"])

    return render_template(
        "dashboard.html",
        stats=stats,
        requests=recent_requests,
        honeytoken_events=honeytoken_events,
        fim_events=fim_events,
    )


@app.route("/api/stats")
def api_stats():
    return jsonify(db.get_stats())


if __name__ == "__main__":
    os.makedirs(os.path.join(os.path.dirname(__file__), "data"), exist_ok=True)
    db.init_db()
    register_honeytoken_routes(app)
    print("Security system running: http://localhost:5000  (dashboard at /dashboard)")
    app.run(host="0.0.0.0", port=5000, debug=False)
