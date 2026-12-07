"""
serve_lan.py - serve the dashboard over HTTPS on the LOCAL network (testing / small office).

    powershell -ExecutionPolicy Bypass -File scripts\\lan_cert.ps1     # once (and when the IP changes)
    python serve_lan.py                                                # https://<LAN-IP>:8443

* TLS is terminated by cheroot with Python's own ssl module (TLS 1.2+), using
  the certificate from instance\\tls\\ (signed by your own local CA).
* Session cookies are marked Secure; client IPs are real (no proxy in between),
  so login rate limiting and audit logs see the actual device address.
* Other devices need Windows Firewall to allow the port (Private network only)
  and should trust instance\\tls\\rdf-lan-ca.crt (agents: pair --ca-bundle).
* Not for exposure to the internet - use a real server/reverse proxy for that
  (docs/DEPLOYMENT.md).

Env: LAN_HOST (default 0.0.0.0), LAN_PORT (default 8443), THREADS (default 16).
"""

import os
import ssl
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
TLS_DIR = os.path.join(ROOT, "instance", "tls")


def main():
    cert, key = os.path.join(TLS_DIR, "server.crt"), os.path.join(TLS_DIR, "server.key")
    if not (os.path.exists(cert) and os.path.exists(key)):
        print("No certificate yet. Run: powershell -ExecutionPolicy Bypass -File scripts\\lan_cert.ps1")
        return 2
    os.environ["SESSION_COOKIE_SECURE"] = "true"   # HTTPS only: cookies never travel in clear text
    os.environ["RDF_LOCAL_CA_FILE"] = "rdf-lan-ca.crt"  # shown in the pairing instructions
    from cheroot import wsgi
    from cheroot.ssl.builtin import BuiltinSSLAdapter

    from wsgi import app

    host = os.environ.get("LAN_HOST", "0.0.0.0")
    port = int(os.environ.get("LAN_PORT", 8443))
    server = wsgi.Server((host, port), app, numthreads=int(os.environ.get("THREADS", 16)),
                         max=-1, request_queue_size=64, timeout=30,
                         server_name="rdf-dashboard")
    adapter = BuiltinSSLAdapter(cert, key)
    adapter.context.minimum_version = ssl.TLSVersion.TLSv1_2
    server.ssl_adapter = adapter
    server.max_request_body_size = app.config["MAX_CONTENT_LENGTH"] + 64 * 1024
    print(f"Serving HTTPS on https://{host}:{port}  (cookies Secure={app.config['SESSION_COOKIE_SECURE']})")
    try:
        server.start()
    except KeyboardInterrupt:
        server.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
