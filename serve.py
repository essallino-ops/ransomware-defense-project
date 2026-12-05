"""
serve.py - production-grade WSGI server on Windows (waitress).

    python serve.py                  # listens on 127.0.0.1:8000
    set HOST / PORT / THREADS env vars to change

HTTPS must be terminated in front of this (IIS / Caddy / nginx / the cloud
load balancer). Set TRUSTED_PROXY_COUNT=1 when behind exactly one proxy.
"""

import os

from waitress import serve

from wsgi import app

if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", 8000))
    print(f"Serving with waitress on http://{host}:{port}")
    serve(app, host=host, port=port, threads=int(os.environ.get("THREADS", 8)),
          max_request_body_size=app.config["MAX_CONTENT_LENGTH"] + 64 * 1024)
