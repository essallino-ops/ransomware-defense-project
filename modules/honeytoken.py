"""
honeytoken.py
Canary-file / honeytoken logic.

Idea: we expose a handful of fake "juicy" files (e.g. database_backup.sql,
admin_credentials.txt) that a legitimate user of the site would never
request. Any access to these paths is - by definition - suspicious, so we
log it immediately with full detail and fire an alert.

This is one of the highest-signal, lowest-false-positive detection
techniques available, because there is no legitimate reason for these
URLs to ever be requested.
"""

from modules import db
from modules.alerts import send_alert

# name -> (route path, fake content shown if someone actually fetches it)
HONEYTOKENS = {
    "database_backup.sql": "/database_backup.sql",
    "admin_credentials.txt": "/admin_credentials.txt",
    "wp-config.php.bak": "/wp-config.php.bak",
    ".env.backup": "/.env.backup",
}

FAKE_CONTENTS = {
    "database_backup.sql": (
        "-- MySQL dump (decoy)\n"
        "-- This is a honeytoken file. Access to this path has been logged.\n"
    ),
    "admin_credentials.txt": "admin:REDACTED (decoy credential - honeytoken)\n",
    "wp-config.php.bak": "<?php // decoy config - honeytoken ?>\n",
    ".env.backup": "DB_PASSWORD=decoy_value_honeytoken\n",
}


def register_honeytoken_routes(app):
    for token_name, route in HONEYTOKENS.items():
        def make_view(token_name=token_name):
            def view():
                from flask import request
                ip = request.headers.get("X-Forwarded-For", request.remote_addr)
                ua = request.headers.get("User-Agent", "")
                db.insert_honeytoken_event(ip, ua, token_name, request.method)
                send_alert(
                    title="Honeytoken triggered",
                    message=(
                        f"Bait file '{token_name}' was accessed.\n"
                        f"Source IP: {ip}\nUser-Agent: {ua}\n"
                        f"This indicates active reconnaissance or an automated scanner/attacker."
                    ),
                )
                return FAKE_CONTENTS[token_name], 200, {"Content-Type": "text/plain"}
            return view

        app.add_url_rule(
            route,
            endpoint=f"honeytoken_{token_name}",
            view_func=make_view(),
            methods=["GET", "POST"],
        )
