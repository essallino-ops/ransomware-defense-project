"""
server_monitor/honeytoken.py
Honeytoken (canary URL) routes - kept from the original project.

There is no legitimate reason for a visitor to request these paths, so any
hit is a high-confidence reconnaissance signal. Fix vs original (audit B1):
honeytoken paths are checked BEFORE the WAF, so `/wp-config.php.bak` is now
recorded instead of being blocked by the sensitive-file rule.
"""

HONEYTOKENS = {
    "/database_backup.sql": "database_backup.sql",
    "/admin_credentials.txt": "admin_credentials.txt",
    "/wp-config.php.bak": "wp-config.php.bak",
    "/.env.backup": ".env.backup",
}

# Clearly fake decoy content - contains no real secret.
FAKE_CONTENTS = {
    "database_backup.sql": "-- MySQL dump (decoy)\n-- This is a honeytoken file. Access to this path has been logged.\n",
    "admin_credentials.txt": "admin:REDACTED (decoy credential - honeytoken)\n",
    "wp-config.php.bak": "<?php // decoy config - honeytoken ?>\n",
    ".env.backup": "DB_PASSWORD=decoy_value_honeytoken\n",
}


def match(path):
    """Return the honeytoken name for this path, or None."""
    return HONEYTOKENS.get(path)
