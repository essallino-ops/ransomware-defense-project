"""
threat_intel.py
Enrich a raw IP address with network/reputation context using public APIs:

- ipinfo.io        -> country, ISP/org, ASN (free tier, no key needed for low volume)
- AbuseIPDB        -> abuse confidence score, whether it's a known attacker IP
                      (requires a free API key: https://www.abuseipdb.com/register)

If no AbuseIPDB key is configured, that part is skipped gracefully - the
system still works, just without the reputation score.

This is the module that answers "what do we know about this source IP's
network" (ASN, ISP, country, prior abuse reports) - the realistic
equivalent of "attacker ID" discussed in the project scope: network-level
attribution, not personal identity.
"""

import os
import json
import urllib.request
import urllib.error

from modules import db

ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY")  # set this as an env var


def _http_get_json(url, headers=None, timeout=5):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def lookup_ipinfo(ip):
    """Free, keyless lookup for country/org/ASN. Rate-limited on ipinfo's side."""
    try:
        return _http_get_json(f"https://ipinfo.io/{ip}/json")
    except Exception as e:
        return {"error": str(e)}


def lookup_abuseipdb(ip):
    """Abuse confidence score + report history. Requires a free API key."""
    if not ABUSEIPDB_API_KEY:
        return None
    try:
        return _http_get_json(
            f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90",
            headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
        )
    except Exception as e:
        return {"error": str(e)}


def enrich_ip(ip):
    """
    Look up an IP, combine sources, store in DB, and return a summary dict.
    Skips private/local addresses (nothing useful to look up there).
    """
    if ip in ("127.0.0.1", "localhost", "::1") or ip.startswith("192.168.") or ip.startswith("10."):
        return {"ip": ip, "note": "private/local address - skipped enrichment"}

    info = lookup_ipinfo(ip)
    abuse = lookup_abuseipdb(ip)

    country = info.get("country")
    isp = info.get("org")  # ipinfo returns ASN + org name combined in 'org'
    asn = info.get("org", "").split(" ")[0] if info.get("org") else None

    abuse_score = None
    is_tor = 0
    if abuse and "data" in abuse:
        abuse_score = abuse["data"].get("abuseConfidenceScore")
        # crude heuristic: AbuseIPDB usage type sometimes flags hosting/VPN ranges
        usage_type = (abuse["data"].get("usageType") or "").lower()
        is_tor = 1 if "tor" in usage_type else 0

    raw = {"ipinfo": info, "abuseipdb": abuse}
    db.upsert_ip_enrichment(ip, country, isp, asn, abuse_score, is_tor, json.dumps(raw))

    return {
        "ip": ip,
        "country": country,
        "isp": isp,
        "asn": asn,
        "abuse_score": abuse_score,
        "is_tor": bool(is_tor),
    }
