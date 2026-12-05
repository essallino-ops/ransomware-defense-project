"""
server_monitor/threat_intel.py
IP enrichment (ipinfo.io + optional AbuseIPDB), hardened (audit S4, S11):
  - the value is parsed with `ipaddress`; anything that is not a valid,
    globally-routable IP is never sent to a third party
  - lookups run on a small background thread pool, never inside the request
  - a bounded TTL cache prevents repeated lookups and quota exhaustion
  - query parameters are URL-encoded (no parameter injection)

Reminder: IP / ASN / ISP data are technical indicators only. They do NOT
identify a person: addresses can be shared, spoofed at the network level,
or belong to VPN/Tor/proxy/cloud providers.
"""

import ipaddress
import json
import logging
import os
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlencode

log = logging.getLogger("server_monitor.threat_intel")


def is_public_ip(value):
    try:
        ip = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        return False
    return ip.is_global and not ip.is_multicast


class ThreatIntel:
    def __init__(self, enabled=True, abuseipdb_key=None, cache_ttl=3600 * 6, max_cache=5000,
                 on_result=None, http_get=None):
        self.enabled = enabled
        self.abuseipdb_key = abuseipdb_key if abuseipdb_key is not None else os.environ.get("ABUSEIPDB_API_KEY")
        self.cache_ttl = cache_ttl
        self.max_cache = max_cache
        self.on_result = on_result
        self._http_get = http_get or self._default_get
        self._cache = {}
        self._pending = set()
        self._lock = threading.Lock()
        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="threatintel")

    @staticmethod
    def _default_get(url, headers=None):
        req = urllib.request.Request(url, headers=headers or {})
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read(64_000).decode("utf-8"))

    def get_cached(self, ip):
        with self._lock:
            item = self._cache.get(ip)
            if item and time.monotonic() - item[0] < self.cache_ttl:
                return item[1]
        return None

    def submit(self, ip):
        """Queue a background lookup. Returns False if skipped."""
        if not self.enabled or not is_public_ip(ip):
            return False
        with self._lock:
            if ip in self._pending or len(self._pending) > 100:
                return False
            item = self._cache.get(ip)
            if item and time.monotonic() - item[0] < self.cache_ttl:
                return False
            self._pending.add(ip)
        self._pool.submit(self._run, ip)
        return True

    def _run(self, ip):
        try:
            result = self.lookup(ip)
            with self._lock:
                if len(self._cache) >= self.max_cache:
                    self._cache.pop(next(iter(self._cache)))
                self._cache[ip] = (time.monotonic(), result)
            if self.on_result:
                self.on_result(ip, result)
        except Exception as e:
            log.info("enrichment failed for %s: %s", ip, type(e).__name__)
        finally:
            with self._lock:
                self._pending.discard(ip)

    def lookup(self, ip):
        if not is_public_ip(ip):
            return {"ip": ip, "note": "non-public address - not enriched"}
        ip = str(ipaddress.ip_address(ip))
        info = {}
        try:
            info = self._http_get(f"https://ipinfo.io/{quote(ip)}/json")
        except Exception as e:
            info = {"error": type(e).__name__}
        abuse = None
        if self.abuseipdb_key:
            try:
                abuse = self._http_get(
                    "https://api.abuseipdb.com/api/v2/check?" + urlencode({"ipAddress": ip, "maxAgeInDays": 90}),
                    headers={"Key": self.abuseipdb_key, "Accept": "application/json"},
                )
            except Exception as e:
                abuse = {"error": type(e).__name__}
        org = info.get("org") or ""
        data = (abuse or {}).get("data") or {}
        return {
            "ip": ip,
            "country": info.get("country"),
            "isp": org or None,
            "asn": org.split(" ")[0] if org.startswith("AS") else None,
            "abuse_score": data.get("abuseConfidenceScore"),
            "usage_type": data.get("usageType"),
            "is_tor": bool(data.get("isTor")) if "isTor" in data else None,
            "note": "Technical indicator only - not proof of identity.",
        }
