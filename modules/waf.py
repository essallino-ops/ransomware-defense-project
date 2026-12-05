"""
waf.py
A minimal, educational Web Application Firewall layer.

This is signature/pattern based (like a tiny subset of ModSecurity's OWASP
Core Rule Set) - it looks at the request path, query string and body for
patterns commonly associated with SQL injection, XSS, path traversal and
command injection, and flags/blocks requests that match.

NOTE: this is intentionally simple and transparent for a university project.
It is not a replacement for a production WAF (e.g. ModSecurity + OWASP CRS,
or Cloudflare) - see README for how this fits into a real deployment.
"""

import re

# Each tuple: (label, compiled regex). Patterns are intentionally broad
# examples of common attack signatures, not an exhaustive rule set.
SUSPICIOUS_PATTERNS = [
    ("sql_injection", re.compile(
        r"(\bunion\b.+\bselect\b"
        r"|\bor\b\s*'?\"?\s*1\s*'?\"?\s*=\s*'?\"?\s*1"
        r"|\band\b\s*'?\"?\s*1\s*'?\"?\s*=\s*'?\"?\s*1"
        r"|\bdrop\b\s+table"
        r"|--\s|;--|/\*.*\*/|\bxp_cmdshell\b"
        r"|'\s*or\s*'"
        r")", re.I)),
    ("xss", re.compile(r"(<script.*?>|javascript:|onerror\s*=|onload\s*=|<img[^>]+src=)", re.I)),
    ("path_traversal", re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|/etc/passwd|\\windows\\system32)", re.I)),
    ("command_injection", re.compile(r"(;\s*(ls|cat|whoami|wget|curl)\b|\|\s*(ls|cat|whoami)\b|`.*`|\$\(.*\))", re.I)),
    ("sensitive_file_probe", re.compile(r"(wp-config\.php|\.env$|\.git/config|id_rsa)", re.I)),
]

# Very small in-memory rate limiter: ip -> list of timestamps (seconds)
import time
from collections import defaultdict

_request_times = defaultdict(list)
RATE_LIMIT_WINDOW_SECONDS = 10
RATE_LIMIT_MAX_REQUESTS = 20  # per window, per IP


def check_rate_limit(ip):
    """Returns True if this IP is over the allowed request rate."""
    now = time.time()
    window_start = now - RATE_LIMIT_WINDOW_SECONDS
    timestamps = _request_times[ip]
    # drop old entries
    while timestamps and timestamps[0] < window_start:
        timestamps.pop(0)
    timestamps.append(now)
    return len(timestamps) > RATE_LIMIT_MAX_REQUESTS


def inspect_request(path, query_string, body_text, headers):
    """
    Inspect a request's components against known attack signatures.
    Returns (is_malicious: bool, reason: str|None)
    """
    haystacks = [path or "", query_string or "", body_text or ""]
    # also check a couple of commonly-abused headers
    haystacks.append(headers.get("Referer", "") or "")
    haystacks.append(headers.get("X-Forwarded-For", "") or "")

    for label, pattern in SUSPICIOUS_PATTERNS:
        for haystack in haystacks:
            if pattern.search(haystack):
                return True, label

    return False, None
