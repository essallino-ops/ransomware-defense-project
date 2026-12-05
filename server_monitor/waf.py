"""
server_monitor/waf.py
Minimal, educational signature-based WAF (hardened version of modules/waf.py).

IMPORTANT: this is a teaching-grade filter, NOT production protection.
Regex signatures can always be bypassed by sufficiently creative encoding.
For a real deployment put a real WAF in front (ModSecurity + OWASP CRS,
Cloudflare, AWS WAF, ...). This layer is still useful as a detection
sensor that feeds security events into the platform.

Changes vs the original (audit S5, S13):
  - inputs are URL-decoded repeatedly (up to 3 rounds) so double/triple
    encoding (%2527 -> %27 -> ') no longer slips through
  - NUL bytes and whitespace runs are normalised
  - the SQL comment rule now requires SQL context, so plain text such as
    "hello -- world" is no longer blocked
  - X-Forwarded-For is no longer treated as attack surface here (the client
    IP is resolved separately, from trusted proxies only)
"""

import re
from urllib.parse import unquote_plus

MAX_DECODE_ROUNDS = 3
MAX_INSPECT_CHARS = 16_384

SUSPICIOUS_PATTERNS = [
    ("sql_injection", re.compile(
        r"(\bunion\b[\s\S]{0,40}\bselect\b"
        r"|\bor\b\s*['\"]?\s*\d+\s*['\"]?\s*=\s*['\"]?\s*\d+"
        r"|\band\b\s*['\"]?\s*\d+\s*['\"]?\s*=\s*['\"]?\s*\d+"
        r"|'\s*or\s*'[^']*'\s*=\s*'"
        r"|\bdrop\s+table\b|\bxp_cmdshell\b|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\("
        r"|['\"]\s*(--|#|/\*)"          # quote immediately followed by a SQL comment
        r"|;\s*(--|drop|select|insert|update|delete)\b"
        r")", re.I)),
    ("xss", re.compile(r"(<\s*script\b|javascript\s*:|\bon(error|load|mouseover|focus)\s*=|<\s*iframe\b|<\s*svg[^>]*\bon\w+\s*=)", re.I)),
    ("path_traversal", re.compile(r"(\.\./|\.\.\\|/etc/passwd|\\windows\\system32|c:\\windows)", re.I)),
    ("command_injection", re.compile(
        r"(;\s*(ls|cat|whoami|wget|curl|powershell|cmd)\b|\|\s*(ls|cat|whoami|powershell)\b|`[^`]{1,100}`|\$\([^)]{1,100}\))", re.I)),
    ("sensitive_file_probe", re.compile(r"(wp-config\.php$|/\.env$|/\.git/(config|HEAD)|id_rsa\b|/\.htpasswd)", re.I)),
]


def normalise(value):
    """Decode up to MAX_DECODE_ROUNDS times and strip obfuscation characters."""
    if not value:
        return ""
    value = value[:MAX_INSPECT_CHARS]
    for _ in range(MAX_DECODE_ROUNDS):
        decoded = unquote_plus(value)
        if decoded == value:
            break
        value = decoded
    value = value.replace("\x00", "")
    return re.sub(r"\s+", " ", value)


def inspect_request(path, query_string, body_text, headers):
    """
    Inspect a request against attack signatures.
    Returns (is_malicious, rule_label, matched_fragment).
    matched_fragment is a short excerpt (<= 80 chars) for the analyst.
    """
    haystacks = [
        ("path", normalise(path)),
        ("query", normalise(query_string)),
        ("body", normalise(body_text)),
        ("referer", normalise(headers.get("Referer", ""))),
        ("user_agent", normalise(headers.get("User-Agent", ""))),
    ]
    for label, pattern in SUSPICIOUS_PATTERNS:
        for where, hay in haystacks:
            if label == "sensitive_file_probe" and where != "path":
                continue
            m = pattern.search(hay)
            if m:
                return True, label, f"{where}: {m.group(0)[:80]}"
    return False, None, None
