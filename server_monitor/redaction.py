"""
server_monitor/redaction.py
Removes secrets/personal data before anything is logged (fixes audit S2).

Policy:
  - request bodies of normal (non-malicious) requests are NOT stored at all
  - for blocked requests only a short, redacted excerpt is stored
  - query-string / form values whose key looks sensitive are replaced
"""

import re
from urllib.parse import parse_qsl, urlencode

SENSITIVE_KEY_RE = re.compile(
    r"(pass(word|wd)?|pwd|secret|token|api[-_]?key|auth|session|cookie|card|cvv|ssn|pin|otp|credential)",
    re.I,
)
INLINE_SECRET_RE = re.compile(
    r"((?:pass(?:word|wd)?|pwd|secret|token|api[-_]?key|auth\w*)\s*[=:]\s*)([^&\s\"',;]+)", re.I
)
MAX_EXCERPT = 300


def redact_query(qs):
    if not qs:
        return ""
    try:
        pairs = parse_qsl(qs, keep_blank_values=True)
    except ValueError:
        return redact_text(qs)
    if not pairs:
        return redact_text(qs)
    return urlencode([(k, "[REDACTED]" if SENSITIVE_KEY_RE.search(k) else v) for k, v in pairs])[:1000]


def redact_text(text, limit=MAX_EXCERPT):
    if not text:
        return ""
    return INLINE_SECRET_RE.sub(r"\1[REDACTED]", text)[:limit]
