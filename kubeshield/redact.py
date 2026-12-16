"""Remove token-like strings from anything that is logged or returned in errors."""
import logging
import re

_PATTERNS = [
    re.compile(r"ya29\.[\w.-]{20,}"),                                  # Google OAuth access token
    re.compile(r"eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{10,}"),              # JWT
    re.compile(r"(?i)(bearer\s+)[\w.~+/=-]{12,}"),
    re.compile(r"(?i)((?:token|password|secret|passwd|api[_-]?key)[\"']?\s*[:=]\s*[\"']?)[^\s\"',;]{4,}"),
    re.compile(r"[A-Za-z0-9+/]{200,}={0,2}"),                          # long base64 blobs (certs, keys)
]


MAX_TEXT = 8000  # errors, log lines and evidence; some patterns are quadratic and object fields can be a megabyte


def redact(text) -> str:
    text = str(text)[:MAX_TEXT]
    for pattern in _PATTERNS:
        text = pattern.sub(lambda m: (m.group(1) if m.groups() else "") + "[REDACTED]", text)
    return text


class RedactingFilter(logging.Filter):
    def filter(self, record):
        record.msg = redact(record.getMessage())
        record.args = ()
        return True
