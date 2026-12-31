"""Helpers for removing secrets from exported scan artifacts and console output."""
from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

_SENSITIVE = re.compile(
    r"(?i)\\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api[ _-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|secret|session(?:id)?|aws_secret_access_key)\\s*[:=]\\s*([^\\s,;]+)"
)
_BEARER = re.compile(r"(?i)\\b(Bearer|Basic)\\s+[A-Za-z0-9._~+/=-]+")
_GITHUB = re.compile(r"\\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\\b")
_AWS = re.compile(r"\\bAKIA[0-9A-Z]{16}\\b")
_JWT = re.compile(r"\\beyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\b")
_URL = re.compile(r"https?://[^\\s<>\\\"']+", re.IGNORECASE)


def safe_report_url(url: str) -> str:
    """Remove userinfo, query parameters, and fragments before exporting a URL."""
    try:
        parts = urlsplit(url)
        netloc = parts.netloc.rsplit("@", 1)[-1]
        return urlunsplit((parts.scheme, netloc, parts.path, "", ""))
    except ValueError:
        return "[invalid URL]"


def sanitize_report_text(value: object) -> str:
    """Redact common credentials and sensitive URL components in untrusted text."""
    text = str(value if value is not None else "")
    text = _BEARER.sub(r"\\1 [REDACTED]", text)
    text = _SENSITIVE.sub(r"\\1=[REDACTED]", text)
    text = _GITHUB.sub("[REDACTED TOKEN]", text)
    text = _AWS.sub("[REDACTED AWS KEY]", text)
    text = _JWT.sub("[REDACTED JWT]", text)
    return _URL.sub(lambda match: safe_report_url(match.group(0)), text)


def sanitize_report_data(value):
    """Recursively sanitize string values and keys before JSON/SARIF serialization."""
    if isinstance(value, str):
        return sanitize_report_text(value)
    if isinstance(value, dict):
        sanitized = {}
        for key, item in value.items():
            safe_key = sanitize_report_text(key) if isinstance(key, str) else key
            if safe_key in sanitized:
                suffix = 2
                candidate = f"{safe_key}#{suffix}"
                while candidate in sanitized:
                    suffix += 1
                    candidate = f"{safe_key}#{suffix}"
                safe_key = candidate
            sanitized[safe_key] = sanitize_report_data(item)
        return sanitized
    if isinstance(value, list):
        return [sanitize_report_data(item) for item in value]
    if isinstance(value, tuple):
        return tuple(sanitize_report_data(item) for item in value)
    return value
