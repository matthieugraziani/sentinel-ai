"""Helpers for removing URL secrets from exported scan artifacts."""
from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit


def safe_report_url(url: str) -> str:
    """Remove userinfo, query parameters, and fragments before exporting a URL."""
    try:
        parts = urlsplit(url)
        # Credentials are rejected by target validation, but strip userinfo here
        # as defense in depth for manually constructed ScanResult objects.
        netloc = parts.netloc.rsplit("@", 1)[-1]
        return urlunsplit((parts.scheme, netloc, parts.path, "", ""))
    except ValueError:
        # Report generation should not fail for a manually supplied malformed URL.
        return "[invalid URL]"
