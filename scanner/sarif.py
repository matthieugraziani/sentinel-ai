"""SARIF 2.1.0 export for GitHub Code Scanning interoperability."""
from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit, urlunsplit

from scanner.http_scanner import ScanResult

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _safe_uri(url: str) -> str:
    """Remove query strings and fragments to avoid exporting URL secrets."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _rule_id(owasp_id: str, title: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:48]
    category = re.sub(r"[^A-Za-z0-9]+", "-", owasp_id).strip("-")
    return f"sentinelai/{category}/{slug or 'finding'}"


def to_sarif(result: ScanResult) -> dict:
    """Convert a scan result into a SARIF 2.1.0 document."""
    rules: dict[str, dict] = {}
    results = []
    safe_uri = _safe_uri(result.url)

    for finding in result.findings:
        rule_id = _rule_id(finding.owasp_id, finding.title)
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description},
                "help": {"text": finding.remediation or finding.description},
                "properties": {
                    "tags": ["security", "owasp", finding.owasp_id],
                    "precision": "medium",
                },
            }

        fingerprint_source = "|".join(
            (rule_id, safe_uri, finding.severity, finding.title)
        )
        fingerprint = hashlib.sha256(fingerprint_source.encode("utf-8")).hexdigest()
        results.append(
            {
                "ruleId": rule_id,
                "level": _LEVELS.get(finding.severity, "warning"),
                "message": {"text": finding.description or finding.title},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": safe_uri},
                        }
                    }
                ],
                "partialFingerprints": {
                    "sentinelai/v1": fingerprint,
                },
                "properties": {
                    "severity": finding.severity,
                    "owaspId": finding.owasp_id,
                    "remediation": finding.remediation,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SentinelAI",
                        "informationUri": "https://github.com/matthieugraziani/sentinel-ai",
                        "semanticVersion": "0.1.0",
                        "rules": list(rules.values()),
                    }
                },
                "automationDetails": {
                    "id": "sentinelai/http-scan",
                },
                "results": results,
            }
        ],
    }
