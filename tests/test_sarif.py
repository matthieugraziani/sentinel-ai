"""Tests for SARIF report conversion."""
from __future__ import annotations

from scanner.http_scanner import Finding, ScanResult
from scanner.sarif import to_sarif


def test_sarif_document_uses_version_2_1_0():
    result = ScanResult(url="https://example.com")
    document = to_sarif(result)

    assert document["version"] == "2.1.0"
    assert len(document["runs"]) == 1
    assert document["runs"][0]["tool"]["driver"]["name"] == "SentinelAI"
    assert document["runs"][0]["results"] == []


def test_sarif_maps_severity_and_owasp_metadata():
    result = ScanResult(url="https://example.com")
    result.findings.append(
        Finding(
            "A03:2021",
            "Reflected input",
            "medium",
            "Unescaped input may be reflected.",
            remediation="Apply context-aware output encoding.",
        )
    )

    run = to_sarif(result)["runs"][0]
    finding = run["results"][0]

    assert finding["level"] == "warning"
    assert finding["properties"]["owaspId"] == "A03:2021"
    assert finding["ruleId"] in [rule["id"] for rule in run["tool"]["driver"]["rules"]]
    assert finding["properties"]["remediation"] == "Apply context-aware output encoding."


def test_sarif_does_not_export_query_parameter_values():
    result = ScanResult(url="https://example.com/search?token=secret-value")
    result.findings.append(Finding("A05:2021", "Test finding", "high", "Description"))

    finding = to_sarif(result)["runs"][0]["results"][0]
    uri = finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]

    assert uri == "https://example.com/search"
    assert "secret-value" not in str(to_sarif(result))



def test_sarif_removes_userinfo_query_and_fragment():
    result = ScanResult(
        url="https://user:password@example.com/path?token=sarif-secret#section"
    )

    document = to_sarif(result)

    assert "user" not in str(document)
    assert "password" not in str(document)
    assert "sarif-secret" not in str(document)
    assert "#section" not in str(document)


def test_sarif_redacts_credentials_in_finding_text():
    result = ScanResult(url="https://example.com")
    result.findings.append(
        Finding(
            "A05:2021",
            "Finding",
            "high",
            "Authorization: Bearer sarif-bearer-secret",
            evidence="Cookie: sessionid=sarif-cookie-secret",
            remediation="Use API key=sarif-api-secret",
        )
    )

    document = str(to_sarif(result))

    for secret in ("sarif-bearer-secret", "sarif-cookie-secret", "sarif-api-secret"):
        assert secret not in document
