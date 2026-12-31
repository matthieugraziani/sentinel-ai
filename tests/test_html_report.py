"""Tests for the standalone HTML report renderer."""
from __future__ import annotations

from types import SimpleNamespace

from scanner.html_report import render_html
from scanner.http_scanner import Finding, ScanResult
from scanner.owasp_scorer import build_report


def test_html_report_contains_scan_summary_and_findings():
    result = ScanResult(url="https://example.com")
    result.findings.append(
        Finding(
            "A03:2021",
            "Reflected input",
            "medium",
            "Potentially unsafe reflection.",
            evidence="Parameter q reflected.",
            remediation="Encode output.",
        )
    )

    document = render_html(result, build_report(result))

    assert "<!doctype html>" in document
    assert "SentinelAI" in document
    assert "Reflected input" in document
    assert 'data-severity="medium"' in document
    assert "OWASP categories" in document


def test_html_report_escapes_untrusted_content():
    result = ScanResult(url='https://example.com/?q="><script>alert(1)</script>')
    result.findings.append(
        Finding(
            "A03:2021",
            '<script>alert("x")</script>',
            "high",
            '<img src=x onerror="alert(1)">',
        )
    )

    document = render_html(result, build_report(result))

    assert "<script>alert(1)</script>" not in document
    assert '<script>alert("x")</script>' not in document
    assert "&lt;script&gt;" in document
    assert "&lt;img" in document


def test_html_report_includes_optional_ai_remediation_plan():
    result = ScanResult(url="https://example.com")
    analysis = SimpleNamespace(
        executive_summary="Summary",
        top_priority="Fix CSP",
        attack_narrative="No exploit attempted.",
        remediation_plan=["Set a strict CSP."],
        source="mock",
        confidence=0.9,
    )

    document = render_html(result, build_report(result), analysis)

    assert "AI analysis" in document
    assert "Set a strict CSP." in document



def test_html_report_redacts_query_and_fragment_secrets():
    result = ScanResult(
        url="https://example.com/search?token=html-secret&key=private#section"
    )

    document = render_html(result, build_report(result))

    assert "https://example.com/search" in document
    assert "html-secret" not in document
    assert "private" not in document
    assert "#section" not in document


def test_html_report_redacts_credentials_in_untrusted_fields():
    result = ScanResult(url="https://example.com")
    result.error = "Authorization: Bearer html-bearer-secret"
    result.findings.append(
        Finding(
            "A05:2021",
            "Finding",
            "high",
            "Request failed https://example.com/path?token=html-url-secret",
            evidence="Cookie: sessionid=html-cookie-secret",
        )
    )

    document = render_html(result, build_report(result))

    for secret in ("html-bearer-secret", "html-url-secret", "html-cookie-secret"):
        assert secret not in document
    assert "[REDACTED]" in document
