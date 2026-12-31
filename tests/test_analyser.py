"""Tests for the deterministic AI analysis layer."""
from __future__ import annotations

import sys

from ai.analyser import analyse
from scanner.http_scanner import Finding, ScanResult
from scanner.owasp_scorer import build_report


def test_analysis_uses_deterministic_mock_without_api_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    result = ScanResult(url="https://example.com")

    analysis = analyse(result, build_report(result))

    assert analysis.source == "mock"
    assert analysis.confidence == 0.85
    assert "no passive issues" in analysis.executive_summary.lower()
    assert analysis.remediation_plan


def test_mock_analysis_prioritizes_critical_findings(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    result = ScanResult(url="https://example.com")
    result.findings = [
        Finding(
            owasp_id="A05:2021",
            title="Missing security header",
            severity="high",
            description="A security header is missing.",
            remediation="Configure the header.",
        ),
        Finding(
            owasp_id="A05:2021",
            title="Exposed environment file",
            severity="critical",
            description="A secret configuration file is exposed.",
            remediation="Remove public access.",
        ),
    ]

    analysis = analyse(result, build_report(result))

    assert analysis.source == "mock"
    assert "Exposed environment file" in analysis.top_priority
    assert analysis.remediation_plan
    assert len(analysis.remediation_plan) <= 5


def test_claude_import_failure_falls_back_to_mock(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setitem(sys.modules, "anthropic", None)
    result = ScanResult(url="https://example.com")

    analysis = analyse(result, build_report(result))

    assert analysis.source == "mock"
