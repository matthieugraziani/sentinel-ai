"""Tests for the command-line CI severity gate."""

from cli.run import _has_failure_severity, _to_dict
from scanner.http_scanner import ScanResult
from scanner.owasp_scorer import build_report
from scanner.http_scanner import Finding


def test_severity_gate_is_disabled_by_default() -> None:
    findings = [Finding("A05:2021", "Issue", "critical", "Description")]
    assert not _has_failure_severity(findings, None)


def test_severity_gate_matches_selected_level_and_higher() -> None:
    findings = [
        Finding("A05:2021", "Medium issue", "medium", "Description"),
        Finding("A05:2021", "Low issue", "low", "Description"),
    ]
    assert _has_failure_severity(findings, "medium")
    assert not _has_failure_severity(findings, "high")


def test_severity_gate_accepts_exact_threshold() -> None:
    findings = [Finding("A05:2021", "High issue", "high", "Description")]
    assert _has_failure_severity(findings, "high")



def test_json_report_redacts_query_and_fragment_secrets():
    result = ScanResult(
        url="https://example.com/path?access_token=json-secret#fragment"
    )

    data = _to_dict(result, build_report(result))

    assert data["url"] == "https://example.com/path"
    assert "json-secret" not in str(data)
    assert "fragment" not in str(data)
