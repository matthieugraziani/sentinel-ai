"""Tests for the command-line CI severity gate."""

from cli.run import _has_failure_severity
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
