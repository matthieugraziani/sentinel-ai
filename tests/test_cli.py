"""Tests for the command-line CI severity gate."""

from cli.run import _has_failure_severity, _to_dict
from scanner.http_scanner import Finding, ScanResult
from scanner.owasp_scorer import build_report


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



def test_console_report_redacts_query_and_fragment_secrets(capsys):
    from cli.run import _print_report

    result = ScanResult(
        url="https://example.com/path?access_token=console-secret#private-fragment",
        status_code=200,
    )

    _print_report(result, build_report(result))
    output = capsys.readouterr().out

    assert "https://example.com/path" in output
    assert "console-secret" not in output
    assert "private-fragment" not in output


def test_json_report_redacts_credentials_in_untrusted_fields():
    result = ScanResult(url="https://example.com")
    result.server = "nginx Authorization: Bearer abc.def.ghi"
    result.error = "request failed https://example.com/?token=leaked-url-secret"
    result.findings.append(
        Finding(
            "A05:2021",
            "Cookie: sessionid=leaked-cookie",
            "high",
            "API key=leaked-api-key",
            evidence="Set-Cookie: session=leaked-session",
        )
    )

    serialized = str(_to_dict(result, build_report(result)))

    for secret in ("abc.def.ghi", "leaked-url-secret", "leaked-cookie", "leaked-api-key", "leaked-session"):
        assert secret not in serialized
